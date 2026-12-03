"""Local (agent-side) cryptographic inventory.

* this machine: crypto libraries & PQC capability, SSH server/client config and keys,
  trust store roots of trust (NSA Action 3), Wi-Fi security, IPsec/VPN configs
* files and directories: X.509 certificates, CSRs, public/private keys (type only - key
  material is never printed), PKCS#7/#12, Java keystores, OpenPGP keys, and code
  signatures in Windows PE (Authenticode), macOS Mach-O, JAR/APK and PowerShell scripts
  (NSA Action 4: certificates, PKI and code signing).
"""

from __future__ import annotations

import base64
import glob
import os
import platform
import re
import shutil
import ssl
import struct
import subprocess
import sys
import zipfile
from collections import Counter
from typing import Callable, Iterable, List, Optional, Tuple

from . import certs, policy, products
from .models import CNSA1, CNSA2, INFO, PQC, WEAK, Service

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False

MAX_FILES = 50000
MAX_TEXT = 2 * 1024 * 1024
MAX_BINARY = 300 * 1024 * 1024
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr", ".req", ".p7b", ".p7c", ".p7s", ".p12", ".pfx",
            ".jks", ".keystore", ".truststore", ".asc", ".gpg", ".ca-bundle", ".cert"}
CODE_EXT = {".exe", ".dll", ".sys", ".ocx", ".efi", ".scr", ".cpl", ".msix", ".jar", ".apk", ".war", ".ear",
            ".ps1", ".psm1", ".psd1", ".dylib", ".so", ".kext", ""}
SSH_NAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"}

DIGEST_OIDS = {bytes.fromhex("06052b0e03021a"): "SHA1", bytes.fromhex("0609608648016503040201"): "SHA256",
               bytes.fromhex("0609608648016503040202"): "SHA384", bytes.fromhex("0609608648016503040203"): "SHA512",
               bytes.fromhex("06082a864886f70d0205"): "MD5"}


def _run(cmd: List[str], timeout: float = 20) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return (p.stdout or "") + (p.stderr or "")
    except Exception:
        return ""


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


# =========================================================================== key helpers

def _rate_key_obj(pub) -> Tuple[str, str, str, str]:
    """-> (description, rating, comment, action) for a cryptography public key."""
    if isinstance(pub, rsa.RSAPublicKey):
        kind, bits, curve, desc = "RSA", pub.key_size, "", "RSA %d" % pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        kind, bits, curve, desc = "EC", pub.key_size, pub.curve.name, "ECDSA %s" % pub.curve.name
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        kind, bits, curve, desc = "ED25519", 256, "", "Ed25519"
    elif isinstance(pub, ed448.Ed448PublicKey):
        kind, bits, curve, desc = "ED448", 448, "", "Ed448"
    elif isinstance(pub, dsa.DSAPublicKey):
        kind, bits, curve, desc = "DSA", pub.key_size, "", "DSA %d" % pub.key_size
    else:
        name = type(pub).__name__
        kind = "ML-DSA-87" if "87" in name and "DSA" in name.upper() else name
        bits, curve, desc = 0, "", name
    r, c, a = policy.rate_cert_key(kind, bits, curve)
    return desc, r, c, a


def _ssh_blob_key(blob: bytes) -> Tuple[str, int, str]:
    """Parse an SSH wire-format public key -> (kind, bits, curve)."""
    def read_str(p):
        ln = struct.unpack_from("!I", blob, p)[0]
        return blob[p + 4:p + 4 + ln], p + 4 + ln
    ktype, p = read_str(0)
    t = ktype.decode("latin-1")
    if t.startswith("ssh-rsa") or t.startswith("rsa-"):
        if "-cert-" in t:
            _nonce, p = read_str(p)
        _e, p = read_str(p)
        n, p = read_str(p)
        return "RSA", len(n.lstrip(b"\x00")) * 8, t
    if "nistp" in t:
        curve = {"nistp256": "secp256r1", "nistp384": "secp384r1", "nistp521": "secp521r1"}.get(t.split("-")[2][:8], t)
        return "EC", 0, curve
    if "ed25519" in t:
        return "ED25519", 256, t
    if "ed448" in t:
        return "ED448", 448, t
    if "dss" in t:
        return "DSA", 1024, t
    if "mldsa" in t:
        lvl = re.search(r"(44|65|87)", t)
        return "ML-DSA-%s" % (lvl.group(1) if lvl else "?"), 0, t
    return t, 0, t


def _ssh_key_line(line: str) -> Optional[Tuple[str, str, str, str]]:
    m = re.search(r"((?:ssh|ecdsa|sk|rsa|mldsa)[\w@.+-]*)\s+(AAAA[A-Za-z0-9+/=]+)", line)
    if not m:
        return None
    try:
        kind, bits, curve = _ssh_blob_key(base64.b64decode(m.group(2)))
    except Exception:
        return None
    r, c, a = policy.rate_cert_key(kind, bits, curve)
    desc = "%s %d" % (kind, bits) if kind == "RSA" else (curve if kind == "EC" else kind)
    return m.group(1), desc, r, c


# =========================================================================== file parsers

def _pem_blocks(text: str) -> Iterable[Tuple[str, bytes]]:
    for m in re.finditer(r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", text, re.S):
        body = "".join(ln for ln in m.group(2).splitlines()
                       if ":" not in ln and not re.fullmatch(r"=[A-Za-z0-9+/]{4}", ln.strip()))
        try:
            yield m.group(1), base64.b64decode(body)
        except Exception:
            continue


def _openssh_private(der: bytes) -> Optional[Tuple[str, int, str]]:
    if not der.startswith(b"openssh-key-v1\x00"):
        return None
    p = len(b"openssh-key-v1\x00")
    for _ in range(3):                                           # cipher, kdf, kdfoptions
        ln = struct.unpack_from("!I", der, p)[0]
        p += 4 + ln
    p += 4                                                       # number of keys
    ln = struct.unpack_from("!I", der, p)[0]
    return _ssh_blob_key(der[p + 4:p + 4 + ln])


def _analyze_pgp(svc: Service, data: bytes) -> None:
    """Minimal OpenPGP packet walk: grade every public (sub)key algorithm."""
    algs = {1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA(legacy)",
            25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448", 30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448",
            35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448"}
    p = 0
    while p < len(data):
        tag_byte = data[p]
        if not tag_byte & 0x80:
            break
        if tag_byte & 0x40:                                      # new format
            tag = tag_byte & 0x3F
            l0 = data[p + 1]
            if l0 < 192:
                ln, hl = l0, 2
            elif l0 < 224:
                ln, hl = ((l0 - 192) << 8) + data[p + 2] + 192, 3
            elif l0 == 255:
                ln, hl = struct.unpack_from("!I", data, p + 2)[0], 6
            else:
                break
        else:
            tag, ltype = (tag_byte >> 2) & 0x0F, tag_byte & 0x03
            hl = {0: 2, 1: 3, 2: 5}.get(ltype, 1)
            ln = {0: lambda: data[p + 1], 1: lambda: struct.unpack_from("!H", data, p + 1)[0],
                  2: lambda: struct.unpack_from("!I", data, p + 1)[0]}.get(ltype, lambda: len(data) - p - 1)()
        body = data[p + hl:p + hl + ln]
        if tag in (6, 14) and len(body) > 6:
            ver = body[0]
            alg = body[5] if ver in (4, 6) else body[7] if ver == 3 else 0
            name = algs.get(alg, "alg-%d" % alg)
            off = 6 if ver == 4 else 10 if ver == 6 else 8
            bits = struct.unpack_from("!H", body, off)[0] if alg in (1, 2, 3, 17) and len(body) > off + 2 else 0
            role = "primary key" if tag == 6 else "subkey"
            if alg in (31, 36):
                r, c = CNSA2, "PQC composite with ML-DSA-87 / ML-KEM-1024"
            elif alg in (30, 35):
                r, c = PQC, "PQC composite (not CNSA 2.0 parameters)"
            elif alg in (1, 2, 3) and bits >= 3072:
                r, c = CNSA1, "RSA >= 3072 (CNSA 1.0, quantum-vulnerable)"
            else:
                r, c = WEAK, "Not CNSA approved / quantum-vulnerable - plan a PQC signing key"
            svc.add("Signing", "OpenPGP %s" % role, "%s%s" % (name, " %d" % bits if bits else ""), r, c, "A4")
        p += hl + ln


def _jks_certs(data: bytes) -> List[bytes]:
    """Certificates from JKS / JCEKS keystores (stored unencrypted)."""
    out: List[bytes] = []
    p = 12
    count = struct.unpack_from("!I", data, 8)[0]

    def utf(p):
        ln = struct.unpack_from("!H", data, p)[0]
        return data[p + 2:p + 2 + ln].decode("utf-8", "replace"), p + 2 + ln

    for _ in range(min(count, 5000)):
        tag = struct.unpack_from("!I", data, p)[0]
        _alias, p = utf(p + 4)
        p += 8
        if tag == 1:
            klen = struct.unpack_from("!I", data, p)[0]
            p += 4 + klen
            n = struct.unpack_from("!I", data, p)[0]
            p += 4
            for _ in range(n):
                _t, p = utf(p)
                ln = struct.unpack_from("!I", data, p)[0]
                out.append(data[p + 4:p + 4 + ln])
                p += 4 + ln
        elif tag == 2:
            _t, p = utf(p)
            ln = struct.unpack_from("!I", data, p)[0]
            out.append(data[p + 4:p + 4 + ln])
            p += 4 + ln
        else:
            break
    return out


def _digests(cms: bytes) -> List[str]:
    found = [name for oid, name in DIGEST_OIDS.items() if oid in cms[:4096]]
    return sorted(set(found))


def _add_codesign(svc: Service, cms: bytes, what: str) -> None:
    digests = _digests(cms)
    if digests:
        strong = [d for d in digests if d in ("SHA384", "SHA512")]
        weak = [d for d in digests if d in ("SHA1", "MD5")]
        if weak:
            r, c = WEAK, "Signature uses broken digest - re-sign"
        elif strong:
            r, c = CNSA1, "SHA-384/512 digest (CNSA 1.0); plan ML-DSA-87 / LMS signing"
        else:
            r, c = WEAK, "SHA-256 digest - CNSA requires SHA-384+; re-sign"
        svc.add("Signing", "%s digest" % what, ",".join(digests), r, c, "A4")
    try:
        ders = [c.public_bytes(serialization.Encoding.DER) for c in pkcs7.load_der_pkcs7_certificates(cms)]
    except Exception:
        ders = []
    if ders:
        certs.analyze_chain(svc, ders[:6], role_prefix="signer cert", category="Signing")


def _pe_signature(data: bytes) -> Optional[bytes]:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        return None
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd = opt + (96 if magic == 0x10B else 112)
    off, size = struct.unpack_from("<II", data, dd + 4 * 8)
    if not off or not size or off + 8 > len(data):
        return b""
    ln, _rev, ctype = struct.unpack_from("<IHH", data, off)
    return data[off + 8:off + ln] if ctype == 2 else b""


def _macho_signature(data: bytes) -> Optional[Tuple[Optional[bytes], List[str]]]:
    magic = struct.unpack_from(">I", data, 0)[0] if len(data) > 32 else 0
    if magic == 0xCAFEBABE:                                      # fat binary (not a Java class)
        n = struct.unpack_from(">I", data, 4)[0]
        if not 0 < n < 10:
            return None
        off = struct.unpack_from(">I", data, 8 + 8)[0]
        return _macho_signature(data[off:])
    le = {0xCEFAEDFE: 28, 0xCFFAEDFE: 32}
    if magic not in le:
        return None
    hdr = le[magic]
    ncmds = struct.unpack_from("<I", data, 16)[0]
    p = hdr
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, p)
        if cmd == 0x1D:
            doff, dsize = struct.unpack_from("<II", data, p + 8)
            blob = data[doff:doff + dsize]
            if struct.unpack_from(">I", blob, 0)[0] != 0xFADE0CC0:
                return None, []
            count = struct.unpack_from(">I", blob, 8)[0]
            cms, hashes = None, []
            for i in range(count):
                btype, boff = struct.unpack_from(">II", blob, 12 + 8 * i)
                bmagic, blen = struct.unpack_from(">II", blob, boff)
                if bmagic == 0xFADE0B01 and blen > 8:
                    cms = blob[boff + 8:boff + blen]
                elif bmagic == 0xFADE0C02:
                    hashes.append({1: "SHA1", 2: "SHA256", 3: "SHA256-trunc", 4: "SHA384"}.get(blob[boff + 37], "?"))
            return cms, hashes
        p += size
    return None, []


def analyze_file(path: str) -> Optional[Service]:
    """Return a Service describing crypto material in one file, or None."""
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    svc = Service(target=path, ip="local", port=0, proto="file", service="local-file", label=ext or name)
    try:
        with open(path, "rb") as fh:
            magic = fh.read(8)
            fh.seek(0)
            binary_magic = magic[:2] == b"MZ" or magic[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe",
                                                               b"\xce\xfa\xed\xfe", b"PK\x03\x04")
            if ext in CODE_EXT and ext not in (".ps1", ".psm1", ".psd1") and not binary_magic:
                return None
            if not ext and name not in SSH_NAMES and not binary_magic and not magic.startswith((b"-----", b"ssh-")):
                return None
            head = fh.read(min(size, MAX_TEXT))
            data = head if size <= MAX_TEXT else None
            if data is None and size <= MAX_BINARY and (head[:2] == b"MZ" or head[:4] in (
                    b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")):
                data = head + fh.read()
    except OSError:
        return None
    if data is None:
        return None
    # ---------------------------------------------------------- code signing
    if data[:2] == b"MZ":
        cms = _pe_signature(data)
        if cms is not None:
            svc.label = "PE executable"
            if cms:
                _add_codesign(svc, cms, "Authenticode")
            else:
                svc.add("Signing", "Authenticode", "unsigned", INFO, "Unsigned Windows binary", "A4")
            return svc if svc.findings else None
    mach = _macho_signature(data) if data[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") \
        and ext != ".class" else None
    if mach is not None:
        cms, hashes = mach
        svc.label = "Mach-O binary"
        if hashes:
            hs = sorted(set(hashes))
            svc.add("Signing", "code directory hashes", ",".join(hs), CNSA1 if "SHA384" in hs else WEAK,
                    "SHA-384 code directory" if "SHA384" in hs else "SHA-1/256 code hashes - not CNSA", "A4")
        if cms:
            _add_codesign(svc, cms, "Apple code signature")
        elif hashes:
            svc.add("Signing", "code signature", "ad-hoc", INFO, "Ad-hoc signed (no certificate)", "A4")
        return svc if svc.findings else None
    if data[:4] == b"PK\x03\x04" and ext in (".jar", ".apk", ".war", ".ear", ".aar"):
        svc.label = "signed archive"
        try:
            with zipfile.ZipFile(path) as zf:
                sigs = [n for n in zf.namelist() if re.match(r"META-INF/[^/]+\.(RSA|EC|DSA)$", n, re.I)]
                for n in sigs[:3]:
                    _add_codesign(svc, zf.read(n), "JAR signature")
                if not sigs:
                    svc.add("Signing", "JAR signature", "unsigned (v1)", INFO,
                            "No v1 JAR signature (APK v2/v3 blocks not parsed)", "A4")
        except Exception:
            return None
        return svc if svc.findings else None
    if ext in (".ps1", ".psm1", ".psd1"):
        m = re.search(rb"# SIG # Begin signature block\r?\n(.*?)# SIG # End signature block", data, re.S)
        if not m:
            return None
        b64 = b"".join(ln.strip()[len(b"# "):] for ln in m.group(1).splitlines())
        try:
            _add_codesign(svc, base64.b64decode(b64), "PowerShell signature")
        except Exception:
            return None
        svc.label = "signed script"
        return svc if svc.findings else None
    # ---------------------------------------------------------- keys & certificates
    if data[:4] == b"\xfe\xed\xfe\xed" or data[:4] == b"\xce\xce\xce\xce":
        svc.label = "Java keystore"
        try:
            ders = _jks_certs(data)
        except Exception:
            ders = []
        certs.analyze_chain(svc, ders[:50], role_prefix="keystore cert")
        return svc if svc.findings else None
    text = data.decode("latin-1")
    if "-----BEGIN " in text:
        for kind, der in _pem_blocks(text):
            _analyze_pem(svc, kind, der)
    elif name in SSH_NAMES or ext == ".pub":
        for line in text.splitlines()[:5000]:
            res = _ssh_key_line(line)
            if res:
                t, desc, r, c = res
                svc.add("Key", "SSH key " + t[:30], desc, r, c, "A4")
    elif HAVE_CRYPTO and ext in (".der", ".cer", ".crt", ".cert"):
        certs.analyze_chain(svc, [data], role_prefix="cert")
    elif HAVE_CRYPTO and ext in (".p7b", ".p7c", ".p7s"):
        try:
            ders = [c.public_bytes(serialization.Encoding.DER) for c in pkcs7.load_der_pkcs7_certificates(data)]
            certs.analyze_chain(svc, ders, role_prefix="cert")
        except Exception:
            pass
    elif HAVE_CRYPTO and ext in (".p12", ".pfx"):
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, None)
            ders = [c.public_bytes(serialization.Encoding.DER) for c in ([cert] if cert else []) + list(extra or [])]
            certs.analyze_chain(svc, ders, role_prefix="cert")
        except Exception:
            svc.add("Key", "PKCS#12", "password protected", INFO, "Cannot inspect without password", "A1")
    elif ext in (".gpg", ".asc") or data[:1] in (b"\x99", b"\xc6"):
        _analyze_pgp(svc, data)
    return svc if svc.findings else None


def _analyze_pem(svc: Service, kind: str, der: bytes) -> None:
    if not HAVE_CRYPTO and kind != "OPENSSH PRIVATE KEY":
        svc.add("Key", kind.title(), "found", INFO, "Install 'cryptography' to grade it", "A1")
        return
    try:
        if kind in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
            certs.analyze_chain(svc, [der], role_prefix="cert")
        elif kind in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
            csr = x509.load_der_x509_csr(der)
            desc, r, c, a = _rate_key_obj(csr.public_key())
            svc.add("Certificate", "CSR key", desc, r, c, a)
        elif kind in ("PUBLIC KEY", "RSA PUBLIC KEY"):
            pub = serialization.load_der_public_key(der) if kind == "PUBLIC KEY" else \
                serialization.load_pem_public_key(b"-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(der) +
                                                  b"-----END RSA PUBLIC KEY-----\n")
            desc, r, c, a = _rate_key_obj(pub)
            svc.add("Key", "public key", desc, r, c, a)
        elif kind in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"):
            pem = ("-----BEGIN %s-----\n" % kind).encode() + base64.encodebytes(der) + ("-----END %s-----\n" % kind).encode()
            key = serialization.load_pem_private_key(pem, password=None)
            desc, r, c, a = _rate_key_obj(key.public_key())
            svc.add("Key", "private key (unencrypted)", desc, r, c + " | unencrypted private key on disk", a)
        elif kind == "ENCRYPTED PRIVATE KEY":
            svc.add("Key", "private key (encrypted)", "type hidden", INFO, "Encrypted PKCS#8 - inspect in vault", "A1")
        elif kind == "OPENSSH PRIVATE KEY":
            info = _openssh_private(der)
            if info:
                k, bits, curve = info
                r, c, a = policy.rate_cert_key(k, bits, curve)
                svc.add("Key", "OpenSSH private key", "%s%s" % (k, " %d" % bits if k == "RSA" else ""), r, c, a)
        elif kind == "PKCS7":
            ders = [x.public_bytes(serialization.Encoding.DER) for x in pkcs7.load_der_pkcs7_certificates(der)]
            certs.analyze_chain(svc, ders, role_prefix="cert")
        elif kind == "PGP PUBLIC KEY BLOCK":
            _analyze_pgp(svc, der)
    except Exception as exc:
        svc.add("Key", kind.title(), "unparsable", INFO, str(exc)[:60], "A1")


def scan_paths(paths: List[str], progress: Optional[Callable[[str], None]] = None,
               all_files: bool = False) -> List[Service]:
    results: List[Service] = []
    seen = 0
    for root_path in paths:
        root_path = os.path.expanduser(root_path)
        if os.path.isfile(root_path):
            walker: Iterable = [(os.path.dirname(root_path), [], [os.path.basename(root_path)])]
        else:
            walker = os.walk(root_path)
        for dirpath, dirnames, files in walker:
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", ".venv", "proc")]
            for fn in files:
                ext = os.path.splitext(fn)[1].lower()
                in_bundle = os.sep + "MacOS" in dirpath or os.sep + "Frameworks" in dirpath
                if not (all_files or ext in CERT_EXT or (ext and ext in CODE_EXT) or fn in SSH_NAMES
                        or (in_bundle and not ext)):
                    continue
                full = os.path.join(dirpath, fn)
                if os.path.islink(full):
                    continue
                seen += 1
                if seen > MAX_FILES:
                    return results
                if progress and seen % 200 == 0:
                    progress("[*] %d files inspected, %d with crypto" % (seen, len(results)))
                try:
                    svc = analyze_file(full)
                except Exception:
                    svc = None
                if svc:
                    results.append(svc)
    return results


# =========================================================================== this machine

def _trust_store_ders() -> Tuple[List[bytes], str]:
    ders: List[bytes] = []
    if os.name == "nt":
        for store in ("ROOT", "CA"):
            try:
                for der, enc, _trust in ssl.enum_certificates(store):  # type: ignore[attr-defined]
                    if enc == "x509_asn":
                        ders.append(der)
            except Exception:
                pass
        return ders, "Windows certificate store"
    if sys.platform == "darwin":
        out = _run(["security", "find-certificate", "-a", "-p",
                    "/System/Library/Keychains/SystemRootCertificates.keychain"], 60)
        ders = [d for k, d in _pem_blocks(out) if k == "CERTIFICATE"]
        return ders, "macOS SystemRootCertificates"
    for f in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem",
              "/etc/ssl/ca-bundle.pem"):
        if os.path.exists(f):
            with open(f, encoding="latin-1") as fh:
                ders = [d for k, d in _pem_blocks(fh.read()) if k == "CERTIFICATE"]
            return ders, f
    return ders, "system"


def _trust_store(svc: Service) -> None:
    if not HAVE_CRYPTO:
        return
    ders, where = _trust_store_ders()
    if not ders:
        svc.add("TrustStore", "root CAs", "not readable", INFO, "Could not read %s" % where, "A3")
        return
    groups: Counter = Counter()
    for der in ders:
        try:
            cert = x509.load_der_x509_certificate(der)
            kind, bits, curve = certs._key_info(cert)
        except Exception:
            continue
        label = "RSA %d" % bits if kind == "RSA" else "ECDSA %s" % curve if kind == "EC" else kind
        groups[(kind, bits, curve, label)] += 1
    svc.add("TrustStore", "trust anchors", "%d roots" % sum(groups.values()), INFO, where, "A3")
    for (kind, bits, curve, label), n in sorted(groups.items(), key=lambda kv: -kv[1]):
        r, c, _a = policy.rate_cert_key(kind, bits, curve)
        svc.add("TrustStore", "roots: " + label, "%d" % n, r, c, "A3")
    if not any(k[0].startswith("ML-DSA") for k in groups):
        svc.add("TrustStore", "PQC roots (ML-DSA)", "0", WEAK,
                "No post-quantum roots of trust yet - NSA Action 3: stand up / obtain PQC CAs", "A3")


def _wifi(svc: Service) -> None:
    sec, ssid = "", ""
    if os.name == "nt":
        out = _run(["netsh", "wlan", "show", "interfaces"])
        auth = re.search(r"Authentication\s*:\s*(.+)", out)
        ciph = re.search(r"Cipher\s*:\s*(.+)", out)
        name = re.search(r"\n\s*SSID\s*:\s*(.+)", out)
        if auth:
            sec = "%s / %s" % (auth.group(1).strip(), ciph.group(1).strip() if ciph else "?")
            ssid = name.group(1).strip() if name else ""
    elif sys.platform == "darwin":
        out = _run(["system_profiler", "SPAirPortDataType"], 40)
        m = re.search(r"Current Network Information:\s*\n\s*(.+?):\s*\n(.*?)(?:\n\s*\n|Other Local)", out, re.S)
        if m:
            ssid = m.group(1).strip()
            s = re.search(r"Security:\s*(.+)", m.group(2))
            sec = s.group(1).strip() if s else ""
    else:
        out = _run(["nmcli", "-t", "-f", "ACTIVE,SSID,SECURITY", "dev", "wifi"])
        for line in out.splitlines():
            if line.startswith("yes:"):
                parts = line.split(":")
                ssid, sec = parts[1], ":".join(parts[2:])
    if not sec:
        svc.add("WiFi", "Wi-Fi", "not connected / unknown", INFO, "No active Wi-Fi connection detected", "A1")
        return
    s = sec.upper()
    if "192" in s or "GCMP-256" in s or "SUITE-B" in s or "SUITE B" in s:
        r, c = CNSA1, "WPA3-Enterprise 192-bit (CNSA suite); no PQC Wi-Fi standard yet"
    elif "WPA2" in s and "WPA3" in s:
        r, c = WEAK, "WPA2/WPA3 transition mode (AES-128 CCMP, PSK fallback) - not CNSA; use WPA3-Enterprise 192-bit"
    elif "WPA3" in s or "SAE" in s:
        r, c = WEAK, "WPA3 (SAE, AES-128 CCMP) - not CNSA; use WPA3-Enterprise 192-bit"
    elif "WPA2" in s or "WPA" in s:
        r, c = WEAK, "WPA2 (AES-128 CCMP / PSK) - not CNSA; move to WPA3-Enterprise 192-bit"
    else:
        r, c = WEAK, "Open / WEP network - no or broken encryption"
    svc.add("WiFi", "current network %s" % (ssid[:24] or "?"), sec[:30], r, c, "A1/A5")


def _ssh_config(svc: Service) -> None:
    rate = {"kexalgorithms": policy.rate_ssh_kex, "ciphers": policy.rate_ssh_cipher, "macs": policy.rate_ssh_mac,
            "hostkeyalgorithms": policy.rate_ssh_hostkey}
    files = ["/etc/ssh/sshd_config", "/etc/ssh/ssh_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")) + \
        sorted(glob.glob("/etc/ssh/ssh_config.d/*.conf"))
    if os.name == "nt":
        files = [os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ssh", "sshd_config")]
    files.append(os.path.expanduser("~/.ssh/config"))
    for f in files:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() in rate:
                for alg in parts[1].lstrip("+-^").split(","):
                    alg = alg.strip()
                    if alg and not policy.is_ssh_pseudo(alg):
                        r, c, a = rate[parts[0].lower()](alg)
                        svc.add("SSHConfig", "%s %s" % (os.path.basename(f), parts[0]), alg, r, c, a)
    for pub in sorted(glob.glob("/etc/ssh/ssh_host_*_key.pub")) + sorted(glob.glob(os.path.join(
            os.environ.get("ProgramData", r"C:\ProgramData"), "ssh", "ssh_host_*_key.pub"))):
        try:
            res = _ssh_key_line(_read_text(pub))
        except OSError:
            res = None
        if res:
            t, desc, r, c = res
            svc.add("HostKey", "sshd host key " + os.path.basename(pub), desc, r, c, "A4")
    for pub in sorted(glob.glob(os.path.expanduser("~/.ssh/*.pub"))):
        try:
            res = _ssh_key_line(_read_text(pub))
        except OSError:
            res = None
        if res:
            t, desc, r, c = res
            svc.add("Key", "user key " + os.path.basename(pub), desc, r, c, "A4")


IPSEC_TOKENS = [
    (r"mlkem1024|ke\d_mlkem1024|ml-kem-1024", CNSA2, "ML-KEM-1024 key exchange"),
    (r"mlkem(512|768)|ke\d_mlkem", PQC, "ML-KEM hybrid (not CNSA 2.0 parameters)"),
    (r"ecp384|ecp521|dh20|dh21|modp3072|modp4096|modp6144|modp8192|dh15|dh16", CNSA1, "CNSA 1.0 DH group"),
    (r"modp1024s160|modp2048s224|modp2048s256|dh22|dh23|dh24", WEAK, "Deprecated DH groups 22-24"),
    (r"modp768|modp1024|modp1536|modp2048|dh14|dh2\b|dh5\b|ecp256|x25519|curve25519|ecp192|ecp224", WEAK,
     "Non-CNSA DH group"),
    (r"aes256gcm|aes256", CNSA2, "AES-256"),
    (r"aes128|3des|des\b|blowfish|chacha", WEAK, "Non-CNSA cipher"),
    (r"sha2_384|sha384|sha2_512|sha512|prfsha384|prfsha512", CNSA2, "SHA-384/512"),
    (r"sha1|md5|sha2_256|sha256", WEAK, "Non-CNSA hash"),
]


def _ipsec_configs(svc: Service) -> None:
    files = ["/etc/ipsec.conf", "/etc/strongswan/ipsec.conf", "/etc/swanctl/swanctl.conf",
             "/etc/strongswan/swanctl/swanctl.conf"] + sorted(glob.glob("/etc/swanctl/conf.d/*.conf")) + \
        sorted(glob.glob("/etc/ipsec.d/*.conf"))
    for f in files:
        try:
            text = _read_text(f)
        except OSError:
            continue
        for m in re.finditer(r"^\s*(ike|esp|ah|proposals|esp_proposals|phase2alg)\s*=\s*(\S+)", text, re.M | re.I):
            value = m.group(2).lower()
            seen = set()
            for rx, r, c in IPSEC_TOKENS:
                for tok in re.findall(rx, value):
                    tok = tok if isinstance(tok, str) else tok[0]
                    key = (rx, r)
                    if key in seen:
                        continue
                    seen.add(key)
                    svc.add("IPsecConfig", "%s %s" % (os.path.basename(f), m.group(1)), value[:30], r,
                            c + " (%s)" % (tok or rx.split("|")[0]), "A2")
        if re.search(r"keyexchange\s*=\s*ikev1|version\s*=\s*1", text, re.I):
            svc.add("IPsecConfig", os.path.basename(f), "IKEv1", WEAK, "IKEv1 configured - deprecated", "A2/A6")


def scan_local_system() -> List[Service]:
    host = platform.node() or "localhost"
    libs = Service(target=host, ip="local", port=0, proto="local", service="local-system", label="Crypto libraries")
    libs.add("Product", "OS", "%s %s" % (platform.system(), platform.release()), INFO, platform.version()[:60], "A1")
    libs.add("Product", "Python ssl", ssl.OPENSSL_VERSION, INFO, "TLS library used by Python on this host", "A1")
    products.add_product_findings(libs, ssl.OPENSSL_VERSION.replace(" ", "/", 1))
    ossl = _run(["openssl", "version"]).strip()
    if ossl:
        libs.add("Product", "openssl CLI", ossl[:40], INFO, "System OpenSSL", "A1")
        products.add_product_findings(libs, ossl.replace(" ", "/", 1))
        kems = _run(["openssl", "list", "-kem-algorithms"])
        sigs = _run(["openssl", "list", "-signature-algorithms"])
        has_kem, has_dsa = "ML-KEM" in kems.upper(), "ML-DSA" in sigs.upper()
        libs.add("Product", "OpenSSL ML-KEM", "available" if has_kem else "missing", PQC if has_kem else WEAK,
                 "Local OpenSSL can do ML-KEM" if has_kem else "Local OpenSSL lacks ML-KEM (need 3.5+)", "A5")
        libs.add("Product", "OpenSSL ML-DSA", "available" if has_dsa else "missing", PQC if has_dsa else WEAK,
                 "Local OpenSSL can do ML-DSA" if has_dsa else "Local OpenSSL lacks ML-DSA (need 3.5+)", "A5")
    sshv = _run(["ssh", "-V"]).strip()
    if sshv:
        libs.add("Product", "ssh client", sshv[:40], INFO, "OpenSSH client", "A1")
        products.add_product_findings(libs, sshv)

    sshsvc = Service(target=host, ip="local", port=0, proto="local", service="local-system", label="SSH config & keys")
    _ssh_config(sshsvc)
    trust = Service(target=host, ip="local", port=0, proto="local", service="local-system",
                    label="Roots of trust (system trust store)")
    _trust_store(trust)
    wifi = Service(target=host, ip="local", port=0, proto="local", service="local-system", label="Wi-Fi")
    _wifi(wifi)
    ipsec = Service(target=host, ip="local", port=0, proto="local", service="local-system", label="IPsec / VPN config")
    _ipsec_configs(ipsec)
    out = [s for s in (libs, sshsvc, trust, wifi, ipsec) if s.findings]
    keys_dirs = [os.path.expanduser("~/.ssh")]
    if os.name != "nt":
        keys_dirs += ["/etc/ssl/private", "/etc/pki/tls/certs", "/etc/apt/trusted.gpg.d", "/etc/pki/rpm-gpg",
                      "/etc/letsencrypt/live", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy"]
    out += scan_paths([d for d in keys_dirs if os.path.isdir(d)])
    return out
