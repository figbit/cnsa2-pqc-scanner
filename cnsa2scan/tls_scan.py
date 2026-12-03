"""TLS service analysis: protocols, TLS 1.3 groups (incl. ML-KEM), cipher suites, curves, certificates."""

from __future__ import annotations

import socket
import ssl
from typing import Dict, List, Optional

from . import certs, policy
from .iana_data import CIPHER_SUITES, GROUPS
from .models import CNSA2, INFO, PQC, WEAK, Service
from .net import Endpoint
from .tlsraw import (ALL_TLS13_OFFER, CLASSIC_GROUPS, LEGACY_CIPHERS, TLS13_CIPHERS,
                     TLS13_GROUPS_TO_TEST, probe)

CHUNK = 120


def gname(gid: int) -> str:
    return GROUPS.get(gid, "0x%04x" % gid)


def _enumerate_legacy(ep: Endpoint, version: int) -> List[int]:
    """Find every <= TLS 1.2 cipher suite the server accepts (offer, remove chosen, repeat)."""
    remaining = list(LEGACY_CIPHERS)
    accepted: List[int] = []
    groups = CLASSIC_GROUPS + [256, 257, 258, 259, 260]
    while remaining:
        progressed = False
        for i in range(0, len(remaining), CHUNK):
            chunk = remaining[i:i + CHUNK]
            r = probe(ep, version, chunk, groups)
            if r.ok and r.version == version and r.cipher in chunk:
                accepted.append(r.cipher)
                remaining.remove(r.cipher)
                progressed = True
                break
        if not progressed:
            break
    return accepted


def _python_ssl(ep: Endpoint) -> Dict[str, object]:
    """Use the platform TLS stack for: cert chain (TLS 1.3-only servers), trust check, HTTP Server header."""
    out: Dict[str, object] = {}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    try:
        raw = ep.connect()
        with ctx.wrap_socket(raw, server_hostname=ep.sni) as s:
            out["leaf"] = s.getpeercert(binary_form=True)
            out["negotiated"] = "%s %s" % (s.version(), (s.cipher() or ("",))[0])
            chain = []
            getter = getattr(s, "get_unverified_chain", None)
            if getter:
                try:
                    for c in getter() or []:
                        chain.append(c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER))  # type: ignore
                except Exception:
                    chain = []
            out["chain"] = chain
            if s.selected_alpn_protocol() == "http/1.1":
                host = ep.sni or ep.ip
                s.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: cnsa2scan\r\nConnection: close\r\n\r\n"
                           % host).encode())
                s.settimeout(min(ep.timeout, 4))
                data = b""
                try:
                    while b"\r\n\r\n" not in data and len(data) < 16384:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                except (socket.timeout, OSError):
                    pass
                for line in data.split(b"\r\n"):
                    if line.lower().startswith(b"server:"):
                        out["server"] = line[7:].strip().decode("latin-1")[:80]
                        break
    except Exception as exc:
        out["error"] = str(exc)[:120]
    # trust validation with the system store
    vctx = ssl.create_default_context()
    try:
        raw = ep.connect()
        with vctx.wrap_socket(raw, server_hostname=ep.sni or ep.ip):
            out["trusted"] = True
    except ssl.SSLCertVerificationError as exc:
        out["trusted"] = False
        out["trust_error"] = getattr(exc, "verify_message", str(exc))[:100]
    except Exception:
        pass
    return out


def analyze_tls(ep: Endpoint, svc: Service, depth: str = "full") -> bool:
    """Run all TLS checks. Returns False if the port does not speak TLS."""
    full = depth == "full"
    # ---------------------------------------------------------------- TLS 1.3 + PQC groups
    r13 = probe(ep, 0x0303, TLS13_CIPHERS, ALL_TLS13_OFFER, tls13=True)
    tls13 = r13.ok and (r13.hrr or r13.version == 0x0304)

    versions: Dict[int, bool] = {}
    legacy_certs: List[bytes] = []
    for v in (0x0303, 0x0302, 0x0301, 0x0300):
        r = probe(ep, v, LEGACY_CIPHERS[:CHUNK * 3], CLASSIC_GROUPS + [256, 257, 258], want_certs=True)
        versions[v] = r.ok and r.version == v
        if versions[v] and r.certs and not legacy_certs:
            legacy_certs = r.certs
        if not full and v == 0x0302:
            break
    versions[0x0304] = tls13
    if not any(versions.values()):
        return False

    svc.service = "tls"
    for v in (0x0304, 0x0303, 0x0302, 0x0301, 0x0300):
        if v not in versions:
            continue
        name = policy.TLS_VERSION_NAMES[v]
        if versions[v]:
            rating, comment, action = policy.rate_tls_version(v)
            svc.add("Protocol", name, "supported", rating, comment, action)
        elif v == 0x0304:
            svc.add("Protocol", name, "NOT supported", WEAK,
                    "No TLS 1.3 -> no PQC key exchange possible; upgrade (NSA Action 2/5)", "A2/A5")
        elif v == 0x0303 and not tls13:
            svc.add("Protocol", name, "NOT supported", WEAK,
                    "Neither TLS 1.3 nor 1.2 - add to mitigation plan",
                    "A6")

    # ---------------------------------------------------------------- TLS 1.3 details
    if tls13:
        if r13.group:
            rating, comment, action = policy.rate_group(r13.group, gname(r13.group))
            svc.add("Preference", "server preferred group", gname(r13.group),
                    rating, comment, action)
        supported_groups = []
        for g in TLS13_GROUPS_TO_TEST if full else [514, 4589, 4588, 4587, 24, 29, 23]:
            r = probe(ep, 0x0303, TLS13_CIPHERS, [g], tls13=True)
            if r.ok and r.group == g:
                supported_groups.append(g)
        for g in supported_groups:
            rating, comment, action = policy.rate_group(g, gname(g))
            svc.add("KeyExchange", gname(g), "TLS 1.3", rating, comment, action)
        if not any(g in supported_groups for g in (514, 4589, 4588, 4587, 513, 4591, 512, 4585, 4586)):
            svc.add("KeyExchange", "PQC key exchange", "NONE", WEAK,
                    "No ML-KEM group: traffic exposed to harvest-now-decrypt-later; enable SecP384r1MLKEM1024 / X25519MLKEM768",
                    "A2/A5")
        for c in TLS13_CIPHERS:
            r = probe(ep, 0x0303, [c], ALL_TLS13_OFFER, tls13=True)
            if r.ok and r.cipher == c:
                name = CIPHER_SUITES.get(c, hex(c))
                rating, comment, action = policy.rate_tls13_cipher(name)
                svc.add("Cipher", name, "TLS 1.3", rating, comment, action)

    # ---------------------------------------------------------------- <= TLS 1.2 details
    best_legacy: Optional[int] = next((v for v in (0x0303, 0x0302, 0x0301, 0x0300) if versions.get(v)), None)
    if best_legacy is not None:
        vname = policy.TLS_VERSION_NAMES[best_legacy]
        if full:
            accepted = _enumerate_legacy(ep, best_legacy)
        else:
            r = probe(ep, best_legacy, LEGACY_CIPHERS[:CHUNK * 3], CLASSIC_GROUPS)
            accepted = [r.cipher] if r.ok else []
        for c in accepted:
            name = CIPHER_SUITES.get(c, hex(c))
            rating, comment, action = policy.rate_tls12_cipher(name)
            svc.add("Cipher", name, vname, rating, comment, action)
        ecdhe = [c for c in accepted if "_ECDHE_" in CIPHER_SUITES.get(c, "")]
        dhe = [c for c in accepted if "_DHE_" in CIPHER_SUITES.get(c, "")]
        if ecdhe and full:
            for g in CLASSIC_GROUPS:
                r = probe(ep, best_legacy, ecdhe, [g], want_certs=True)
                if r.ok and r.version == best_legacy and r.ske_curve == g:
                    rating, comment, action = policy.rate_group(g, gname(g))
                    svc.add("KeyExchange", "ECDHE " + gname(g), vname, rating, comment, action)
        if dhe:
            r = probe(ep, best_legacy, dhe, [], want_certs=True)
            if r.dh_bits:
                rating, comment, action = policy.dh_bits_rating(r.dh_bits)
                svc.add("KeyExchange", "DHE %d-bit" % r.dh_bits, vname, rating, comment, action)
        # Dual-certificate servers: fetch the ECDSA and RSA certificate separately.
        if full:
            for flavor in ("_ECDHE_ECDSA_", "_RSA_"):
                subset = [c for c in LEGACY_CIPHERS if flavor in CIPHER_SUITES.get(c, "")][:CHUNK]
                r = probe(ep, best_legacy, subset, CLASSIC_GROUPS, want_certs=True)
                if r.ok and r.certs and r.certs[0] != (legacy_certs[:1] or [b""])[0]:
                    certs.analyze_chain(svc, r.certs, "TLS<=1.2 %s" % flavor.strip("_"))

    # ---------------------------------------------------------------- certificates / product
    info = _python_ssl(ep)
    chain = legacy_certs or info.get("chain") or ([info["leaf"]] if info.get("leaf") else [])
    certs.analyze_chain(svc, chain)  # type: ignore[arg-type]
    if "trusted" in info:
        if info["trusted"]:
            svc.add("Certificate", "chain trust", "trusted", INFO,
                    "Validated against system trust store", "A4")
        else:
            svc.add("Certificate", "chain trust", "untrusted", INFO,
                    str(info.get("trust_error", "")), "A4")
    if info.get("server"):
        svc.product = str(info["server"])
    return True


def summarize(svc: Service) -> None:
    """Add the per-service PQC verdict line."""
    pqc = svc.pqc_kex
    if svc.internet_facing and (svc.is_crypto or svc.service in ("http", "plaintext")):
        svc.add("Exposure", "internet-facing", svc.ip, INFO,
                "Public IP - NSA Action 1: flag internet-facing systems for priority remediation", "A1")
    if svc.needs_pqc_kex:
        if any(f.rating == CNSA2 and f.category == "KeyExchange" for f in svc.findings):
            svc.add("Verdict", "Quantum-safe key exchange",
                    "YES (CNSA 2.0 grade)", CNSA2, ", ".join(sorted(set(pqc)))[:120], "A2")
        elif pqc:
            svc.add("Verdict", "Quantum-safe key exchange",
                    "YES (hybrid PQC)", PQC,
                    "Upgrade to ML-KEM-1024 for CNSA 2.0", "A2")
        else:
            svc.add("Verdict", "Quantum-safe key exchange",
                    "NO", WEAK,
                    "Vulnerable to harvest-now-decrypt-later - prioritise (NSA Action 1 flag)", "A1/A2")
