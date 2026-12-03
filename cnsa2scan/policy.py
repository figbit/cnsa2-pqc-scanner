"""CNSA 2.0 / CNSA 1.0 grading rules.

Source: NSA CSA "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956,
Dec 2026) Appendix tables I & II (CNSS Policy 15), RFC 10024 (PQ/T hybrid key
agreement for TLS 1.3) and draft-becker-cnsa2-tls-profile.

Every function returns (rating, comment, nsa_action).
Actions:  A1 inventory, A2 TLS 1.3 + approved profile, A3 PQC CAs / roots,
          A4 certificates / PKI / code signing, A5 update software & firmware,
          A6 triage / isolate / monitor non-upgradable systems.
"""

from __future__ import annotations

from typing import Tuple

from .models import CNSA1, CNSA2, PQC, WEAK

Rating = Tuple[str, str, str]

# --------------------------------------------------------------------------- TLS protocol

TLS_VERSION_NAMES = {0x0200: "SSL 2.0", 0x0300: "SSL 3.0", 0x0301: "TLS 1.0",
                     0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


def rate_tls_version(v: int) -> Rating:
    if v == 0x0304:
        return CNSA2, "Target protocol; required for ML-KEM / PQC key exchange", "A2"
    if v == 0x0303:
        return CNSA1, "Allowed only where TLS 1.3 is impossible; follow CNSA 1.0 profile", "A2"
    return WEAK, "Deprecated protocol - disable it; record in mitigation plan if it cannot be removed", "A2/A6"


# --------------------------------------------------------------------------- TLS groups

def rate_group(gid: int, name: str) -> Rating:
    if gid == 514:  # MLKEM1024
        return CNSA2, "Pure ML-KEM-1024 - CNSA 2.0 key establishment", "A2"
    if gid == 4589:  # SecP384r1MLKEM1024
        return CNSA2, "Hybrid P-384 + ML-KEM-1024 (RFC 10024) - CNSA 2.0 grade", "A2"
    if gid in (4588, 4587, 513, 4591):
        return PQC, "Quantum-resistant hybrid, but not CNSA 2.0 parameters (NSS needs ML-KEM-1024)", "A2"
    if gid in (512, 4585, 4586):
        return PQC, "ML-KEM-512 (NIST level 1) - weakest PQC level, prefer ML-KEM-1024", "A2"
    if gid in (25497, 25498):
        return WEAK, "Obsolete pre-standard Kyber draft - replace with RFC 10024 ML-KEM groups", "A2/A5"
    if gid in (24, 25):
        return CNSA1, "CNSA 1.0 curve (classical, quantum-vulnerable) - add ML-KEM hybrid", "A2"
    if gid in (257, 258, 259, 260):
        return CNSA1, "FFDHE >= 3072 (CNSA 1.0, quantum-vulnerable)", "A2"
    if gid in (23, 29, 30):
        return WEAK, "Not CNSA approved (only P-384/P-521) - remove from preferences", "A2"
    if gid == 256:
        return WEAK, "Deprecated DH group (2048-bit) - remove", "A2"
    return WEAK, "Weak / non-approved elliptic curve - remove", "A2"


def dh_bits_rating(bits: int) -> Rating:
    if bits >= 3072:
        return CNSA1, "DH modulus >= 3072 (CNSA 1.0)", "A2"
    return WEAK, "DH modulus below 3072 bits - deprecated", "A2"


# --------------------------------------------------------------------------- TLS cipher suites

def rate_tls13_cipher(name: str) -> Rating:
    if name == "TLS_AES_256_GCM_SHA384":
        return CNSA2, "AES-256 + SHA-384 - approved in CNSA 2.0", "A2"
    return WEAK, "Not CNSA (AES-128 / ChaCha20 / SHA-256) - restrict to TLS_AES_256_GCM_SHA384", "A2"


_BROKEN = ("NULL", "EXPORT", "anon", "RC4", "_DES_", "DES40", "3DES", "_MD5", "RC2", "IDEA")
_NOT_APPROVED = ("CAMELLIA", "ARIA", "SEED", "GOST", "SM4", "CHACHA20", "AEGIS")


def rate_tls12_cipher(name: str) -> Rating:
    if any(b in name for b in _BROKEN):
        return WEAK, "Broken / export-grade cipher - disable immediately", "A2"
    kx, _, enc = name[4:].partition("_WITH_")
    if not kx.startswith(("ECDHE_", "DHE_")) or "PSK" in kx:
        return WEAK, "No forward secrecy (static RSA/DH key exchange) - disable", "A2"
    if "CBC" in enc:
        return WEAK, "CBC mode legacy suite - use AES-256-GCM", "A2"
    if any(n in enc for n in _NOT_APPROVED):
        return WEAK, "Cipher not approved in CNSA", "A2"
    if enc == "AES_256_GCM_SHA384" and kx in ("ECDHE_ECDSA", "ECDHE_RSA", "DHE_RSA"):
        return CNSA1, "CNSA 1.0 suite (with P-384 / DH>=3072, cert >=3072/P-384); move to TLS 1.3", "A2"
    return WEAK, "Not CNSA (AES-128 or SHA-256) - remove", "A2"


# --------------------------------------------------------------------------- certificates

ML_DSA_OIDS = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
               "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
SLH_DSA_PREFIX = "2.16.840.1.101.3.4.3."   # .20 - .31 SLH-DSA variants


def rate_cert_key(kind: str, bits: int = 0, curve: str = "") -> Rating:
    k = kind.upper()
    if k == "ML-DSA-87":
        return CNSA2, "ML-DSA-87 - CNSA 2.0 signature", "A3/A4"
    if k.startswith(("ML-DSA", "SLH-DSA")):
        return PQC, "PQC signature, but CNSA 2.0 requires ML-DSA-87", "A4"
    if k == "RSA":
        if bits >= 3072:
            return CNSA1, "RSA >= 3072 (CNSA 1.0, quantum-vulnerable) - plan ML-DSA-87", "A4"
        return WEAK, "RSA < 3072 - below CNSA 1.0 (2K only for legacy); reissue", "A4"
    if k == "EC":
        if curve in ("secp384r1", "secp521r1"):
            return CNSA1, "ECDSA P-384/P-521 (CNSA 1.0, quantum-vulnerable) - plan ML-DSA-87", "A4"
        return WEAK, "Curve %s not approved (only P-384/P-521) - reissue" % curve, "A4"
    if k in ("ED25519", "ED448"):
        return WEAK, "EdDSA is not approved in CNSA - reissue with P-384 / ML-DSA-87", "A4"
    if k == "DSA":
        return WEAK, "DSA is deprecated - reissue", "A4"
    return WEAK, "Unknown / non-approved key type", "A4"


def rate_cert_signature(sig_name: str) -> Rating:
    s = sig_name.lower().replace("_", "-")
    if "ml-dsa-87" in s or "mldsa87" in s:
        return CNSA2, "ML-DSA-87 signature (CNSA 2.0)", "A4"
    if "ml-dsa" in s or "slh-dsa" in s:
        return PQC, "PQC signature (not CNSA 2.0 parameter)", "A4"
    if "md5" in s or "sha1" in s or "sha-1" in s:
        return WEAK, "Broken hash in signature - reissue now", "A4"
    if "sha384" in s or "sha512" in s or "sha-384" in s or "sha-512" in s:
        return CNSA1, "SHA-384/512 classical signature (CNSA 1.0)", "A4"
    if "ed25519" in s or "ed448" in s:
        return WEAK, "EdDSA signature not approved in CNSA", "A4"
    return WEAK, "SHA-256/224 signature - CNSA requires SHA-384+", "A4"


# --------------------------------------------------------------------------- SSH

def rate_ssh_kex(name: str) -> Rating:
    n = name.lower()
    if n.startswith("mlkem1024nistp384") or n.startswith("mlkem1024-sha384"):
        return CNSA2, "ML-KEM-1024 + P-384 hybrid - CNSA 2.0 grade", "A2"
    if n.startswith(("mlkem768", "sntrup761", "mlkem")):
        return PQC, "Quantum-resistant hybrid (not CNSA 2.0 parameters) - good HNDL protection", "A2"
    if n.startswith("sntrup4591761"):
        return WEAK, "Withdrawn experimental PQ algorithm", "A5"
    if n in ("ecdh-sha2-nistp384", "ecdh-sha2-nistp521"):
        return CNSA1, "CNSA 1.0 ECDH (quantum-vulnerable) - add mlkem hybrid", "A2"
    if n in ("diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group15-sha512"):
        return CNSA1, "DH >= 3072 + SHA-512 (CNSA 1.0, quantum-vulnerable)", "A2"
    if n.startswith("curve25519") or n.startswith("curve448"):
        return WEAK, "Curve25519/448 not approved in CNSA - prefer mlkem hybrid / P-384", "A2"
    return WEAK, "Deprecated / non-approved key exchange - disable", "A2"


def rate_ssh_hostkey(name: str) -> Rating:
    n = name.lower()
    if "mldsa-87" in n or "mldsa87" in n:
        return CNSA2, "ML-DSA-87 host key (CNSA 2.0)", "A4"
    if "mldsa" in n:
        return PQC, "PQC host key (not CNSA 2.0 parameter)", "A4"
    if "nistp384" in n or "nistp521" in n:
        return CNSA1, "ECDSA P-384/P-521 (CNSA 1.0)", "A4"
    if n.startswith("rsa-sha2-512"):
        return CNSA1, "RSA/SHA-512 - CNSA 1.0 only if modulus >= 3072 (verify with ssh-keyscan)", "A4"
    if n.startswith("rsa-sha2-256"):
        return WEAK, "RSA/SHA-256 - CNSA requires SHA-384+", "A4"
    if n.startswith("ssh-rsa"):
        return WEAK, "ssh-rsa uses SHA-1 - disable", "A4"
    if "ed25519" in n or "ed448" in n:
        return WEAK, "EdDSA host key not approved in CNSA", "A4"
    if "dss" in n:
        return WEAK, "DSA host key deprecated", "A4"
    return WEAK, "Non-approved host key (e.g. P-256)", "A4"


def rate_ssh_cipher(name: str) -> Rating:
    n = name.lower()
    if n in ("aes256-gcm@openssh.com", "aes256-ctr"):
        return CNSA2, "AES-256 - approved in CNSA 2.0", "A2"
    if "cbc" in n or "arcfour" in n or "3des" in n or "blowfish" in n or "cast" in n or n == "none":
        return WEAK, "Legacy / broken cipher - disable", "A2"
    return WEAK, "Not CNSA (AES-128 / ChaCha20) - prefer aes256-gcm", "A2"


def rate_ssh_mac(name: str) -> Rating:
    n = name.lower()
    if n.startswith("hmac-sha2-512"):
        return CNSA2, "HMAC-SHA-512 (CNSA 2.0 hash)", "A2"
    if n.startswith("hmac-sha2-256"):
        return WEAK, "SHA-256 not CNSA - prefer hmac-sha2-512-etm", "A2"
    return WEAK, "Weak MAC (SHA-1 / MD5 / UMAC) - disable", "A2"


SSH_PSEUDO_ALGS = ("ext-info-", "kex-strict-", "kex-strict-s-v00@openssh.com")


def is_ssh_pseudo(name: str) -> bool:
    return name.startswith(SSH_PSEUDO_ALGS)


# --------------------------------------------------------------------------- reference text

NSA_ACTIONS = [
    ("A1", "Inventory where cryptography is currently used"),
    ("A2", "Move TLS services to TLS 1.3 with approved crypto profiles"),
    ("A3", "Stand up PQC Certificate Authorities and roots of trust"),
    ("A4", "Replace or reconfigure certificates, PKI and code signing"),
    ("A5", "Update and upgrade software / firmware to enable PQC"),
    ("A6", "Triage non-upgradable systems, isolate and monitor"),
]

CNSA2_TABLE = [
    ("AES", "FIPS 197", "256-bit keys"),
    ("ML-KEM", "FIPS 203", "ML-KEM-1024"),
    ("ML-DSA", "FIPS 204", "ML-DSA-87"),
    ("SHA", "FIPS 180-4", "SHA-384 / SHA-512"),
    ("LMS / XMSS", "NIST SP 800-208", "firmware/software signing (LMS SHA-256/192 rec.)"),
    ("SHA-3", "FIPS 202", "SHA3-384/512 internal HW integrity only"),
]

CNSA1_TABLE = [
    ("AES", "FIPS 197", "256-bit keys"),
    ("ECDH", "SP 800-56A", "P-384"),
    ("ECDSA", "FIPS 186-4", "P-384"),
    ("SHA", "FIPS 180-4", "SHA-384"),
    ("DH", "RFC 3526", ">= 3072-bit modulus"),
    ("RSA (key est.)", "SP 800-56B", ">= 3072-bit modulus"),
    ("RSA (signature)", "FIPS 186-4", ">= 3072-bit modulus"),
]

