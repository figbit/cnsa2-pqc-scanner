"""Product / version hints (NSA Action 1: make/model/patch level; Action 5: update to enable PQC)."""

from __future__ import annotations

import re
from typing import Optional, Tuple

from .models import CNSA1, INFO, WEAK, Service


def _ver(s: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def openssh(banner: str) -> Optional[Tuple[str, str, str]]:
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
    if not m:
        return None
    v = (int(m.group(1)), int(m.group(2)))
    name = "OpenSSH %d.%d" % v
    if v >= (10, 0):
        return name, INFO, "ML-KEM hybrid (mlkem768x25519) is the default kex"
    if v >= (9, 9):
        return name, INFO, "mlkem768x25519-sha256 available; upgrade to 10.x makes it default"
    if v >= (8, 5):
        return name, CNSA1, "Only sntrup761 hybrid available; upgrade to >= 9.9 for ML-KEM"
    return name, WEAK, "No post-quantum key exchange in this version - upgrade OpenSSH (>= 9.9)"


def dropbear(banner: str) -> Optional[Tuple[str, str, str]]:
    m = re.search(r"dropbear_(\d{4})\.(\d+)", banner, re.I)
    if not m:
        return None
    v = (int(m.group(1)), int(m.group(2)))
    if v >= (2025, 87):
        return "Dropbear %d.%d" % v, INFO, "ML-KEM / sntrup hybrid kex available"
    return "Dropbear %d.%d" % v, WEAK, "No ML-KEM kex - upgrade Dropbear (>= 2025.87)"


def openssl(server_header: str) -> Optional[Tuple[str, str, str]]:
    m = re.search(r"OpenSSL/(\d+\.\d+(?:\.\d+)?)", server_header)
    if not m:
        return None
    v = _ver(m.group(1))
    name = "OpenSSL " + m.group(1)
    if v >= (3, 5):
        return name, INFO, "Native ML-KEM / ML-DSA support (OpenSSL 3.5+)"
    if v >= (3, 0):
        return name, CNSA1, "No native PQC - upgrade to OpenSSL >= 3.5 (or oqs-provider)"
    return name, WEAK, "End-of-life OpenSSL without PQC - upgrade"


def add_product_findings(svc: Service, text: str) -> None:
    if not text:
        return
    for check in (openssh, dropbear, openssl):
        res = check(text)
        if res:
            name, rating, comment = res
            svc.add("Product", name, "detected", rating, comment, "A5")
