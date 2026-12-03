"""Data model shared by scanners, policy engine and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Rating levels, best -> worst.
CNSA2 = "CNSA2"   # PQC / CNSA 2.0 approved (green)
PQC = "PQC"       # quantum-resistant (hybrid) but not CNSA 2.0 parameters (green)
CNSA1 = "CNSA1"   # classical CNSA 1.0 - acceptable interim, quantum-vulnerable (yellow)
WEAK = "WEAK"     # not approved / deprecated / broken (red)
INFO = "INFO"     # inventory information (cyan)

RATING_ORDER = {CNSA2: 0, PQC: 1, CNSA1: 2, WEAK: 3, INFO: -1}


@dataclass
class Finding:
    category: str          # Protocol, KeyExchange, Cipher, Certificate, HostKey, MAC, Product ...
    item: str              # e.g. "TLS 1.3", "X25519MLKEM768", "leaf certificate key"
    value: str             # e.g. "supported", "RSA 2048", "ecdsa-sha2-nistp384"
    rating: str
    comment: str = ""
    action: str = ""       # NSA advisory action reference, e.g. "A2"
    extra: Dict[str, Any] = field(default_factory=dict)   # structured data for CBOM export


@dataclass
class Service:
    target: str            # what the user typed / host name
    ip: str
    port: int
    proto: str = "tcp"
    service: str = "unknown"   # tls, ssh, smtp+starttls ...
    label: str = ""            # human description: "HTTPS", "SSH", "SMTP STARTTLS"
    product: str = ""          # server banner / software
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None
    duration: float = 0.0
    owner: str = ""
    internet_facing: bool = False
    # Kinds that carry crypto: tls, ssh, ike, smb, dnssec, oidc, local-file, local-system ...
    CRYPTO_KINDS = ("tls", "ssh", "ike", "smb")

    @property
    def is_crypto(self) -> bool:
        return self.service in self.CRYPTO_KINDS or self.service.endswith("starttls")

    @property
    def needs_pqc_kex(self) -> bool:
        """Services that carry a key exchange that must become post-quantum."""
        return self.service in ("tls", "ssh", "ike") or self.service.endswith("starttls")

    def priority(self) -> int:
        """Rough remediation priority (higher = sooner), per NSA Action 1 flagging guidance."""
        score = 0
        if self.internet_facing:
            score += 3
        if self.needs_pqc_kex and not self.pqc_kex:
            score += 3
        if any(f.category == "Protocol" and f.rating == WEAK for f in self.findings):
            score += 2
        if any(f.category in ("Certificate", "HostKey", "Signing") and f.rating == WEAK for f in self.findings):
            score += 1
        return score

    def add(self, *args, **kwargs) -> Finding:
        f = Finding(*args, **kwargs)
        self.findings.append(f)
        return f

    def count(self, rating: str) -> int:
        return sum(1 for f in self.findings if f.rating == rating)

    @property
    def pqc_kex(self) -> List[str]:
        return [f.item for f in self.findings
                if f.category == "KeyExchange" and f.rating in (CNSA2, PQC)]

    @property
    def worst(self) -> Optional[str]:
        graded = [f.rating for f in self.findings if f.rating != INFO]
        if not graded:
            return None
        return max(graded, key=lambda r: RATING_ORDER[r])
