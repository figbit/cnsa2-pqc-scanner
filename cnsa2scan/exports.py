"""Machine-readable exports: CycloneDX 1.6 CBOM and the NSA Action 6 mitigation plan (POA&M) CSV."""

from __future__ import annotations

import csv
import datetime as _dt
import json
import re
import uuid
from typing import Dict, List

from . import __version__
from .models import CNSA2, PQC, WEAK, Service

NIST_LEVEL = [(r"ML-?KEM-?1024|MLKEM1024|ML-DSA-87|mlkem1024", 5), (r"ML-?KEM-?768|MLKEM768|ML-DSA-65|mlkem768", 3),
              (r"ML-?KEM-?512|MLKEM512|ML-DSA-44", 1), (r"sntrup761", 2), (r"AES.?256|aes256", 5),
              (r"AES.?128|aes128", 1)]
PRIMITIVE = {"KeyExchange": "kem", "Cipher": "ae", "MAC": "mac", "HostKey": "signature", "Signing": "signature",
             "Certificate": "signature", "Key": "signature", "Identity": "signature", "TrustStore": "signature"}


def _level(text: str, rating: str) -> int:
    for rx, lvl in NIST_LEVEL:
        if re.search(rx, text, re.I):
            if rating in (CNSA2, PQC) or "AES" in text.upper():
                return lvl
    return 0


def _location(s: Service) -> str:
    if s.proto in ("file", "local"):
        return s.target
    return "%s:%d/%s" % (s.target if s.target == s.ip else "%s(%s)" % (s.target, s.ip), s.port, s.proto)


def export_cbom(results: List[Service], path: str) -> None:
    components: Dict[str, dict] = {}
    for s in results:
        loc = _location(s)
        if s.service in ("tls", "ssh", "ike", "smb") or s.service.endswith("starttls"):
            ref = "protocol:%s" % loc
            versions = [f.item for f in s.findings if f.category == "Protocol" and f.value in ("supported", "ENABLED",
                                                                                              "highest dialect")]
            suites = [f.item for f in s.findings if f.category == "Cipher"]
            components[ref] = {
                "type": "cryptographic-asset", "bom-ref": ref, "name": "%s @ %s" % (s.label or s.service, loc),
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                    "type": {"tls": "tls", "ssh": "ssh", "ike": "ikev2", "smb": "other"}.get(s.service, "tls"),
                    "version": ", ".join(versions)[:200],
                    "cipherSuites": [{"name": n} for n in suites[:100]]}},
                "properties": [{"name": "cnsa2scan:product", "value": s.product or ""},
                               {"name": "cnsa2scan:owner", "value": s.owner or ""},
                               {"name": "cnsa2scan:internetFacing", "value": str(s.internet_facing).lower()}],
            }
        for f in s.findings:
            if f.category in ("Verdict", "Preference", "Exposure", "Product", "Protocol") or f.rating == "INFO":
                continue
            name = f.item.strip()
            if f.category in ("Certificate", "Signing", "TrustStore", "Key") and f.value:
                name = "%s %s" % (name, f.value)
            ref = "algo:%s:%s" % (name, f.rating)
            comp = components.setdefault(ref, {
                "type": "cryptographic-asset", "bom-ref": ref, "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                    "primitive": PRIMITIVE.get(f.category, "other"),
                    "nistQuantumSecurityLevel": _level(name + " " + f.value, f.rating)}},
                "properties": [{"name": "cnsa2scan:rating", "value": f.rating},
                               {"name": "cnsa2scan:comment", "value": f.comment},
                               {"name": "cnsa2scan:nsaAction", "value": f.action}],
                "evidence": {"occurrences": []},
            })
            occ = comp["evidence"]["occurrences"]
            if len(occ) < 500 and {"location": loc} not in occ:
                occ.append({"location": loc})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:%s" % uuid.uuid4(), "version": 1,
        "metadata": {"timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "cnsa2scan", "version": __version__}]},
                     "properties": [{"name": "cnsa2scan:policy", "value": "NSA CNSA 2.0 / CNSA 1.0 (CNSS Policy 15)"}]},
        "components": list(components.values()),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)


def _proposed_path(s: Service) -> str:
    steps = []
    red = [f for f in s.findings if f.rating == WEAK]
    if s.service == "tls" or s.service.endswith("starttls"):
        if any(f.item == "TLS 1.3" for f in red):
            steps.append("Upgrade/enable TLS 1.3")
        if not s.pqc_kex:
            steps.append("Enable SecP384r1MLKEM1024 / X25519MLKEM768 (RFC 10024)")
        if any(f.category == "Protocol" and f.item in ("TLS 1.0", "TLS 1.1", "SSL 3.0") for f in red):
            steps.append("Disable TLS 1.0/1.1/SSL")
        if any(f.category == "Cipher" for f in red):
            steps.append("Restrict ciphers to AES-256-GCM-SHA384")
    if s.service == "ssh":
        if not s.pqc_kex:
            steps.append("Upgrade OpenSSH >= 9.9 and enable mlkem768x25519-sha256 / mlkem1024nistp384")
        if any(f.category in ("Cipher", "MAC", "KeyExchange") for f in red):
            steps.append("Remove non-CNSA kex/ciphers/MACs")
    if s.service == "ike":
        if any(f.item == "IKEv1" for f in red):
            steps.append("Disable IKEv1")
        if not s.pqc_kex:
            steps.append("Enable RFC 9370 ML-KEM-1024 ADDKE or RFC 8784 PPK")
        if any("22-24" in f.comment or f.category == "KeyExchange" for f in red):
            steps.append("Remove weak DH groups (incl. 22-24)")
    if s.service == "smb" and red:
        steps.append("Disable SMB1, require SMB 3.1.1 AES-256-GCM + signing")
    if any(f.category in ("Certificate", "Signing", "Identity", "Key", "HostKey") for f in red):
        steps.append("Reissue keys/certs with P-384 / RSA-3072+ now, ML-DSA-87 when supported")
    if any(f.category == "Product" for f in red):
        steps.append("Update software/firmware for PQC (vendor engagement if no update)")
    if any(f.item.startswith("cleartext") for f in red):
        steps.append("Move service behind TLS 1.3")
    return "; ".join(steps) or "Review"


PLAN_FIELDS = ["priority", "system", "ip", "port", "service", "product", "owner", "internet_facing",
               "mission_criticality", "affected_algorithms", "pqc_key_exchange", "proposed_path",
               "isolation_measures", "milestone_date", "status"]


def export_plan(results: List[Service], path: str) -> None:
    rows = []
    for s in results:
        red = [f for f in s.findings if f.rating == WEAK and f.category != "Verdict"]
        if not red:
            continue
        rows.append([s.priority(), s.target, s.ip, s.port, s.label or s.service, s.product, s.owner,
                     "yes" if s.internet_facing else "no", "",
                     "; ".join(sorted({("%s %s" % (f.item.strip(), f.value)).strip() for f in red}))[:1000],
                     ", ".join(sorted(set(s.pqc_kex))) or ("NONE" if s.needs_pqc_kex else "n/a"),
                     _proposed_path(s), "", "", "open"])
    rows.sort(key=lambda r: -r[0])
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(PLAN_FIELDS)
        w.writerows(rows)


