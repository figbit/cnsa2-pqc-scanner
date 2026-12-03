"""DNSSEC analysis: find the zone of a host name and grade its DNSKEY signing algorithms."""

from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
from typing import List, Optional, Tuple

from .models import CNSA1, INFO, WEAK, Service

ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
        10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}


def system_resolvers() -> List[str]:
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1].split("%")[0])
    except OSError:
        pass
    if not servers and os.name == "nt":
        try:
            out = subprocess.run(["nslookup", "localhost"], capture_output=True, text=True, timeout=8).stdout
            m = re.search(r"Address(?:es)?:\s*([0-9a-fA-F.:]+)", out)
            if m:
                servers.append(m.group(1))
        except Exception:
            pass
    return servers


def _qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        enc = label.encode("idna") if label else b""
        out += bytes([len(enc)]) + enc
    return out + b"\x00"


def build_query(name: str, qtype: int, qid: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0120, 1, 0, 0, 1)      # RD + AD
    question = _qname(name) + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0x00008000, 0)  # EDNS0, DO bit
    return header + question + opt


def _skip_name(msg: bytes, p: int) -> int:
    while p < len(msg):
        ln = msg[p]
        if ln == 0:
            return p + 1
        if ln & 0xC0 == 0xC0:
            return p + 2
        p += 1 + ln
    return p


def parse_dnskeys(msg: bytes) -> Tuple[List[Tuple[int, int, int]], bool]:
    """Return ([(flags, algorithm, key_bits)], authenticated_data_flag)."""
    if len(msg) < 12:
        return [], False
    _qid, flags, qd, an, _ns, _ar = struct.unpack_from("!HHHHHH", msg, 0)
    ad = bool(flags & 0x0020)
    p = 12
    for _ in range(qd):
        p = _skip_name(msg, p) + 4
    keys = []
    for _ in range(an):
        p = _skip_name(msg, p)
        rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", msg, p)
        p += 10
        rdata = msg[p:p + rdlen]
        p += rdlen
        if rtype == 48 and len(rdata) >= 4:
            kflags, _proto, alg = struct.unpack_from("!HBB", rdata, 0)
            key = rdata[4:]
            bits = len(key) * 8
            if alg in (5, 7, 8, 10) and key:
                elen = key[0]
                off = 1
                if elen == 0 and len(key) > 3:
                    elen = struct.unpack_from("!H", key, 1)[0]
                    off = 3
                bits = (len(key) - off - elen) * 8
            keys.append((kflags, alg, bits))
    return keys, ad


def query(server: str, name: str, qtype: int, timeout: float) -> Optional[bytes]:
    qid = struct.unpack("!H", os.urandom(2))[0]
    pkt = build_query(name, qtype, qid)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pkt, (server, 53))
            data, _ = s.recvfrom(65535)
        if len(data) > 3 and data[2] & 0x02:                       # truncated -> TCP
            with socket.create_connection((server, 53), timeout=timeout) as t:
                t.sendall(struct.pack("!H", len(pkt)) + pkt)
                ln = struct.unpack("!H", t.recv(2))[0]
                data = b""
                while len(data) < ln:
                    chunk = t.recv(ln - len(data))
                    if not chunk:
                        break
                    data += chunk
        return data
    except OSError:
        return None


def rate_alg(alg: int, bits: int) -> Tuple[str, str]:
    if alg == 14:
        return CNSA1, "ECDSA P-384 / SHA-384 (CNSA 1.0, quantum-vulnerable); no PQC DNSSEC algorithm is standardised yet"
    if alg == 10:
        if bits >= 3072:
            return CNSA1, "RSA >= 3072 / SHA-512 (CNSA 1.0, quantum-vulnerable)"
        return WEAK, "RSA < 3072 - below CNSA 1.0"
    if alg in (5, 7, 1, 3, 6):
        return WEAK, "SHA-1 / MD5 / DSA based - deprecated (RFC 8624), roll the algorithm"
    if alg == 8:
        return WEAK, "RSA/SHA-256 - not CNSA (needs SHA-384+, >= 3072 bits)"
    if alg == 13:
        return WEAK, "ECDSA P-256 - not CNSA (P-384 required)"
    if alg in (15, 16):
        return WEAK, "EdDSA - not approved in CNSA"
    return WEAK, "Unknown / non-approved algorithm"


def analyze_dnssec(host: str, timeout: float = 3.0, server: Optional[str] = None) -> Optional[Service]:
    servers = [server] if server else system_resolvers()
    if not servers or not re.search(r"[A-Za-z]", host):
        return None
    labels = host.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        zone = ".".join(labels[i:])
        msg = None
        for srv in servers[:2]:
            msg = query(srv, zone, 48, timeout)
            if msg:
                break
        if not msg:
            return None
        keys, ad = parse_dnskeys(msg)
        if not keys:
            continue
        svc = Service(target=zone, ip=zone, port=53, proto="dns", service="dnssec",
                      label="DNSSEC zone %s" % zone)
        svc.add("Signing", "DNSSEC", "signed zone", INFO,
                "Resolver validated (AD bit)" if ad else "Resolver did not set AD (not validated)", "A1")
        for kflags, alg, bits in sorted(set(keys)):
            role = "KSK" if kflags & 0x0001 else "ZSK"
            rating, comment = rate_alg(alg, bits)
            svc.add("Signing", "%s %s" % (role, ALGS.get(alg, "alg-%d" % alg)), "%d-bit" % bits if alg in (5, 7, 8, 10)
                    else ALGS.get(alg, str(alg)), rating, comment, "A4")
        return svc
    zone = ".".join(labels[-2:])
    svc = Service(target=zone, ip=zone, port=53, proto="dns", service="dnssec", label="DNSSEC zone %s" % zone)
    svc.add("Signing", "DNSSEC", "not enabled", INFO,
            "Zone is unsigned - no DNS data authenticity (not a PQC issue, but record it)", "A1")
    return svc
