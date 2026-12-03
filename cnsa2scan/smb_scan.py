"""SMB (TCP 445) analysis: SMB1 exposure, SMB2/3 dialects, SMB 3.1.1 encryption & signing algorithms.

Uses only the unauthenticated NEGOTIATE exchange.
"""

from __future__ import annotations

import os
import socket
import struct
from typing import Dict, List, Optional

from .models import CNSA1, CNSA2, INFO, WEAK, Service

DIALECTS = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2", 0x0311: "SMB 3.1.1"}
CIPHERS = {1: "AES-128-CCM", 2: "AES-128-GCM", 3: "AES-256-CCM", 4: "AES-256-GCM"}
SIGNING = {0: "HMAC-SHA256", 1: "AES-CMAC", 2: "AES-GMAC"}


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def _nbss(payload: bytes) -> bytes:
    return struct.pack("!I", len(payload)) + payload


def _read_nbss(sock: socket.socket) -> bytes:
    hdr = _recv_exact(sock, 4)
    return _recv_exact(sock, struct.unpack("!I", hdr)[0] & 0xFFFFFF)


def _ctx(ctype: int, data: bytes) -> bytes:
    return struct.pack("<HHI", ctype, len(data), 0) + data


def build_negotiate(dialects: List[int], ciphers: List[int], signing: List[int]) -> bytes:
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"\x00" * 16)
    ctxs = [_ctx(1, struct.pack("<HHH", 1, 32, 1) + os.urandom(32))]           # preauth integrity: SHA-512
    if ciphers:
        ctxs.append(_ctx(2, struct.pack("<H", len(ciphers)) + b"".join(struct.pack("<H", c) for c in ciphers)))
    if signing:
        ctxs.append(_ctx(8, struct.pack("<H", len(signing)) + b"".join(struct.pack("<H", s) for s in signing)))
    dial = b"".join(struct.pack("<H", d) for d in dialects)
    fixed_len = 36
    ctx_offset = 64 + fixed_len + len(dial)
    pad = (8 - ctx_offset % 8) % 8
    ctx_offset += pad
    body = struct.pack("<HHHHI16sIHH", 36, len(dialects), 0x01, 0, 0x7F, os.urandom(16),
                       ctx_offset if 0x0311 in dialects else 0, len(ctxs) if 0x0311 in dialects else 0, 0)
    blob = b""
    if 0x0311 in dialects:
        for i, c in enumerate(ctxs):
            blob += c
            if i < len(ctxs) - 1:
                blob += b"\x00" * ((8 - len(c) % 8) % 8)
    return _nbss(header + body + dial + (b"\x00" * pad + blob if blob else b""))


def parse_negotiate(resp: bytes) -> Dict[str, object]:
    out: Dict[str, object] = {}
    if resp[:4] != b"\xfeSMB" or len(resp) < 64 + 64:
        return out
    status = struct.unpack_from("<I", resp, 8)[0]
    out["status"] = status
    if status != 0:
        return out
    b = 64
    sec_mode, dialect, ctx_count = struct.unpack_from("<HHH", resp, b + 2)
    out["dialect"] = dialect
    out["signing_required"] = bool(sec_mode & 0x02)
    caps = struct.unpack_from("<I", resp, b + 24)[0]
    out["encryption_cap"] = bool(caps & 0x40)
    ctx_off = struct.unpack_from("<I", resp, b + 60)[0]
    p = ctx_off
    for _ in range(ctx_count):
        if p + 8 > len(resp):
            break
        ctype, dlen = struct.unpack_from("<HH", resp, p)
        data = resp[p + 8:p + 8 + dlen]
        if ctype == 2 and len(data) >= 2:
            n = struct.unpack_from("<H", data, 0)[0]
            out["ciphers"] = [struct.unpack_from("<H", data, 2 + 2 * i)[0] for i in range(n)]
        elif ctype == 8 and len(data) >= 2:
            n = struct.unpack_from("<H", data, 0)[0]
            out["signing"] = [struct.unpack_from("<H", data, 2 + 2 * i)[0] for i in range(n)]
        p += 8 + dlen
        p += (8 - p % 8) % 8
    return out


def _negotiate(ip: str, port: int, timeout: float, dialects: List[int], ciphers: List[int],
               signing: List[int]) -> Optional[Dict[str, object]]:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_negotiate(dialects, ciphers, signing))
            return parse_negotiate(_read_nbss(s))
    except Exception:
        return None


def smb1_enabled(ip: str, port: int, timeout: float) -> bool:
    dialect = b"\x02NT LM 0.12\x00"
    hdr = struct.pack("<4sBIBHH8sHHHHH", b"\xffSMB", 0x72, 0, 0x18, 0xC853, 0, b"\x00" * 8, 0, 0, 0, 0, 0)
    body = b"\x00" + struct.pack("<H", len(dialect)) + dialect
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(_nbss(hdr + body))
            resp = _read_nbss(s)
            return resp[:4] == b"\xffSMB" and struct.unpack_from("<I", resp, 5)[0] == 0
    except Exception:
        return False


def analyze_smb(ip: str, port: int, timeout: float, svc: Service) -> bool:
    base = _negotiate(ip, port, timeout, list(DIALECTS), [4, 3, 2, 1], [2, 1, 0])
    if not base or "dialect" not in base:
        return False
    svc.service, svc.label = "smb", "SMB"
    d = int(base["dialect"])  # type: ignore[arg-type]
    if d == 0x0311:
        svc.add("Protocol", DIALECTS[d], "highest dialect", CNSA1,
                "SMB 3.1.1 supports AES-256-GCM; auth keys still from NTLM/Kerberos (classical)", "A2/A5")
    else:
        svc.add("Protocol", DIALECTS.get(d, hex(d)), "highest dialect", WEAK,
                "No SMB 3.1.1 - no AES-256 / pre-auth integrity; upgrade", "A5")
    if smb1_enabled(ip, port, timeout):
        svc.add("Protocol", "SMB1", "ENABLED", WEAK, "SMB1 is obsolete and insecure (no encryption) - disable", "A2/A6")
    svc.add("Protocol", "signing required", "yes" if base.get("signing_required") else "no",
            INFO if base.get("signing_required") else WEAK,
            "Server enforces message signing" if base.get("signing_required") else
            "Signing not required - relay/tampering risk", "A2")
    if d == 0x0311:
        for cid, name in CIPHERS.items():
            r = _negotiate(ip, port, timeout, [0x0311], [cid], [2, 1, 0])
            if r and r.get("ciphers") == [cid]:
                if cid == 4:
                    rating, comment = CNSA2, "AES-256-GCM - approved in CNSA 2.0"
                elif cid == 3:
                    rating, comment = CNSA2, "AES-256-CCM - AES-256 approved in CNSA 2.0"
                else:
                    rating, comment = WEAK, "AES-128 not CNSA - require AES-256-GCM"
                svc.add("Cipher", "SMB encryption " + name, "accepted", rating, comment, "A2")
        for sid, name in SIGNING.items():
            r = _negotiate(ip, port, timeout, [0x0311], [4, 2], [sid])
            if r and r.get("signing") == [sid]:
                svc.add("MAC", "SMB signing " + name, "accepted", WEAK if sid == 0 else INFO,
                        "HMAC-SHA256 not CNSA" if sid == 0 else "AES-based signing (key from session auth)", "A2")
    return True
