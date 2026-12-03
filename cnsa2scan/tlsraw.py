"""Minimal raw TLS ClientHello engine (no crypto needed).

The same technique testssl.sh and sslyze use: craft a ClientHello that offers
exactly what we want to test, read the plaintext ServerHello / HelloRetryRequest
/ Certificate / ServerKeyExchange and learn what the server accepts. This works
for post-quantum groups (ML-KEM, X25519MLKEM768 ...) even when the local
OpenSSL/Python has no PQC support, because an *empty* key_share forces a TLS 1.3
server to answer with a HelloRetryRequest naming the group it picked.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence

from .iana_data import CIPHER_SUITES
from .net import Endpoint

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

TLS13_CIPHERS = [0x1302, 0x1301, 0x1303, 0x1304, 0x1305]
LEGACY_CIPHERS = [c for c in CIPHER_SUITES if c >> 8 != 0x13]

SIG_ALGS = [0x0906, 0x0905, 0x0904,                     # ML-DSA-87/65/44
            0x0503, 0x0603, 0x0403, 0x0807, 0x0808,     # ECDSA, EdDSA
            0x0805, 0x0806, 0x0804, 0x080a, 0x080b, 0x0809,  # RSA-PSS
            0x0501, 0x0601, 0x0401, 0x0201, 0x0203, 0x0301, 0x0303, 0x0402, 0x0502, 0x0602, 0x0202]

TLS13_GROUPS_TO_TEST = [514, 4589, 4591, 513, 4588, 4587, 512, 4585, 4586, 25497, 25498,
                        24, 25, 23, 29, 30, 256, 257, 258, 259, 260]
CLASSIC_GROUPS = [24, 25, 23, 29, 30, 21, 19, 22, 26, 27, 28, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                  13, 14, 15, 16, 17, 18, 20]
ALL_TLS13_OFFER = [4589, 514, 4588, 4587, 513, 4591, 24, 25, 23, 29, 30, 256, 257, 258, 259, 260]


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("!H", b, o)[0]


def _ext(etype: int, data: bytes) -> bytes:
    return struct.pack("!HH", etype, len(data)) + data


def _u16list(values: Iterable[int]) -> bytes:
    body = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(body)) + body


def build_client_hello(sni: Optional[str], version: int, ciphers: Sequence[int],
                       groups: Sequence[int] = (), tls13: bool = False) -> bytes:
    """Build a full TLS record containing a ClientHello.

    version: legacy protocol version for <= TLS 1.2 tests (0x0300 .. 0x0303).
    tls13:   offer only TLS 1.3 through supported_versions with an empty key_share.
    """
    exts = b""
    if version != 0x0300 or tls13:
        if sni:
            name = sni.encode("idna") if not sni.isascii() else sni.encode()
            entry = b"\x00" + struct.pack("!H", len(name)) + name
            exts += _ext(0, struct.pack("!H", len(entry)) + entry)
        if groups:
            exts += _ext(10, _u16list(groups))
        exts += _ext(11, b"\x01\x00")
        exts += _ext(13, _u16list(SIG_ALGS))
        exts += _ext(23, b"")          # extended_master_secret
        exts += _ext(35, b"")          # session_ticket
        exts += _ext(0xFF01, b"\x00")  # renegotiation_info
        if tls13:
            exts += _ext(43, b"\x02\x03\x04")   # supported_versions: TLS 1.3 only
            exts += _ext(45, b"\x01\x01")       # psk_key_exchange_modes
            exts += _ext(51, b"\x00\x00")       # key_share: empty -> forces HRR
    session_id = os.urandom(32)
    body = struct.pack("!H", 0x0303 if tls13 else version) + os.urandom(32)
    body += bytes([len(session_id)]) + session_id + _u16list(ciphers) + b"\x01\x00"
    if exts:
        # Work around middleboxes that hang on ClientHellos of 256..511 bytes (RFC 7685).
        hs_len = 4 + len(body) + 2 + len(exts)
        if 256 <= hs_len < 512:
            exts += _ext(21, b"\x00" * max(0, 512 - hs_len - 4))
        body += struct.pack("!H", len(exts)) + exts
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record_version = 0x0300 if version == 0x0300 and not tls13 else 0x0301
    return struct.pack("!BHH", 22, record_version, len(handshake)) + handshake


@dataclass
class ServerReply:
    ok: bool = False                 # a ServerHello (or HRR) was received
    version: int = 0                 # negotiated version (supported_versions aware)
    cipher: int = 0
    hrr: bool = False
    group: int = 0                   # TLS 1.3 HRR/SH key_share group
    ske_curve: int = 0               # TLS 1.2 ECDHE ServerKeyExchange named curve
    dh_bits: int = 0                 # TLS 1.2 DHE prime size
    certs: List[bytes] = field(default_factory=list)
    alert: int = -1
    error: str = ""


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def _parse_server_hello(body: bytes, reply: ServerReply) -> None:
    reply.ok = True
    reply.version = _u16(body, 0)
    reply.hrr = body[2:34] == HRR_RANDOM
    p = 34
    sid_len = body[p]
    p += 1 + sid_len
    reply.cipher = _u16(body, p)
    p += 3
    if p + 2 > len(body):
        return
    end = p + 2 + _u16(body, p)
    p += 2
    while p + 4 <= end:
        etype, elen = _u16(body, p), _u16(body, p + 2)
        data = body[p + 4:p + 4 + elen]
        if etype == 43 and elen == 2:
            reply.version = _u16(data, 0)
        elif etype == 51 and elen >= 2:
            reply.group = _u16(data, 0)
        p += 4 + elen


def _parse_certificates(body: bytes) -> List[bytes]:
    certs = []
    total = int.from_bytes(body[0:3], "big")
    p, end = 3, 3 + total
    while p + 3 <= end:
        ln = int.from_bytes(body[p:p + 3], "big")
        certs.append(body[p + 3:p + 3 + ln])
        p += 3 + ln
    return certs


def _parse_ske(body: bytes, cipher: int, reply: ServerReply) -> None:
    name = CIPHER_SUITES.get(cipher, "")
    if "_ECDHE_" in name and body[:1] == b"\x03":
        reply.ske_curve = _u16(body, 1)
    elif "_DHE_" in name and len(body) > 2:
        plen = _u16(body, 0)
        prime = body[2:2 + plen].lstrip(b"\x00")
        reply.dh_bits = len(prime) * 8


def read_reply(sock: socket.socket, want_certs: bool = True) -> ServerReply:
    reply = ServerReply()
    hs_buf = b""
    try:
        while True:
            header = _recv_exact(sock, 5)
            ctype, _rv, length = struct.unpack("!BHH", header)
            if ctype not in (20, 21, 22, 23) or length > 18432:
                reply.error = "not TLS"
                return reply
            payload = _recv_exact(sock, length)
            if ctype == 21:
                reply.alert = payload[1] if len(payload) > 1 else 0
                return reply
            if ctype != 22:
                return reply
            hs_buf += payload
            while len(hs_buf) >= 4:
                mtype = hs_buf[0]
                mlen = int.from_bytes(hs_buf[1:4], "big")
                if len(hs_buf) < 4 + mlen:
                    break
                body, hs_buf = hs_buf[4:4 + mlen], hs_buf[4 + mlen:]
                if mtype == 2:
                    _parse_server_hello(body, reply)
                    if reply.hrr or reply.version == 0x0304 or not want_certs:
                        return reply
                elif mtype == 11:
                    reply.certs = _parse_certificates(body)
                elif mtype == 12:
                    _parse_ske(body, reply.cipher, reply)
                elif mtype == 14:
                    return reply
    except (socket.timeout, ConnectionError, OSError, IndexError, struct.error) as exc:
        if not reply.ok:
            reply.error = type(exc).__name__
    return reply


def probe(ep: Endpoint, version: int, ciphers: Sequence[int], groups: Sequence[int] = (),
          tls13: bool = False, want_certs: bool = False) -> ServerReply:
    try:
        sock = ep.connect()
    except Exception as exc:
        return ServerReply(error="connect: %s" % exc)
    try:
        sock.sendall(build_client_hello(ep.sni, version, ciphers, groups, tls13))
        return read_reply(sock, want_certs)
    except OSError as exc:
        return ServerReply(error=str(exc))
    finally:
        try:
            sock.close()
        except OSError:
            pass
