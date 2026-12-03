"""IPsec / IKE analysis (UDP 500 and 4500 NAT-T).

IKEv2: sends IKE_SA_INIT requests (like ike-scan) and reads the responder's choice.
  * a supported transform set returns an SA payload naming the chosen transforms
  * a different preferred DH group returns INVALID_KE_PAYLOAD with that group
  * nothing acceptable returns NO_PROPOSAL_CHOSEN
  It enumerates DH groups (incl. the deprecated groups 22-24 named in the NSA
  advisory), RFC 9370 additional key exchanges with ML-KEM-512/768/1024
  (RFC-ietf-ipsecme-ikev2-mlkem), RFC 8784 post-quantum preshared keys (USE_PPK),
  RFC 9242 IKE_INTERMEDIATE support, encryption / PRF / integrity algorithms and
  the signature hash algorithms used for authentication (RFC 7427).
IKEv1: Main Mode probe; any answer means deprecated IKEv1 is enabled (RFC 9395).
No authentication is attempted and no tunnel is ever established.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .models import CNSA1, CNSA2, INFO, PQC, WEAK, Service

# --------------------------------------------------------------------------- IANA IKEv2 registries

ENCR = {3: "3DES", 2: "DES", 12: "AES-CBC", 13: "AES-CTR", 18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16",
        28: "CHACHA20-POLY1305", 23: "CAMELLIA-CBC"}
PRF = {1: "HMAC-MD5", 2: "HMAC-SHA1", 4: "AES128-XCBC", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384", 7: "HMAC-SHA2-512",
       8: "AES128-CMAC"}
INTEG = {1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 5: "AES-XCBC-96", 12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192",
         14: "HMAC-SHA2-512-256"}
DH = {1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
      17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384", 21: "ECP-521", 22: "MODP-1024-160 (grp 22)",
      23: "MODP-2048-224 (grp 23)", 24: "MODP-2048-256 (grp 24)", 25: "ECP-192", 26: "ECP-224", 27: "brainpoolP224r1",
      28: "brainpoolP256r1", 29: "brainpoolP384r1", 30: "brainpoolP512r1", 31: "Curve25519", 32: "Curve448",
      35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
SIG_HASH = {1: "SHA1", 2: "SHA2-256", 3: "SHA2-384", 4: "SHA2-512", 5: "Identity"}

MODP_BYTES = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024, 22: 128, 23: 256, 24: 256}
ECP_BYTES = {19: 64, 20: 96, 21: 132, 25: 48, 26: 56, 27: 56, 28: 64, 29: 96, 30: 128, 31: 32, 32: 56}

DH_TEST_ORDER = [20, 21, 16, 15, 17, 18, 19, 14, 31, 32, 28, 29, 30, 2, 5, 1, 22, 23, 24, 25, 26]
N_NO_PROPOSAL, N_INVALID_KE, N_COOKIE = 14, 17, 16390
N_USE_PPK, N_FRAG, N_SIGHASH, N_INTERMEDIATE, N_USE_PPK_INT = 16435, 16430, 16431, 16438, 16445
ADDKE_TYPE = 6

KNOWN_VIDS = {
    "882fe56d6fd20dbc2251613b2ebe5beb": "strongSwan",
    "4048b7d56ebce88525e7de7f00d6c2d3": "IKE Fragmentation",
    "4a131c81070358455c5728f20e95452f": "RFC 3947 NAT-T",
    "afcad71368a1f1c96b8696fc77570100": "Dead Peer Detection",
    "1e2b516905991c7d7c96fcbfb587e461": "XAUTH",
    "12f5f28c457168a9702d9fe274cc0100": "Cisco Unity",
    "1f07f70eaa6514d3b0fa96542a500100": "Cisco FlexVPN",
    "fb1de3cdf341b7ea16b7e5be0855f120": "Microsoft Windows (MS-NegDiscCap)",
    "01528bbbc00696121849ab9a1c5b2a5100000001": "Microsoft Windows",
    "4865617274426561745f4e6f74696679": "Heartbeat Notify (Fortinet/Palo Alto)",
}


# --------------------------------------------------------------------------- key exchange payload data

def _ke_data(group: int) -> bytes:
    if group in MODP_BYTES:
        return b"\x7f" + os.urandom(MODP_BYTES[group] - 1)      # 1 < y < p-1 for all MODP primes (start with 0xFF..)
    if group in (31, 32):
        return os.urandom(ECP_BYTES[group])
    try:
        from cryptography.hazmat.primitives.asymmetric import ec

        curves = {19: ec.SECP256R1, 20: ec.SECP384R1, 21: ec.SECP521R1, 25: ec.SECP192R1, 26: ec.SECP224R1,
                  28: ec.BrainpoolP256R1, 29: ec.BrainpoolP384R1, 30: ec.BrainpoolP512R1}
        if group in curves:
            nums = ec.generate_private_key(curves[group]()).public_key().public_numbers()
            size = ECP_BYTES[group] // 2
            return nums.x.to_bytes(size, "big") + nums.y.to_bytes(size, "big")
    except Exception:
        pass
    return os.urandom(ECP_BYTES.get(group, 64))


# --------------------------------------------------------------------------- IKEv2 encoding

Transform = Tuple[int, int, int]   # (type, id, keylen or 0)


def _transform(ttype: int, tid: int, keylen: int, last: bool) -> bytes:
    attrs = struct.pack("!HH", 0x800E, keylen) if keylen else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(num: int, transforms: Sequence[Transform], last: bool) -> bytes:
    body = b"".join(_transform(t, i, k, idx == len(transforms) - 1) for idx, (t, i, k) in enumerate(transforms))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def _payloads(chain: List[Tuple[int, bytes]]) -> Tuple[int, bytes]:
    """chain = [(type, body)] -> (first type, encoded payloads with generic headers)."""
    out = b""
    for idx, (ptype, body) in enumerate(chain):
        nxt = chain[idx + 1][0] if idx + 1 < len(chain) else 0
        out += struct.pack("!BBH", nxt, 0, 4 + len(body)) + body
    return (chain[0][0] if chain else 0), out


def _notify(ntype: int, data: bytes = b"") -> Tuple[int, bytes]:
    return 41, struct.pack("!BBH", 0, 0, ntype) + data


def build_sa_init(spi: bytes, proposals: List[List[Transform]], ke_group: int,
                  cookie: Optional[bytes] = None) -> bytes:
    sa = b"".join(_proposal(i + 1, p, i == len(proposals) - 1) for i, p in enumerate(proposals))
    chain: List[Tuple[int, bytes]] = []
    if cookie:
        chain.append(_notify(N_COOKIE, cookie))
    chain += [(33, sa), (34, struct.pack("!HH", ke_group, 0) + _ke_data(ke_group)), (40, os.urandom(32)),
              _notify(N_SIGHASH, struct.pack("!HHH", 2, 3, 4)), _notify(N_FRAG), _notify(N_INTERMEDIATE),
              _notify(N_USE_PPK)]
    first, body = _payloads(chain)
    return spi + b"\x00" * 8 + struct.pack("!BBBBII", first, 0x20, 34, 0x08, 0, 28 + len(body)) + body


@dataclass
class IkeReply:
    answered: bool = False
    version: int = 0
    chosen: List[Transform] = field(default_factory=list)
    notifies: Dict[int, bytes] = field(default_factory=dict)
    vendor_ids: List[str] = field(default_factory=list)

    @property
    def accepted(self) -> bool:
        return bool(self.chosen)

    @property
    def invalid_ke(self) -> int:
        d = self.notifies.get(N_INVALID_KE, b"")
        return struct.unpack("!H", d[:2])[0] if len(d) >= 2 else 0


def parse_v2(data: bytes) -> IkeReply:
    r = IkeReply(answered=True)
    if len(data) < 28:
        return r
    nxt, ver = data[16], data[17]
    r.version = ver >> 4
    p = 28
    while nxt and p + 4 <= len(data):
        ptype = nxt
        nxt, _crit, plen = struct.unpack_from("!BBH", data, p)
        if plen < 4:
            break
        body = data[p + 4:p + plen]
        if ptype == 33 and len(body) >= 8:                      # SA -> first proposal
            ntrans = body[7]
            q = 8 + body[6]
            for _ in range(ntrans):
                if q + 8 > len(body):
                    break
                tlen = struct.unpack_from("!H", body, q + 2)[0]
                ttype, tid = body[q + 4], struct.unpack_from("!H", body, q + 6)[0]
                keylen = 0
                a = q + 8
                while a + 4 <= q + tlen:
                    at, av = struct.unpack_from("!HH", body, a)
                    if at == 0x800E:
                        keylen = av
                    a += 4 if at & 0x8000 else 4 + av
                r.chosen.append((ttype, tid, keylen))
                q += max(tlen, 8)
        elif ptype == 41 and len(body) >= 4:                    # Notify
            spi_size, ntype = body[1], struct.unpack_from("!H", body, 2)[0]
            r.notifies[ntype] = body[4 + spi_size:]
        elif ptype == 43:                                       # Vendor ID
            r.vendor_ids.append(body.hex())
        p += plen
    return r


def _exchange(ip: str, port: int, packet: bytes, timeout: float, retries: int = 2) -> Optional[bytes]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    natt = port == 4500
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for _ in range(retries):
            try:
                s.sendto((b"\x00" * 4 if natt else b"") + packet, (ip, port))
                while True:
                    data, _addr = s.recvfrom(65535)
                    if natt and data[:4] == b"\x00" * 4:
                        data = data[4:]
                    if data[:8] == packet[:8]:                  # matching initiator SPI
                        return data
            except socket.timeout:
                continue
            except OSError:
                return None
    return None


def v2_probe(ip: str, port: int, proposals: List[List[Transform]], ke_group: int, timeout: float) -> IkeReply:
    spi = os.urandom(8)
    data = _exchange(ip, port, build_sa_init(spi, proposals, ke_group), timeout)
    if data is None:
        return IkeReply()
    r = parse_v2(data)
    if N_COOKIE in r.notifies:
        data = _exchange(ip, port, build_sa_init(spi, proposals, ke_group, r.notifies[N_COOKIE]), timeout)
        r = parse_v2(data) if data else IkeReply()
    return r


# --------------------------------------------------------------------------- proposal builders

ALL_ENCR_AEAD = [(1, 20, 256), (1, 20, 128), (1, 28, 0)]
ALL_ENCR_CBC = [(1, 12, 256), (1, 12, 128), (1, 13, 256), (1, 3, 0), (1, 2, 0)]
ALL_PRF = [(2, 7, 0), (2, 6, 0), (2, 5, 0), (2, 2, 0), (2, 1, 0), (2, 4, 0)]
ALL_INTEG = [(3, 14, 0), (3, 13, 0), (3, 12, 0), (3, 2, 0), (3, 1, 0)]


def _dh(groups: Sequence[int]) -> List[Transform]:
    return [(4, g, 0) for g in groups]


def _proposals(encr_aead=ALL_ENCR_AEAD, encr_cbc=ALL_ENCR_CBC, prf=ALL_PRF, integ=ALL_INTEG,
               groups: Sequence[int] = tuple(DH_TEST_ORDER), addke: Optional[Sequence[int]] = (37, 36, 35, 0)):
    extra = [(ADDKE_TYPE, a, 0) for a in addke] if addke else []
    props = []
    if encr_aead:
        props.append(list(encr_aead) + list(prf) + _dh(groups) + extra)
    if encr_cbc:
        props.append(list(encr_cbc) + list(prf) + list(integ) + _dh(groups) + extra)
    return props


# --------------------------------------------------------------------------- IKEv1 (Main Mode)

def _v1_transform(num: int, enc: int, keylen: int, hsh: int, auth: int, grp: int, last: bool) -> bytes:
    attrs = struct.pack("!HH", 0x8001, enc)
    if keylen:
        attrs += struct.pack("!HH", 0x800E, keylen)
    attrs += struct.pack("!HHHHHHHH", 0x8002, hsh, 0x8003, auth, 0x8004, grp, 0x800B, 1)
    attrs += struct.pack("!HHI", 0x000C, 4, 28800)
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), num, 1, 0) + attrs


V1_ENC = {1: "DES", 5: "3DES", 7: "AES"}
V1_HASH = {1: "MD5", 2: "SHA1", 4: "SHA2-256", 5: "SHA2-384", 6: "SHA2-512"}
V1_AUTH = {1: "PSK", 3: "RSA-sig", 64221: "Hybrid", 65001: "XAUTH-PSK"}


def v1_probe(ip: str, port: int, timeout: float) -> Optional[Dict[str, object]]:
    combos = []
    for enc, kl in ((7, 256), (7, 128), (5, 0), (1, 0)):
        for hsh in (5, 4, 2, 1):
            for grp in (20, 14, 2):
                for auth in (1, 3):
                    combos.append((enc, kl, hsh, auth, grp))
    for chunk in (combos[:32], combos[32:64], combos[64:]):
        trans = b"".join(_v1_transform(i + 1, *c, last=(i == len(chunk) - 1)) for i, c in enumerate(chunk))
        prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(trans), 1, 1, 0, len(chunk)) + trans
        sa = struct.pack("!II", 1, 1) + prop
        payload = struct.pack("!BBH", 0, 0, 4 + len(sa)) + sa
        spi = os.urandom(8)
        pkt = spi + b"\x00" * 8 + struct.pack("!BBBBII", 1, 0x10, 2, 0, 0, 28 + len(payload)) + payload
        data = _exchange(ip, port, pkt, timeout, retries=1)
        if not data or len(data) < 28:
            continue
        info: Dict[str, object] = {"answered": True}
        if data[16] == 1 and data[18] == 2:                     # SA in Main Mode response
            body = data[28 + 4:]
            q = 8 + 8                                            # DOI+situation, proposal header
            if len(body) > q + 8:
                tlen = struct.unpack_from("!H", body, q + 2)[0]
                a = q + 8
                while a + 4 <= q + tlen:
                    at, av = struct.unpack_from("!HH", body, a)
                    if at & 0x8000:
                        info[str(at & 0x7FFF)] = av
                        a += 4
                    else:
                        a += 4 + av
        return info
    return None


# --------------------------------------------------------------------------- grading

def rate_dh(g: int) -> Tuple[str, str]:
    if g == 37:
        return CNSA2, "ML-KEM-1024 additional key exchange (RFC 9370) - CNSA 2.0"
    if g in (35, 36):
        return PQC, "ML-KEM additional key exchange - quantum-resistant, CNSA 2.0 needs ML-KEM-1024"
    if g in (20, 21):
        return CNSA1, "ECP-384/521 (CNSA 1.0, quantum-vulnerable) - add ML-KEM-1024 via RFC 9370"
    if g in (15, 16, 17, 18):
        return CNSA1, "MODP >= 3072 (CNSA 1.0, quantum-vulnerable)"
    if g in (22, 23, 24):
        return WEAK, "Deprecated DH group 22-24 - NSA advisory says remove it"
    if g in (1, 2, 5):
        return WEAK, "Broken MODP group (< 2048 bits) - remove"
    return WEAK, "Not CNSA approved (only ECP-384/521, MODP >= 3072) - remove"


def rate_encr(tid: int, keylen: int) -> Tuple[str, str]:
    if tid in (12, 13, 18, 19, 20) and keylen == 256:
        return CNSA2, "AES-256 - approved in CNSA 2.0"
    if tid in (2, 3):
        return WEAK, "DES/3DES broken - remove"
    return WEAK, "Not CNSA (AES-128 / ChaCha20 / other) - use AES-256-GCM"


def rate_hash_alg(name: str) -> Tuple[str, str]:
    if "512" in name or "384" in name:
        return CNSA2, "SHA-384/512 - approved in CNSA 2.0"
    return WEAK, "Not CNSA (MD5 / SHA-1 / SHA-256 / XCBC) - use SHA-384+"


def _name(table: Dict[int, str], tid: int, keylen: int = 0) -> str:
    return table.get(tid, "id-%d" % tid) + ("-%d" % keylen if keylen else "")


def analyze_ike(ip: str, svc: Service, timeout: float = 3.0, depth: str = "full",
                ports: Tuple[int, ...] = (500, 4500)) -> bool:
    """Probe UDP 500 then 4500. Returns True if an IKE responder was found."""
    port = ports[0]
    base = v2_probe(ip, port, _proposals(), 20, timeout)
    for alt in ports[1:]:
        if base.answered:
            break
        port = alt
        base = v2_probe(ip, port, _proposals(), 20, timeout)
    svc.port, svc.proto, svc.label, svc.service = port, "udp", "IPsec IKE", "ike"
    v2 = base.answered and base.version == 2
    if base.invalid_ke:
        base = v2_probe(ip, port, _proposals(), base.invalid_ke, timeout)
    if v2 and not base.accepted and N_NO_PROPOSAL in base.notifies:
        # older responders reject proposals carrying unknown (RFC 9370) transform types
        retry = v2_probe(ip, port, _proposals(addke=None), 20, timeout)
        if retry.invalid_ke:
            retry = v2_probe(ip, port, _proposals(addke=None), retry.invalid_ke, timeout)
        if retry.accepted:
            base = retry
    if v2:
        svc.add("Protocol", "IKEv2", "supported", CNSA2,
                "Required IPsec key management; supports ML-KEM via RFC 9370", "A2/A5")
        if not base.accepted and N_NO_PROPOSAL in base.notifies:
            svc.add("Protocol", "IKEv2 proposal", "NO_PROPOSAL_CHOSEN", INFO,
                    "Responder rejected all offered transforms (may only accept configured peers)", "A1")
        for ttype, tid, kl in base.chosen:
            if ttype == 4:
                rating, comment = rate_dh(tid)
                svc.add("Preference", "preferred DH group", DH.get(tid, str(tid)), rating, comment, "A2")
        for vid in base.vendor_ids:
            svc.add("Protocol", "Vendor ID", KNOWN_VIDS.get(vid[:32], KNOWN_VIDS.get(vid, vid[:24] + "..")), INFO,
                    "Product hint for inventory", "A1")
        if base.accepted or base.invalid_ke:
            _enumerate_v2(ip, port, svc, base, timeout, depth)
    v1 = v1_probe(ip, port, timeout)
    if v1:
        detail = ""
        if "1" in v1:
            detail = "%s%s/%s/%s/group %s" % (V1_ENC.get(int(v1["1"]), v1["1"]),  # type: ignore[arg-type]
                                              "-%s" % v1["14"] if "14" in v1 else "",
                                              V1_HASH.get(int(v1.get("2", 0)), v1.get("2")),  # type: ignore[arg-type]
                                              V1_AUTH.get(int(v1.get("3", 0)), v1.get("3")),  # type: ignore[arg-type]
                                              v1.get("4"))
        svc.add("Protocol", "IKEv1", "ENABLED", WEAK,
                "IKEv1 is deprecated (RFC 9395) and has no PQC path - disable" + (" | accepted %s" % detail if detail else ""),
                "A2/A6")
        if detail and int(v1.get("3", 0)) in (1, 65001):  # type: ignore[arg-type]
            svc.add("Protocol", "IKEv1 Main Mode PSK", "accepted", WEAK,
                    "Pre-shared key auth over IKEv1 (offline cracking risk with Aggressive Mode)", "A6")
    elif v2:
        svc.add("Protocol", "IKEv1", "not offered", INFO, "IKEv1 disabled - good", "A2")
    return v2 or bool(v1)


def _enumerate_v2(ip: str, port: int, svc: Service, base: IkeReply, timeout: float, depth: str) -> None:
    pref_group = next((tid for t, tid, _ in base.chosen if t == 4), base.invalid_ke or 20)
    full = depth == "full"
    groups = DH_TEST_ORDER if full else [20, 21, 19, 14, 31, 2, 22, 23, 24]
    for g in groups:
        r = v2_probe(ip, port, _proposals(groups=[g], addke=None), g, timeout)
        if r.accepted:
            rating, comment = rate_dh(g)
            svc.add("KeyExchange", "IKEv2 " + DH.get(g, str(g)), "accepted", rating, comment, "A2")
    # ML-KEM additional key exchanges (RFC 9370)
    pq_found = False
    for mk in (37, 36, 35):
        r = v2_probe(ip, port, _proposals(groups=[pref_group], addke=[mk]), pref_group, timeout)
        if r.accepted and any(t == ADDKE_TYPE and tid == mk for t, tid, _ in r.chosen):
            pq_found = True
            rating, comment = rate_dh(mk)
            svc.add("KeyExchange", "IKEv2 ADDKE " + DH[mk], "accepted", rating, comment, "A2")
    notes = base.notifies
    if N_USE_PPK in notes or N_USE_PPK_INT in notes:
        pq_found = True
        svc.add("KeyExchange", "IKEv2 USE_PPK (RFC 8784)", "supported", PQC,
                "Post-quantum preshared keys supported - interim quantum protection", "A2/A6")
    if not pq_found:
        svc.add("KeyExchange", "PQC key exchange", "NONE", WEAK,
                "No ML-KEM (RFC 9370) and no PPK (RFC 8784): VPN traffic exposed to harvest-now-decrypt-later",
                "A2/A5")
    if N_INTERMEDIATE in notes:
        svc.add("Protocol", "IKE_INTERMEDIATE (RFC 9242)", "supported", INFO,
                "Prerequisite for ML-KEM additional key exchanges is present", "A5")
    if N_SIGHASH in notes:
        data = notes[N_SIGHASH]
        hashes = [SIG_HASH.get(struct.unpack_from("!H", data, i)[0], "?") for i in range(0, len(data) - 1, 2)]
        strong = any(h in ("SHA2-384", "SHA2-512") for h in hashes)
        svc.add("Signing", "IKEv2 auth signature hashes", ", ".join(hashes), CNSA1 if strong else WEAK,
                "RFC 7427 hashes for certificate auth" + ("" if strong else " - no SHA-384/512, not CNSA"), "A4")
    # symmetric algorithms
    for encr in ALL_ENCR_AEAD + ALL_ENCR_CBC if full else ALL_ENCR_AEAD[:1] + ALL_ENCR_CBC[:1]:
        aead = encr[1] in (18, 19, 20, 28)
        props = _proposals(encr_aead=[encr] if aead else [], encr_cbc=[] if aead else [encr],
                           groups=[pref_group], addke=None)
        r = v2_probe(ip, port, props, pref_group, timeout)
        if r.accepted:
            rating, comment = rate_encr(encr[1], encr[2])
            svc.add("Cipher", "IKEv2 " + _name(ENCR, encr[1], encr[2]), "accepted", rating, comment, "A2")
    for prf in ALL_PRF if full else ALL_PRF[:3]:
        r = v2_probe(ip, port, _proposals(prf=[prf], groups=[pref_group], addke=None), pref_group, timeout)
        if r.accepted:
            rating, comment = rate_hash_alg(PRF.get(prf[1], ""))
            svc.add("MAC", "IKEv2 PRF " + PRF.get(prf[1], str(prf[1])), "accepted", rating, comment, "A2")
    for integ in ALL_INTEG if full else ALL_INTEG[:3]:
        r = v2_probe(ip, port, _proposals(encr_aead=[], integ=[integ], groups=[pref_group], addke=None),
                     pref_group, timeout)
        if r.accepted:
            rating, comment = rate_hash_alg(INTEG.get(integ[1], ""))
            svc.add("MAC", "IKEv2 INTEG " + INTEG.get(integ[1], str(integ[1])), "accepted", rating, comment, "A2")
