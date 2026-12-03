"""SSH analysis: banner + server KEXINIT parsing (no authentication, no key exchange completed)."""

from __future__ import annotations

import socket
import struct
from typing import List, Optional

from . import policy
from .models import INFO, WEAK, Service

CLIENT_BANNER = b"SSH-2.0-cnsa2scan_1.0\r\n"
NAME_LISTS = ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def _read_banner(sock: socket.socket) -> str:
    buf = b""
    for _ in range(50):  # RFC 4253 allows lines before the version string
        while not buf.endswith(b"\n"):
            ch = sock.recv(1)
            if not ch:
                raise ConnectionError("closed")
            buf += ch
            if len(buf) > 512:
                raise ValueError("banner too long")
        line = buf.strip()
        buf = b""
        if line.startswith(b"SSH-"):
            return line.decode("latin-1")
    raise ValueError("no SSH banner")


def fetch_kexinit(ip: str, port: int, timeout: float):
    """Return (banner, {name_list: [algorithms]})."""
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = _read_banner(sock)
        if banner.startswith("SSH-1.") and not banner.startswith("SSH-1.99"):
            return banner, {}
        sock.sendall(CLIENT_BANNER)
        for _ in range(5):
            plen = struct.unpack("!I", _recv_exact(sock, 4))[0]
            if plen > 256 * 1024:
                raise ValueError("packet too large")
            packet = _recv_exact(sock, plen)
            pad = packet[0]
            payload = packet[1:plen - pad]
            if payload[:1] == b"\x14":   # SSH_MSG_KEXINIT
                p = 17
                lists = {}
                for name in NAME_LISTS:
                    ln = struct.unpack_from("!I", payload, p)[0]
                    lists[name] = [a for a in payload[p + 4:p + 4 + ln].decode("latin-1").split(",") if a]
                    p += 4 + ln
                return banner, lists
        raise ValueError("no KEXINIT")


def analyze_ssh(ip: str, port: int, timeout: float, svc: Service, banner_hint: Optional[bytes] = None) -> bool:
    try:
        banner, lists = fetch_kexinit(ip, port, timeout)
    except Exception as exc:
        svc.error = "SSH: %s" % exc
        return bool(banner_hint and banner_hint.startswith(b"SSH-"))
    svc.service = "ssh"
    svc.label = svc.label or "SSH"
    svc.product = banner[8:] if banner.startswith("SSH-2.0-") else banner
    proto = banner.split("-")[1] if banner.count("-") >= 2 else "?"
    if proto not in ("2.0", "1.99"):
        svc.add("Protocol", "SSH %s" % proto, "supported", WEAK,
                "SSH-1 is broken - disable", "A2")
        return True
    svc.add("Protocol", "SSH 2.0", banner[:60], INFO, "Software / version for inventory",
            "A1/A5")

    def add_all(cat: str, algs: List[str], rate) -> None:
        for a in algs:
            if policy.is_ssh_pseudo(a):
                continue
            rating, comment, action = rate(a)
            svc.add(cat, a, "offered", rating, comment, action)

    kex = lists.get("kex", [])
    add_all("KeyExchange", kex, policy.rate_ssh_kex)
    add_all("HostKey", lists.get("hostkey", []), policy.rate_ssh_hostkey)
    enc = list(dict.fromkeys(lists.get("enc_s2c", []) + lists.get("enc_c2s", [])))
    add_all("Cipher", enc, policy.rate_ssh_cipher)
    macs = list(dict.fromkeys(lists.get("mac_s2c", []) + lists.get("mac_c2s", [])))
    add_all("MAC", macs, policy.rate_ssh_mac)
    if "kex-strict-s-v00@openssh.com" in kex:
        svc.add("Protocol", "strict-kex", "enabled", INFO,
                "Terrapin (CVE-2023-48795) countermeasure present")
    if kex and kex[0] and not policy.is_ssh_pseudo(kex[0]):
        rating, _c, action = policy.rate_ssh_kex(kex[0])
        svc.add("Preference", "server preferred kex", kex[0], rating,
                "First algorithm in server list", action)
    return True
