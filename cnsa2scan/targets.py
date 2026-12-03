"""Target parsing: IPs, host names, URLs, host:port, CIDR blocks, last-octet ranges, files."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Iterable, List, Optional
from urllib.parse import urlparse

from .net import PORT_PROFILES

SCHEME_PORTS = {"https": 443, "http": 80, "ssh": 22, "sftp": 22, "ftps": 990, "ldaps": 636, "ldap": 389,
                "smtps": 465, "smtp": 25, "imaps": 993, "imap": 143, "pop3s": 995, "pop3": 110,
                "rdp": 3389, "wss": 443, "mqtts": 8883, "postgres": 5432, "postgresql": 5432}


@dataclass
class Target:
    name: str                     # what the user typed (host name or IP)
    ip: str
    sni: Optional[str] = None     # host name for SNI (None for bare IPs)
    port: Optional[int] = None    # explicit port from URL / host:port


class TargetError(ValueError):
    pass


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def resolve(host: str) -> str:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetError("cannot resolve %s: %s" % (host, exc))
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    return (v4 or [infos[0][4][0]])[0]


def expand(spec: str, max_hosts: int = 65536) -> List[Target]:
    """Expand one user-supplied target string into concrete targets."""
    s = spec.strip()
    if not s or s.startswith("#"):
        return []
    if "://" in s:
        u = urlparse(s)
        if not u.hostname:
            raise TargetError("invalid URL: %s" % s)
        port = u.port or SCHEME_PORTS.get(u.scheme.lower())
        host = u.hostname
        return [Target(host, host if _is_ip(host) else resolve(host), None if _is_ip(host) else host, port)]
    # CIDR block
    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError as exc:
            raise TargetError(str(exc))
        if net.num_addresses > max_hosts:
            raise TargetError("block too large (%d addresses, max %d)" % (net.num_addresses, max_hosts))
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return [Target(str(h), str(h)) for h in hosts]
    # 10.0.0.1-50  or  10.0.0.1-10.0.0.50
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+(?:\.\d+\.\d+\.\d+)?)", s)
    if m:
        start = ipaddress.ip_address(m.group(1) + m.group(2))
        end_s = m.group(3)
        end = ipaddress.ip_address(end_s if "." in end_s else m.group(1) + end_s)
        if int(end) < int(start) or int(end) - int(start) >= max_hosts:
            raise TargetError("invalid range: %s" % s)
        return [Target(str(ipaddress.ip_address(i)), str(ipaddress.ip_address(i)))
                for i in range(int(start), int(end) + 1)]
    # [v6]:port
    m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(\d+))?", s)
    if m:
        return [Target(m.group(1), m.group(1), None, int(m.group(2)) if m.group(2) else None)]
    if _is_ip(s):
        return [Target(s, s)]
    port = None
    if s.count(":") == 1:
        s, p = s.split(":")
        if not p.isdigit():
            raise TargetError("invalid port in %s" % spec)
        port = int(p)
    if _is_ip(s):
        return [Target(s, s, None, port)]
    if not re.fullmatch(r"[A-Za-z0-9._-]+", s):
        raise TargetError("invalid host: %s" % spec)
    return [Target(s, resolve(s), s, port)]


def expand_many(specs: Iterable[str], max_hosts: int = 65536) -> List[Target]:
    out: List[Target] = []
    for spec in specs:
        for part in re.split(r"[,\s]+", spec.strip()):
            out.extend(expand(part, max_hosts))
    return out


def read_file(path: str) -> List[str]:
    with open(path, encoding="utf-8-sig") as fh:
        return [ln.split("#", 1)[0].strip() for ln in fh if ln.split("#", 1)[0].strip()]


def parse_ports(spec: str) -> List[int]:
    """'crypto' | 'quick' | 'web' | 'all' | '1-1024' | '22,443,8443' | mixes like 'crypto,8000-8100'."""
    spec = (spec or "crypto").strip().lower()
    ports: List[int] = []
    for part in re.split(r"[,\s]+", spec):
        if not part:
            continue
        if part in PORT_PROFILES:
            ports.extend(PORT_PROFILES[part])
        elif part == "all":
            ports.extend(range(1, 65536))
        elif "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        elif part.isdigit():
            ports.append(int(part))
        else:
            raise ValueError("invalid port spec: %s" % part)
    clean = sorted({p for p in ports if 0 < p < 65536})
    if not clean:
        raise ValueError("no ports")
    return clean
