"""Socket helpers: TCP connect, banner grabbing and STARTTLS / RDP / PostgreSQL preambles."""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Optional

# Well-known ports that need a plaintext upgrade before TLS.
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 2525: "smtp", 110: "pop3", 143: "imap", 21: "ftp",
                  389: "ldap", 3268: "ldap", 3389: "rdp", 5432: "postgres", 3306: "mysql", 5222: "xmpp",
                  5269: "xmpp-server", 119: "nntp", 4190: "sieve"}

SERVICE_LABELS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
    465: "SMTPS", 587: "SMTP Submission", 636: "LDAPS", 853: "DNS-over-TLS", 989: "FTPS-data",
    990: "FTPS", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MSSQL", 2083: "cPanel",
    2087: "WHM", 2222: "SSH-alt", 2376: "Docker TLS", 3269: "LDAP GC SSL", 3389: "RDP",
    4443: "HTTPS-alt", 5061: "SIP-TLS", 5432: "PostgreSQL", 5671: "AMQPS", 5986: "WinRM HTTPS",
    6443: "Kubernetes API", 6514: "Syslog TLS", 8443: "HTTPS-alt", 8883: "MQTT TLS",
    9093: "Kafka TLS", 9443: "HTTPS-alt", 10443: "HTTPS-alt", 2379: "etcd", 8006: "Proxmox",
    80: "HTTP", 8080: "HTTP-alt", 88: "Kerberos", 119: "NNTP", 445: "SMB", 563: "NNTPS", 3268: "LDAP GC",
    3306: "MySQL", 4190: "ManageSieve", 5222: "XMPP", 5269: "XMPP server", 5223: "XMPP TLS",
    8883: "MQTT TLS", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB", 6379: "Redis",
    6380: "Redis TLS", 1883: "MQTT", 23: "Telnet", 500: "IKE", 4500: "IKE NAT-T", 8200: "Vault",
    9000: "HTTP-alt", 9091: "HTTPS-alt", 7443: "HTTPS-alt", 2049: "NFS", 135: "MS-RPC", 1521: "Oracle",
    636: "LDAPS", 5986: "WinRM HTTPS", 5985: "WinRM HTTP",
}

PORT_PROFILES = {
    "quick": [22, 443, 500],
    "crypto": [21, 22, 25, 110, 143, 389, 443, 465, 587, 636, 853, 989, 990, 993, 995, 1194, 2083, 2087,
               2222, 2376, 2379, 3268, 3269, 3306, 3389, 4190, 4443, 4500, 445, 500, 5061, 5222, 5223, 5269,
               5432, 5671, 5986, 6380, 6443, 6514, 7443, 8006, 8200, 8443, 8883, 9091, 9093, 9443, 10443,
               23, 80, 119, 563, 1883, 5985, 8080],
    "web": [443, 4443, 8000, 8080, 8443, 8888, 9443, 10443],
}


@dataclass
class Endpoint:
    host: str               # display / SNI host name
    ip: str
    port: int
    sni: Optional[str] = None
    starttls: Optional[str] = None
    timeout: float = 5.0

    def connect(self) -> socket.socket:
        sock = socket.create_connection((self.ip, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        if self.starttls:
            try:
                PREAMBLES[self.starttls](sock, self)
            except Exception:
                sock.close()
                raise
        return sock


class PreambleError(Exception):
    pass


def recv_until(sock: socket.socket, done, limit: int = 65536) -> bytes:
    data = b""
    while len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if done(data):
            break
    return data


def _smtp_done(data: bytes) -> bool:
    lines = data.split(b"\r\n")
    complete = [ln for ln in lines[:-1] if ln]
    return bool(complete) and len(complete[-1]) >= 4 and complete[-1][3:4] == b" "


def _smtp(sock, ep):
    banner = recv_until(sock, _smtp_done)
    if not banner.startswith(b"220"):
        raise PreambleError("SMTP banner: %r" % banner[:60])
    sock.sendall(b"EHLO cnsa2scan.local\r\n")
    ehlo = recv_until(sock, _smtp_done)
    if b"STARTTLS" not in ehlo.upper():
        raise PreambleError("SMTP server does not offer STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    if not recv_until(sock, _smtp_done).startswith(b"220"):
        raise PreambleError("STARTTLS refused")


def _imap(sock, ep):
    recv_until(sock, lambda d: d.endswith(b"\r\n"))
    sock.sendall(b"a1 STARTTLS\r\n")
    resp = recv_until(sock, lambda d: b"a1 " in d and d.endswith(b"\r\n"))
    if b"a1 OK" not in resp:
        raise PreambleError("IMAP STARTTLS refused")


def _pop3(sock, ep):
    recv_until(sock, lambda d: d.endswith(b"\r\n"))
    sock.sendall(b"STLS\r\n")
    if not recv_until(sock, lambda d: d.endswith(b"\r\n")).startswith(b"+OK"):
        raise PreambleError("POP3 STLS refused")


def _ftp(sock, ep):
    recv_until(sock, _smtp_done)
    sock.sendall(b"AUTH TLS\r\n")
    if not recv_until(sock, _smtp_done).startswith(b"234"):
        raise PreambleError("FTP AUTH TLS refused")


def _ldap(sock, ep):
    oid = b"1.3.6.1.4.1.1466.20037"
    ext = b"\x80" + bytes([len(oid)]) + oid
    op = b"\x77" + bytes([len(ext)]) + ext
    body = b"\x02\x01\x01" + op
    sock.sendall(b"\x30" + bytes([len(body)]) + body)
    resp = sock.recv(4096)
    # ExtendedResponse (0x78) with resultCode ENUMERATED 0 (success)
    if b"\x78" not in resp or b"\x0a\x01\x00" not in resp:
        raise PreambleError("LDAP StartTLS refused")


def _rdp(sock, ep):
    # TPKT + X.224 Connection Request + RDP_NEG_REQ (PROTOCOL_SSL | PROTOCOL_HYBRID)
    sock.sendall(bytes.fromhex("030000130ee000000000000100080003000000"))
    resp = sock.recv(1024)
    if len(resp) < 19 or resp[11] != 0x02:
        raise PreambleError("RDP does not negotiate TLS")


def _postgres(sock, ep):
    sock.sendall(bytes.fromhex("0000000804d2162f"))
    if sock.recv(1) != b"S":
        raise PreambleError("PostgreSQL SSL not enabled")


def _mysql(sock, ep):
    hdr = recv_until(sock, lambda d: len(d) >= 4)
    ln = int.from_bytes(hdr[:3], "little")
    pkt = hdr[4:]
    while len(pkt) < ln:
        chunk = sock.recv(ln - len(pkt))
        if not chunk:
            break
        pkt += chunk
    if not pkt or pkt[0] != 10:
        raise PreambleError("not a MySQL v10 handshake")
    p = pkt.index(b"\x00", 1) + 1 + 4 + 8 + 1
    caps = int.from_bytes(pkt[p:p + 2], "little")
    if not caps & 0x0800:
        raise PreambleError("MySQL server without TLS")
    payload = (0x0800 | 0x0200 | 0x8000 | 0x80000).to_bytes(4, "little") + (16777216).to_bytes(4, "little")
    payload += b"\x21" + b"\x00" * 23
    sock.sendall(len(payload).to_bytes(3, "little") + b"\x01" + payload)


def _xmpp(sock, ep, ns="jabber:client"):
    to = ep.sni or ep.ip
    sock.sendall(("<?xml version='1.0'?><stream:stream xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams'"
                  " to='%s' version='1.0'>" % (ns, to)).encode())
    feats = recv_until(sock, lambda d: b"</stream:features>" in d)
    if b"urn:ietf:params:xml:ns:xmpp-tls" not in feats:
        raise PreambleError("XMPP without STARTTLS")
    sock.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    if b"<proceed" not in recv_until(sock, lambda d: b">" in d and (b"proceed" in d or b"failure" in d)):
        raise PreambleError("XMPP STARTTLS refused")


def _nntp(sock, ep):
    recv_until(sock, lambda d: d.endswith(b"\r\n"))
    sock.sendall(b"STARTTLS\r\n")
    if not recv_until(sock, lambda d: d.endswith(b"\r\n")).startswith(b"382"):
        raise PreambleError("NNTP STARTTLS refused")


def _sieve(sock, ep):
    recv_until(sock, lambda d: b"\r\nOK" in d or d.startswith(b"OK"))
    sock.sendall(b"STARTTLS\r\n")
    if not recv_until(sock, lambda d: d.endswith(b"\r\n")).startswith(b"OK"):
        raise PreambleError("Sieve STARTTLS refused")


PREAMBLES = {"mysql": _mysql, "xmpp": _xmpp, "xmpp-server": lambda s, e: _xmpp(s, e, "jabber:server"),
             "nntp": _nntp, "sieve": _sieve,
             "smtp": _smtp, "imap": _imap, "pop3": _pop3, "ftp": _ftp, "ldap": _ldap,
             "rdp": _rdp, "postgres": _postgres}


def port_open(ip: str, port: int, timeout: float) -> bool:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def grab_banner(ip: str, port: int, timeout: float, wait: float = 1.5) -> bytes:
    """Return whatever the server says first (SSH / SMTP / FTP / IMAP ...), or b'' if it waits for us."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(wait)
            try:
                return s.recv(1024)
            except socket.timeout:
                return b""
    except OSError:
        return b""


def guess_starttls(port: int, banner: bytes) -> Optional[str]:
    b = banner.upper()
    if b.startswith(b"220") and (b"SMTP" in b or b"ESMTP" in b or b"MAIL" in b or port in (25, 587, 2525)):
        return "smtp"
    if b.startswith(b"220") and (b"FTP" in b or port == 21):
        return "ftp"
    if b.startswith(b"* OK"):
        return "imap"
    if b.startswith(b"+OK"):
        return "pop3"
    if (b.startswith(b"200 ") or b.startswith(b"201 ")) and (b"NNTP" in b or port == 119):
        return "nntp"
    if port in (3306,) or (len(banner) > 5 and banner[3] == 0 and banner[4] == 10 and b"MYSQL" in b):
        return "mysql"
    if b.startswith(b'"IMPLEMENTATION"'):
        return "sieve"
    if not banner and port in STARTTLS_PORTS and STARTTLS_PORTS[port] in ("ldap", "rdp", "postgres", "xmpp",
                                                                          "xmpp-server"):
        return STARTTLS_PORTS[port]
    return None
