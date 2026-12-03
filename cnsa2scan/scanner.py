"""Scan orchestration: port discovery -> protocol detection -> TLS / SSH / STARTTLS / SMB / IKE / DNSSEC / OIDC."""

from __future__ import annotations

import ipaddress
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from . import colors
from .dnssec import analyze_dnssec
from .ike_scan import analyze_ike
from .models import INFO, WEAK, Service
from .net import SERVICE_LABELS, STARTTLS_PORTS, Endpoint, grab_banner, guess_starttls, port_open
from .oidc import analyze_oidc
from .products import add_product_findings
from .smb_scan import analyze_smb
from .ssh_scan import analyze_ssh
from .targets import Target
from .tls_scan import analyze_tls, summarize

UDP_PORTS = (500, 4500)
HTTP_PORTS = (443, 4443, 7443, 8443, 9443, 9091, 10443, 8006, 8200, 2083, 2087, 6443)


@dataclass
class Options:
    ports: List[int]
    timeout: float = 5.0
    connect_timeout: float = 1.5
    scan_threads: int = 200
    threads: int = 10
    depth: str = "full"          # full | quick
    owner: str = ""
    dnssec: bool = True
    oidc: bool = True
    ike: bool = True
    dns_server: Optional[str] = None


class Progress:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled and sys.stderr.isatty()
        self.lock = threading.Lock()

    def status(self, text: str) -> None:
        if not self.enabled:
            return
        with self.lock:
            sys.stderr.write("\r\x1b[K" + text[:110])
            sys.stderr.flush()

    def line(self, text: str) -> None:
        with self.lock:
            if self.enabled:
                sys.stderr.write("\r\x1b[K")
            sys.stderr.write(text + "\n")
            sys.stderr.flush()

    def done(self) -> None:
        if self.enabled:
            with self.lock:
                sys.stderr.write("\r\x1b[K")
                sys.stderr.flush()


def is_internet_facing(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _ip_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def discover(targets: List[Target], opts: Options, prog: Progress) -> List[Tuple[Target, int]]:
    jobs = []
    for t in targets:
        for p in ([t.port] if t.port else opts.ports):
            if p not in UDP_PORTS:
                jobs.append((t, p))
    open_ports: List[Tuple[Target, int]] = []
    total, done = len(jobs), 0
    if not jobs:
        return open_ports
    with ThreadPoolExecutor(max_workers=max(1, min(opts.scan_threads, total))) as ex:
        futs = {ex.submit(port_open, t.ip, p, opts.connect_timeout): (t, p) for t, p in jobs}
        for fut in as_completed(futs):
            done += 1
            if fut.result():
                open_ports.append(futs[fut])
            if done % 25 == 0 or done == total:
                prog.status("[*] TCP port scan %d/%d  open: %d" % (done, total, len(open_ports)))
    prog.done()
    open_ports.sort(key=lambda tp: (_ip_key(tp[0].ip), tp[1]))
    return open_ports


def _http_cleartext(ip: str, port: int, timeout: float, host: str) -> Optional[Tuple[str, str]]:
    """Return (server header, location) if the port speaks plain HTTP."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: cnsa2scan\r\n\r\n" % host).encode())
            data = s.recv(4096)
    except OSError:
        return None
    if not data.startswith(b"HTTP/"):
        return None
    server, location = "", ""
    for line in data.split(b"\r\n"):
        low = line.lower()
        if low.startswith(b"server:"):
            server = line[7:].strip().decode("latin-1")[:80]
        elif low.startswith(b"location:"):
            location = line[9:].strip().decode("latin-1")[:120]
    return server, location


def analyze_port(t: Target, port: int, opts: Options) -> Service:
    start = time.time()
    svc = Service(target=t.name, ip=t.ip, port=port, owner=opts.owner,
                  label=SERVICE_LABELS.get(port, ""), internet_facing=is_internet_facing(t.ip))
    banner = grab_banner(t.ip, port, opts.timeout)
    try:
        if banner.startswith(b"SSH-") or (not banner and port in (22, 2222)):
            if analyze_ssh(t.ip, port, opts.timeout, svc, banner):
                add_product_findings(svc, svc.product)
                return svc
        if port in (445, 139) and not banner and analyze_smb(t.ip, port, opts.timeout, svc):
            return svc
        starttls = guess_starttls(port, banner)
        if banner and not starttls and not banner.startswith(b"SSH-"):
            svc.service = "plaintext"
            svc.product = banner.split(b"\r\n")[0][:80].decode("latin-1", "replace")
            svc.add("Protocol", "cleartext service", svc.product or "?", WEAK if port in (21, 23, 110, 143) else INFO,
                    "No TLS/SSH detected - data and credentials travel in clear text", "A1")
            return svc
        ep = Endpoint(t.name, t.ip, port, t.sni, starttls, opts.timeout)
        if starttls:
            svc.label = (svc.label or starttls.upper()) + " STARTTLS"
            if banner and starttls != "mysql":
                svc.product = banner.split(b"\r\n")[0][4:80].decode("latin-1", "replace")
            elif starttls == "mysql" and len(banner) > 6:
                svc.product = "MySQL " + banner[5:banner.find(b"\x00", 5)].decode("latin-1", "replace")[:40]
        ok = analyze_tls(ep, svc, opts.depth)
        if not ok and starttls is None and port in STARTTLS_PORTS:
            ep.starttls = STARTTLS_PORTS[port]
            ok = analyze_tls(ep, svc, opts.depth)
            if ok:
                svc.label = (svc.label or ep.starttls.upper()) + " STARTTLS"
        if ok:
            if ep.starttls:
                svc.service = "%s+starttls" % ep.starttls
            svc.label = svc.label or "TLS"
            add_product_findings(svc, svc.product)
            if opts.oidc and not ep.starttls and (svc.product or port in HTTP_PORTS):
                analyze_oidc(ep, svc)
            return svc
        http = _http_cleartext(t.ip, port, opts.timeout, t.sni or t.ip)
        if http is not None:
            server, location = http
            svc.service, svc.label, svc.product = "http", "HTTP (cleartext)", server
            if location.lower().startswith("https://"):
                svc.add("Protocol", "cleartext HTTP", "redirects to HTTPS", INFO,
                        "Only redirects to HTTPS - consider HSTS and closing the port", "A1")
            else:
                svc.add("Protocol", "cleartext HTTP", "serves content", WEAK,
                        "No encryption in transit - move the service behind TLS 1.3", "A1/A2")
            add_product_findings(svc, server)
            return svc
        if port in (445, 139) and analyze_smb(t.ip, port, opts.timeout, svc):
            return svc
        svc.service = "open"
        svc.add("Protocol", "no TLS / SSH", "port open", INFO,
                "Open port without detectable TLS/SSH (plaintext or unknown protocol)", "A1")
    except Exception as exc:  # never let one port kill the scan
        svc.error = "%s: %s" % (type(exc).__name__, exc)
    finally:
        svc.duration = time.time() - start
        summarize(svc)
    return svc


def analyze_ike_host(t: Target, opts: Options) -> Optional[Service]:
    start = time.time()
    svc = Service(target=t.name, ip=t.ip, port=500, proto="udp", owner=opts.owner,
                  internet_facing=is_internet_facing(t.ip))
    try:
        if not analyze_ike(t.ip, svc, min(opts.timeout, 3.0), opts.depth):
            return None
    except Exception as exc:
        svc.error = "%s: %s" % (type(exc).__name__, exc)
    svc.duration = time.time() - start
    summarize(svc)
    return svc


def run_scan(targets: List[Target], opts: Options, prog: Optional[Progress] = None,
             on_result: Optional[Callable[[Service], None]] = None) -> List[Service]:
    prog = prog or Progress()
    probes = sum(1 if t.port else len([p for p in opts.ports if p not in UDP_PORTS]) for t in targets)
    prog.line(colors.c("[*] %d target(s), %d TCP port probe(s) - discovering open ports..." % (len(targets), probes),
                       "cyan"))
    open_ports = discover(targets, opts, prog)
    ike_targets = [t for t in targets
                   if opts.ike and ((t.port in UDP_PORTS) or (not t.port and any(p in UDP_PORTS for p in opts.ports)))]
    seen = set()
    ike_targets = [t for t in ike_targets if not (t.ip in seen or seen.add(t.ip))]
    zones: List[str] = []
    if opts.dnssec:
        for t in targets:
            if t.sni and t.sni not in zones:
                zones.append(t.sni)
    prog.line(colors.c("[*] %d open TCP port(s), %d IKE probe(s), %d DNSSEC lookup(s) - analysing cryptography..."
                       % (len(open_ports), len(ike_targets), len(zones)), "cyan"))
    results: List[Service] = []
    jobs = [("tcp", t, p) for t, p in open_ports] + [("ike", t, 500) for t in ike_targets] + \
           [("dns", Target(z, z, z), 53) for z in zones]
    if not jobs:
        return results
    total, done = len(jobs), 0
    ex = ThreadPoolExecutor(max_workers=max(1, min(opts.threads, total)))
    futs = {}
    try:
        for kind, t, p in jobs:
            if kind == "tcp":
                futs[ex.submit(analyze_port, t, p, opts)] = (kind, t, p)
            elif kind == "ike":
                futs[ex.submit(analyze_ike_host, t, opts)] = (kind, t, p)
            else:
                futs[ex.submit(analyze_dnssec, t.name, min(opts.timeout, 3.0), opts.dns_server)] = (kind, t, p)
        for fut in as_completed(futs):
            kind, t, p = futs[fut]
            done += 1
            try:
                svc = fut.result()
            except Exception as exc:
                prog.line("    [%d/%d] %s:%d  error: %s" % (done, total, t.name, p, exc))
                continue
            if svc is None:
                if kind == "ike":
                    prog.line("    [%d/%d] %s udp/500  no IKE responder" % (done, total, t.name))
                continue
            if kind == "dns":
                if any(r.service == "dnssec" and r.target == svc.target for r in results):
                    continue
            results.append(svc)
            prog.line("    [%d/%d] %s:%d/%s  %s  (%.1fs)" % (done, total, svc.target, svc.port, svc.proto,
                                                          svc.label or svc.service, svc.duration))
            if on_result:
                on_result(svc)
    except KeyboardInterrupt:
        prog.line(colors.c("[!] Interrupted - showing partial results", "yellow"))
        for f in futs:
            f.cancel()
    finally:
        ex.shutdown(wait=False)
    order = {"tcp": 0, "udp": 1, "dns": 2}
    results.sort(key=lambda s: (s.proto == "dns", _ip_key(s.ip), order.get(s.proto, 3), s.port))
    return results
