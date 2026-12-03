"""Command line entry point: interactive menu (default) or one-shot CLI mode for automation / CI."""

from __future__ import annotations

import argparse
import datetime as _dt
import os
import sys
from typing import List, Optional

from . import __version__, colors, pager, policy, report
from .local_scan import scan_local_system, scan_paths
from .models import WEAK, Service
from .net import PORT_PROFILES
from .scanner import Options, Progress, run_scan
from .targets import TargetError, expand_many, parse_ports, read_file

BANNER = r"""
   ____ _   _ ____    _    ____    ____   ____    _    _   _
  / ___| \ | / ___|  / \  |___ \  / ___| / ___|  / \  | \ | |
 | |   |  \| \___ \ / _ \   __) | \___ \| |     / _ \ |  \| |
 | |___| |\  |___) / ___ \ / __/   ___) | |___ / ___ \| |\  |
  \____|_| \_|____/_/   \_\_____| |____/ \____/_/   \_\_| \_|
"""

LARGE_SCAN = 5000
FORMATS = ("csv", "txt", "json", "cbom", "plan")


def print_banner() -> None:
    print(colors.c(BANNER, "bcyan"))
    print(colors.c("  Post-Quantum Cryptography (PQC) Inventory Scanner  |  NSA CNSA 2.0 readiness  |  v%s"
                   % __version__, "bold"))
    print(colors.c("  TLS | SSH | IPsec/IKE | SMB | STARTTLS | RDP | DNSSEC | OIDC/JWKS | certificates | keys |"
                   " code signing | trust store | Wi-Fi", "grey"))
    print(colors.c("  Exports: CSV, TXT, JSON, CycloneDX CBOM, mitigation plan (POA&M)", "grey"))
    print(colors.c("  Only scan systems you own or are authorized to test.", "yellow"))
    print()


def ask(prompt: str, default: str = "") -> str:
    suffix = colors.c(" [%s]" % default, "grey") if default else ""
    try:
        val = input(colors.c("? ", "bgreen") + prompt + suffix + ": ").strip()
    except EOFError:
        raise KeyboardInterrupt
    return val or default


def yes(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    ans = ask(prompt, d).lower()
    if ans == d.lower():
        return default
    return ans.startswith("y")


class Session:
    def __init__(self, opts: Options, use_pager: bool):
        self.opts = opts
        self.use_pager = use_pager
        self.results: List[Service] = []

    # ------------------------------------------------------------------ actions
    def scan(self, specs: List[str], port_hint: Optional[str] = None) -> None:
        try:
            targets = expand_many(specs)
        except (TargetError, ValueError) as exc:
            print(colors.c("[!] %s" % exc, "bred"))
            return
        if not targets:
            print(colors.c("[!] No targets", "bred"))
            return
        spec = port_hint or ask("Ports (auto | quick | crypto | web | all | 1-1024 | 22,443,500)", "auto")
        try:
            if spec == "auto":
                ports = PORT_PROFILES["crypto"]   # explicit URL / host:port ports are kept per target
            else:
                ports = parse_ports(spec)
                for t in targets:
                    t.port = None
        except ValueError as exc:
            print(colors.c("[!] %s" % exc, "bred"))
            return
        n = sum(1 if t.port else len(ports) for t in targets)
        if n > LARGE_SCAN and not yes("%d host x port probes. Continue?" % n):
            return
        self.opts.ports = ports
        self.opts.owner = ask("Owner / system tag for the inventory (optional)", self.opts.owner)
        try:
            self.results = run_scan(targets, self.opts, Progress())
        except KeyboardInterrupt:
            print(colors.c("\n[!] Scan cancelled", "yellow"))
            return
        self.after_scan()

    def local(self) -> None:
        prog = Progress()
        prog.line(colors.c("[*] Inventorying this machine: crypto libraries, SSH, trust store, Wi-Fi, IPsec, key dirs...",
                           "cyan"))
        try:
            self.results = scan_local_system()
        except KeyboardInterrupt:
            print(colors.c("\n[!] Cancelled", "yellow"))
            return
        self.after_scan()

    def files(self) -> None:
        raw = ask("Files / folders to scan (comma separated, e.g. C:\\certs, /etc/ssl, ~/Downloads)")
        if not raw:
            return
        paths = [p.strip().strip('"') for p in raw.split(",") if p.strip()]
        missing = [p for p in paths if not os.path.exists(os.path.expanduser(p))]
        if missing:
            print(colors.c("[!] not found: %s" % ", ".join(missing), "bred"))
            return
        all_files = yes("Inspect every file (slower; finds extension-less binaries)?", False)
        prog = Progress()
        try:
            self.results = scan_paths(paths, prog.status, all_files)
        except KeyboardInterrupt:
            print(colors.c("\n[!] Cancelled", "yellow"))
        prog.done()
        self.after_scan()

    def after_scan(self) -> None:
        self.show()
        if self.results and yes("Export results to file?", True):
            self.export()

    def show(self) -> None:
        if not self.results:
            print(colors.c("[i] No results.", "yellow"))
            return
        pager.page(report.render(self.results), self.use_pager)

    def export(self) -> None:
        if not self.results:
            print(colors.c("[i] Nothing to export yet.", "yellow"))
            return
        fmt = ask("Format (csv | txt | json | cbom | plan | all)", "csv").lower()
        fmts = list(FORMATS) if fmt == "all" else [f.strip() for f in fmt.split(",")]
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        for f in fmts:
            if f not in report.EXPORTERS:
                print(colors.c("[!] unknown format %s" % f, "bred"))
                continue
            path = ask("File name", "cnsa2scan_%s.%s" % (stamp, report.EXPORT_EXT[f]))
            try:
                report.EXPORTERS[f](self.results, path)
                print(colors.c("[+] %s" % os.path.abspath(path), "bgreen"))
            except OSError as exc:
                print(colors.c("[!] %s" % exc, "bred"))

    def settings(self) -> None:
        o = self.opts
        print(colors.c("Current settings:", "bold"))
        print("  timeout=%.1fs  connect_timeout=%.1fs  threads=%d  scan_threads=%d  depth=%s  pager=%s"
              % (o.timeout, o.connect_timeout, o.threads, o.scan_threads, o.depth, self.use_pager))
        print("  ike=%s  dnssec=%s  oidc=%s  dns_server=%s" % (o.ike, o.dnssec, o.oidc, o.dns_server or "system"))
        try:
            o.timeout = float(ask("Handshake timeout (s)", str(o.timeout)))
            o.connect_timeout = float(ask("Port-scan connect timeout (s)", str(o.connect_timeout)))
            o.threads = int(ask("Parallel service analyses", str(o.threads)))
            o.scan_threads = int(ask("Parallel port probes", str(o.scan_threads)))
        except ValueError:
            print(colors.c("[!] invalid number", "bred"))
        d = ask("Depth: full (enumerate everything) | quick", o.depth)
        o.depth = d if d in ("full", "quick") else o.depth
        o.ike = yes("Probe IPsec/IKE on UDP 500/4500?", o.ike)
        o.dnssec = yes("Check DNSSEC of host names?", o.dnssec)
        o.oidc = yes("Look for OIDC/OAuth signing keys on HTTPS?", o.oidc)
        o.dns_server = ask("DNS server for DNSSEC (empty = system)", o.dns_server or "") or None
        self.use_pager = yes("Use 'more' pager for long output?", self.use_pager)

    def reference(self) -> None:
        lines = [colors.c("NSA CSA 'Immediate Actions to Push Toward Post-Quantum' (PP-26-4956, Dec 2026)", "bold"), ""]
        for code, en in policy.NSA_ACTIONS:
            lines.append("  %s  %s" % (colors.c(code, "bcyan"), en))
        lines += ["", colors.c("What cnsa2scan covers per action:", "bold"),
                  "  A1  network discovery of TLS/SSH/IKE/SMB/STARTTLS/RDP/DNSSEC/OIDC, local libraries, keys,",
                  "      certificates, Wi-Fi; internet-facing flag; product versions; owner tag; CSV/CBOM inventory",
                  "  A2  TLS 1.3 + ML-KEM groups, cipher suites, weak curves, DH groups 22-24, IKEv2 profile",
                  "  A3  system trust store roots (key type/size), PQC roots present?",
                  "  A4  certificate chains, keys, JWKS, DNSSEC, Authenticode / Apple / JAR / PowerShell / OpenPGP",
                  "  A5  OpenSSH / OpenSSL / Dropbear versions able to do PQC",
                  "  A6  mitigation plan (POA&M) export with priority, proposed path, isolation column",
                  "", colors.c("CNSA 2.0 algorithms (CNSS Policy 15, Mar 2025)", "bgreen")]
        for a, spec, par in policy.CNSA2_TABLE:
            lines.append("  %-16s %-18s %s" % (a, spec, par))
        lines += ["", colors.c("CNSA 1.0 algorithms (interim, quantum-vulnerable)", "byellow")]
        for a, spec, par in policy.CNSA1_TABLE:
            lines.append("  %-16s %-18s %s" % (a, spec, par))
        lines += ["", colors.c("Not approved (flag in inventory):", "bred"),
                  "  DSA, EdDSA (Ed25519/Ed448), X25519/X448, P-256 and other curves, RSA/DH < 3072, SHA-1/SHA-256,",
                  "  AES-128, ChaCha20, CBC suites, TLS <= 1.1, SSH ssh-rsa/ssh-dss, IKEv1, IKE DH groups 22-24,",
                  "  pre-standard Kyber drafts, SMB1.",
                  "", colors.c("TLS 1.3 PQC groups (RFC 10024 / IANA):", "bold"),
                  "  SecP384r1MLKEM1024 (0x11ED), MLKEM1024 (0x0202)  -> CNSA 2.0",
                  "  X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB), MLKEM768 (0x0201) -> PQC hybrid",
                  "", colors.c("SSH PQC kex:", "bold"),
                  "  mlkem1024nistp384-sha384 -> CNSA 2.0;  mlkem768x25519-sha256, sntrup761x25519-sha512 -> PQC hybrid",
                  "", colors.c("IPsec PQC:", "bold"),
                  "  IKEv2 + RFC 9370 ADDKE ML-KEM-1024 (transform 37) -> CNSA 2.0;  RFC 8784 PPK -> interim", ""]
        lines += report.legend()
        pager.page(lines, self.use_pager)

    # ------------------------------------------------------------------ menu
    def menu(self) -> None:
        print_banner()
        items = [
            ("1", "Scan a single target (IP / host name / URL)"),
            ("2", "Scan an IP block (CIDR 10.0.0.0/24 or range 10.0.0.1-50)"),
            ("3", "Scan targets from a file (one per line)"),
            ("4", "Scan THIS machine (crypto libraries, SSH, trust store, Wi-Fi, IPsec, keys)"),
            ("5", "Scan files / folders (certificates, keys, keystores, code signing)"),
            ("6", "Show last results again"),
            ("7", "Export last results (CSV / TXT / JSON / CBOM / mitigation plan)"),
            ("8", "Settings"),
            ("9", "CNSA 2.0 / NSA advisory reference"),
            ("0", "Quit"),
        ]
        while True:
            print(colors.c("Main menu", "bold"))
            for k, txt in items:
                print("  %s %s" % (colors.c(k + ")", "bcyan"), txt))
            try:
                choice = ask("Choice").lower()
                if choice in ("0", "q", "quit", "exit"):
                    break
                if choice == "1":
                    t = ask("Target (e.g. example.com, 192.168.1.10, https://host:8443, host:22)")
                    if t:
                        self.scan([t])
                elif choice == "2":
                    t = ask("IP block")
                    if t:
                        self.scan([t])
                elif choice == "3":
                    path = ask("File path")
                    try:
                        self.scan(read_file(path))
                    except OSError as exc:
                        print(colors.c("[!] %s" % exc, "bred"))
                elif choice == "4":
                    self.local()
                elif choice == "5":
                    self.files()
                elif choice == "6":
                    self.show()
                elif choice == "7":
                    self.export()
                elif choice == "8":
                    self.settings()
                elif choice == "9":
                    self.reference()
                elif choice:
                    self.scan([choice])          # typing a target directly at the menu scans it
            except KeyboardInterrupt:
                print()
                continue
            print()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cnsa2scan",
        description="Post-Quantum Cryptography inventory scanner. Grades TLS, SSH, IPsec/IKE, SMB, STARTTLS, RDP, "
                    "DNSSEC, OIDC/JWKS, certificates, keys, code signing, trust stores and Wi-Fi against NSA CNSA 2.0 / "
                    "CNSA 1.0. Run without arguments for the interactive menu.",
        epilog="examples:\n  cnsa2scan\n  cnsa2scan -t example.com\n"
               "  cnsa2scan -t 10.0.0.0/24 -p crypto --csv inv.csv --cbom inv.cdx.json --plan poam.csv\n"
               "  cnsa2scan -f hosts.txt -p 22,443,500 --txt report.txt --no-pager\n"
               "  cnsa2scan --local --path /etc/ssl --path ~/build/artifacts --csv local.csv",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-t", "--target", action="append", default=[],
                   help="IP, host, URL, host:port, CIDR or range (repeatable / comma separated)")
    p.add_argument("-f", "--file", help="file with one target per line")
    p.add_argument("-p", "--ports", default=None,
                   help="auto | quick | crypto | web | all | 1-1024 | 22,443,500 (default: explicit port or 'crypto')")
    p.add_argument("--local", action="store_true", help="inventory this machine (libraries, SSH, trust store, Wi-Fi...)")
    p.add_argument("--path", action="append", default=[], help="scan files/folders for certs, keys and code signatures")
    p.add_argument("--all-files", action="store_true", help="with --path: inspect every file, not just known types")
    p.add_argument("--csv", help="write CSV inventory")
    p.add_argument("--txt", help="write plain-text report")
    p.add_argument("--json", help="write JSON")
    p.add_argument("--cbom", help="write CycloneDX 1.6 CBOM (cryptographic bill of materials)")
    p.add_argument("--plan", help="write mitigation plan / POA&M CSV (NSA Action 6)")
    p.add_argument("--owner", default="", help="owner / system tag written to the inventory")
    p.add_argument("--timeout", type=float, default=5.0, help="handshake timeout seconds (default 5)")
    p.add_argument("--connect-timeout", type=float, default=1.5, help="port-scan timeout seconds (default 1.5)")
    p.add_argument("--threads", type=int, default=10, help="parallel service analyses (default 10)")
    p.add_argument("--scan-threads", type=int, default=200, help="parallel port probes (default 200)")
    p.add_argument("--quick", action="store_true", help="quick depth: skip full suite / group enumeration")
    p.add_argument("--no-ike", action="store_true", help="do not probe IPsec/IKE (UDP 500/4500)")
    p.add_argument("--no-dnssec", action="store_true", help="do not check DNSSEC")
    p.add_argument("--no-oidc", action="store_true", help="do not look for OIDC/OAuth JWKS")
    p.add_argument("--dns-server", help="resolver for DNSSEC lookups (default: system resolver)")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--no-pager", action="store_true", help="print everything without 'more' paging")
    p.add_argument("--version", action="version", version="cnsa2scan %s" % __version__)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    import warnings

    warnings.filterwarnings("ignore", module="cryptography")
    warnings.filterwarnings("ignore", message=".*serial number.*")
    args = build_parser().parse_args(argv)
    colors.init(args.no_color)
    opts = Options(ports=PORT_PROFILES["crypto"], timeout=args.timeout, connect_timeout=args.connect_timeout,
                   threads=args.threads, scan_threads=args.scan_threads,
                   depth="quick" if args.quick else "full", owner=args.owner, ike=not args.no_ike,
                   dnssec=not args.no_dnssec, oidc=not args.no_oidc, dns_server=args.dns_server)
    sess = Session(opts, use_pager=not args.no_pager)
    specs = list(args.target)
    if args.file:
        specs += read_file(args.file)
    if not specs and not args.local and not args.path:
        try:
            sess.menu()
        except KeyboardInterrupt:
            print()
        return 0
    # ---------------------------------------------------------------- one-shot mode
    results: List[Service] = []
    try:
        if specs:
            targets = expand_many(specs)
            if args.ports not in (None, "auto"):
                opts.ports = parse_ports(args.ports)
                for t in targets:
                    t.port = None
            results += run_scan(targets, opts, Progress())
        if args.local:
            results += scan_local_system()
        if args.path:
            prog = Progress()
            results += scan_paths(args.path, prog.status, args.all_files)
            prog.done()
    except (TargetError, ValueError) as exc:
        print(colors.c("[!] %s" % exc, "bred"), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    for r in results:
        r.owner = r.owner or args.owner
    sess.results = results
    sess.show()
    for fmt in FORMATS:
        path = getattr(args, fmt)
        if path:
            report.EXPORTERS[fmt](results, path)
            print(colors.c("[+] %s -> %s" % (fmt.upper(), os.path.abspath(path)), "bgreen"), file=sys.stderr)
    # exit code 2 when anything is not approved -> usable as a CI/CD gate
    return 2 if any(f.rating == WEAK for s in results for f in s.findings) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
