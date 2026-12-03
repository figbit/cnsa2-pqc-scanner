"""Report rendering: coloured console view, TXT, CSV and JSON exports."""

from __future__ import annotations

import csv
import datetime as _dt
import json
import shutil
import textwrap
from collections import OrderedDict
from dataclasses import asdict
from typing import List

from . import __version__, colors
from .models import CNSA1, CNSA2, INFO, PQC, WEAK, Service

TAGS = {
    CNSA2: ("[ CNSA 2.0 ]", "bgreen"),
    PQC: ("[ PQC      ]", "green"),
    CNSA1: ("[ CNSA 1.0 ]", "byellow"),
    WEAK: ("[ WEAK     ]", "bred"),
    INFO: ("[ info     ]", "cyan"),
}



def tag(rating: str) -> str:
    text, color = TAGS.get(rating, (rating, ""))
    return colors.c(text, color)


def legend() -> List[str]:
    return [
        colors.c("Legend:", "bold"),
        "  %s %s" % (tag(CNSA2), "Recommended - post-quantum / CNSA 2.0 approved"),
        "  %s %s" % (tag(PQC), "Recommended - quantum-resistant hybrid (not CNSA 2.0 parameters)"),
        "  %s %s" % (tag(CNSA1), "Interim - classical CNSA 1.0, quantum-vulnerable; plan migration"),
        "  %s %s" % (tag(WEAK), "NOT recommended - deprecated / not approved; remediate"),
        "  %s %s" % (tag(INFO), "Inventory information"),
        colors.c("  A1..A6 = NSA advisory 'Immediate Actions to Push Toward Post-Quantum' action numbers", "grey"),
    ]


def _cat(name: str) -> str:
    return name


def render_service(svc: Service, width: int) -> List[str]:
    out: List[str] = []
    label = svc.label or svc.service
    if svc.proto == "file":
        kind, title = "File", svc.target
    elif svc.proto == "local":
        kind, title = "Check", label
        label = ""
    elif svc.proto == "dns":
        kind, title = "Zone", svc.target
        label = "DNSSEC"
    else:
        kind, title = "Port", "%s:%d/%s" % (svc.ip, svc.port, svc.proto)
    head = colors.c("  +-- %s " % kind, "bblue") + colors.c(title, "bold") + "  " + colors.c(label, "bcyan")
    if svc.product:
        head += colors.c("  [%s]" % svc.product, "grey")
    out.append(head)
    if svc.error and not svc.findings:
        out.append("  |   " + colors.c("error: " + svc.error, "yellow"))
    item_w = max([18] + [len(f.item) for f in svc.findings])
    item_w = min(item_w, 46 if width >= 140 else 34)
    val_w = min(max([10] + [len(f.value) for f in svc.findings]), 20)
    comment_indent = 6 + 12 + 1 + 12 + 1 + item_w + 1 + val_w + 1
    for f in svc.findings:
        cat = _cat(f.category)[:12].ljust(12)
        item = f.item if len(f.item) <= item_w else f.item[:item_w - 1] + "~"
        val = f.value if len(f.value) <= val_w else f.value[:val_w - 1] + "~"
        comment = f.comment + (" (%s)" % f.action if f.action else "")
        prefix = "  |   %s %s %s %s " % (tag(f.rating), colors.c(cat, "grey"), item.ljust(item_w), val.ljust(val_w))
        avail = max(30, width - comment_indent)
        lines = textwrap.wrap(comment, avail) or [""]
        color = {WEAK: "red", CNSA1: "yellow", CNSA2: "green", PQC: "green"}.get(f.rating, "grey")
        if f.category == "Verdict":
            prefix = "  |   %s %s %s %s " % (tag(f.rating), colors.c(cat, "bold"), colors.c(item.ljust(item_w), "bold"),
                                             colors.c(val.ljust(val_w), "bold"))
        out.append(prefix + colors.c(lines[0], color))
        for extra in lines[1:]:
            out.append("  |" + " " * (comment_indent - 3) + colors.c(extra, color))
    out.append("  |")
    return out


def render(results: List[Service], width: int = 0) -> List[str]:
    width = width or shutil.get_terminal_size((140, 40)).columns
    lines: List[str] = []
    lines.append(colors.c("=" * min(width, 140), "bblue"))
    lines.append(colors.c("  CNSA 2.0 / PQC CRYPTOGRAPHIC INVENTORY REPORT", "bold")
                 + colors.c("   cnsa2scan v%s  %s" % (__version__, _dt.datetime.now().strftime("%Y-%m-%d %H:%M")), "grey"))
    lines.append(colors.c("=" * min(width, 140), "bblue"))
    lines.extend(legend())
    lines.append("")
    hosts: "OrderedDict[tuple, List[Service]]" = OrderedDict()
    for s in results:
        key = ("Local files", "local") if s.proto == "file" else \
            ("Local system %s" % s.target, "local") if s.proto == "local" else \
            ("DNSSEC", "dns") if s.proto == "dns" else (s.target, s.ip)
        hosts.setdefault(key, []).append(s)
    for (name, ip), svcs in hosts.items():
        hdr = name if name == ip or ip in ("local", "dns") else "%s (%s)" % (name, ip)
        lines.append(colors.c("##### %s " % hdr, "bmagenta") + colors.c("#" * max(3, min(width, 140) - len(hdr) - 7), "magenta"))
        for svc in svcs:
            lines.extend(render_service(svc, width))
        lines.append("")
    lines.extend(render_summary(results, width))
    return lines


def render_summary(results: List[Service], width: int = 120) -> List[str]:
    bar_line = colors.c("=" * min(width, 140), "bblue")
    lines = [bar_line, colors.c("  EXECUTIVE SUMMARY", "bold"), bar_line]
    network = [s for s in results if s.proto in ("tcp", "udp")]
    kex = [s for s in results if s.needs_pqc_kex]
    files = [s for s in results if s.proto == "file"]
    hosts = {s.ip for s in network}
    counts = {r: sum(s.count(r) for s in results) for r in (CNSA2, PQC, CNSA1, WEAK)}
    lines.append("  Hosts: %d   Network services: %d   Key-exchange services (TLS/SSH/IKE): %d   Files with crypto: %d"
                 % (len(hosts), len(network), len(kex), len(files)))
    lines.append("  Internet-facing services: %d" % sum(1 for s in network if s.internet_facing))
    lines.append("  " + "   ".join("%s %d" % (tag(r), counts[r]) for r in (CNSA2, PQC, CNSA1, WEAK)))
    pq_ok = [s for s in kex if s.pqc_kex]
    pq_no = [s for s in kex if not s.pqc_kex]
    if kex:
        pct = 100.0 * len(pq_ok) / len(kex)
        filled = int(round(40 * pct / 100))
        bar = colors.c("#" * filled, "bgreen") + colors.c("-" * (40 - filled), "bred")
        lines.append("  Post-quantum key exchange readiness: [%s] %.0f%% (%d/%d)" % (bar, pct, len(pq_ok), len(kex)))
    lines.append("")
    if pq_no:
        lines.append(colors.c("  PRIORITY - no PQC key exchange (harvest-now-decrypt-later risk), highest priority first:",
                              "bred"))
        for s in sorted(pq_no, key=lambda x: -x.priority())[:40]:
            no13 = any(f.item == "TLS 1.3" and f.rating == WEAK for f in s.findings)
            why = {"ssh": "no mlkem/sntrup kex", "ike": "no ML-KEM ADDKE / PPK"}.get(
                s.service, "no TLS 1.3" if no13 else "no ML-KEM group enabled")
            lines.append(colors.c("    - [p%d] %s:%d/%s %s  -> %s%s" % (s.priority(), s.target, s.port, s.proto,
                                                                     s.label or s.service, why,
                                                                     "  (internet-facing)" if s.internet_facing else ""),
                                  "red"))
    if pq_ok:
        lines.append(colors.c("  Quantum-resistant key exchange in place:", "bgreen"))
        for s in pq_ok:
            lines.append(colors.c("    + %s:%d/%s %s  (%s)" % (s.target, s.port, s.proto, s.label or s.service,
                                                             ", ".join(sorted(set(s.pqc_kex)))[:80]), "green"))
    def where(s: Service) -> str:
        return s.target if s.proto in ("file", "local", "dns") else "%s:%d" % (s.target, s.port)
    groups = [
        ("Certificates / keys needing reissue (NSA Action 4)", ("Certificate", "Key", "HostKey", "Identity")),
        ("Code / package / DNSSEC signing not CNSA (NSA Action 4)", ("Signing",)),
        ("Roots of trust (NSA Action 3)", ("TrustStore",)),
        ("Deprecated protocols to disable (TLS<=1.1, SSH-1, IKEv1, SMB1, cleartext)", ("Protocol",)),
        ("Software to update for PQC (NSA Action 5)", ("Product",)),
    ]
    for title, cats in groups:
        hit = sorted({where(s) for s in results for f in s.findings if f.category in cats and f.rating == WEAK})
        if hit:
            lines.append(colors.c("  %s: %d" % (title, len(hit)), "yellow"))
            lines.append(colors.c("      " + ", ".join(hit[:12]) + (" ..." if len(hit) > 12 else ""), "grey"))
    lines.append("")
    lines.append(colors.c("  Next steps (NSA PP-26-4956): A1 keep this inventory with owners -> A2 TLS 1.3 + ML-KEM ->", "grey"))
    lines.append(colors.c("  A3/A4 PQC CAs, certificates, code signing -> A5 update software/firmware -> A6 isolate & monitor", "grey"))
    lines.append(colors.c("  what cannot be fixed (export the mitigation plan with --plan).", "grey"))
    return lines


# --------------------------------------------------------------------------- exports

CSV_FIELDS = ["scan_time", "target", "ip", "port", "proto", "service", "label", "product", "category", "item",
              "value", "rating", "comment", "nsa_action", "owner", "notes"]


def export_csv(results: List[Service], path: str) -> None:
    now = _dt.datetime.now().isoformat(timespec="seconds")
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(CSV_FIELDS)
        for s in results:
            rows = s.findings or []
            if not rows:
                w.writerow([now, s.target, s.ip, s.port, s.proto, s.service, s.label, s.product, "", "", "", "",
                            s.error or "", "", s.owner, ""])
            for f in rows:
                w.writerow([now, s.target, s.ip, s.port, s.proto, s.service, s.label, s.product, f.category,
                            f.item.strip(), f.value, f.rating, f.comment, f.action, s.owner, ""])


def export_txt(results: List[Service], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for line in render(results, width=160):
            fh.write(colors.strip(line) + "\n")


def export_json(results: List[Service], path: str) -> None:
    data = {"tool": "cnsa2scan", "version": __version__,
            "scan_time": _dt.datetime.now().isoformat(timespec="seconds"),
            "services": [asdict(s) for s in results]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


from .exports import export_cbom, export_plan  # noqa: E402

EXPORTERS = {"csv": export_csv, "txt": export_txt, "json": export_json, "cbom": export_cbom, "plan": export_plan}
EXPORT_EXT = {"csv": "csv", "txt": "txt", "json": "json", "cbom": "cdx.json", "plan": "plan.csv"}
