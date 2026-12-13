"""Consistency check for the Pi-hole DNS data.

Finds broken CNAMEs, names that are both A record and CNAME, duplicate names and,
when the periodic table naming scheme is enabled, element hosts that are missing
or sit on the wrong IP. Where the fix is unambiguous, it is offered as a staged
change (draft) that the user can review before saving.
"""

from __future__ import annotations

import difflib
import ipaddress
from dataclasses import dataclass, field

from .elements import ELEMENTS, element_names, symbol_map
from .model import Snapshot, fqdn, norm, short


@dataclass
class Issue:
    severity: str  # "error", "warning", "info"
    title: str
    detail: str = ""
    fixes: list[tuple[str, str, str]] = field(default_factory=list)  # (kind, op, value)
    fix_text: str = ""

    @property
    def key(self) -> str:
        return "|".join(f"{k}:{o}:{v}" for k, o, v in self.fixes)


def _closest(name: str, candidates: list[str]) -> str | None:
    match = difflib.get_close_matches(name, candidates, n=1, cutoff=0.8)
    return match[0] if match else None


def run_checks(snap: Snapshot, network: str, element_scheme: bool) -> list[Issue]:
    issues: list[Issue] = []
    a = snap.a_records()
    cmap = snap.cname_map()
    domain = snap.domain
    all_names = sorted(set(a) | set(cmap) | set(snap.dhcp_names()))

    host_lines_by_ip: dict[str, list] = {}
    for h in snap.hosts:
        host_lines_by_ip.setdefault(h.ip, []).append(h)

    def primary(ip: str) -> str | None:
        lines = host_lines_by_ip.get(ip)
        return lines[0].names[0] if lines else None

    # Element bookkeeping (needed to avoid conflicting fixes below).
    net = None
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        pass
    use_elements = element_scheme and net is not None and net.version == 4 and net.prefixlen >= 24
    enames = element_names()
    symbols = symbol_map()

    def element_ip(number: int) -> str | None:
        if not use_elements:
            return None
        ip = net.network_address + number
        return str(ip) if ip in net else None

    misplaced: set[str] = set()  # A names of element X that sit on the IP of another element
    if use_elements:
        for h in snap.hosts:
            octet = int(ipaddress.ip_address(h.ip)) & 0xFF if ipaddress.ip_address(h.ip) in net else None
            if octet is None:
                continue
            for n in h.names:
                number = enames.get(short(n))
                if number and number != octet and octet in ELEMENTS:
                    misplaced.add(norm(n))

    # 1. CNAMEs whose target does not resolve
    for c in snap.cnames:
        if snap.resolve(c.target):
            continue
        fixes: list[tuple[str, str, str]] = []
        fix_text = ""
        better = None
        number = symbols.get(short(c.name)) or enames.get(short(c.name))
        if number and element_ip(number):
            expected = {k for k, v in enames.items() if v == number}
            if short(c.target) in expected:
                issues.append(Issue(
                    "error", f"CNAME {c.name} points to {c.target}, which does not exist",
                    "The A record of this element has a different spelling; renaming it (see below) solves this."))
                continue
            better = primary(element_ip(number))
        if not better:
            better = _closest(norm(c.target), all_names)
        if better:
            new = ",".join([c.name, better] + ([c.ttl] if c.ttl else []))
            fixes = [("cname", "delete", c.raw), ("cname", "add", new)]
            fix_text = f"Point {c.name} to {better}"
        issues.append(Issue("error", f"CNAME {c.name} points to {c.target}, which does not exist",
                            "Lookups for this name fail.", fixes, fix_text))

    # 2. Names that are both A record and CNAME
    for name in sorted(set(a) & set(cmap)):
        issues.append(Issue(
            "error", f"{name} is both an A record and a CNAME",
            f"A record on {', '.join(a[name])}, CNAME to {', '.join(cmap[name])}. "
            "A name may only have one of both; remove one of them in the DNS tab.",
        ))

    # 3. Same CNAME defined twice
    for name, targets in sorted(cmap.items()):
        if len(targets) > 1:
            issues.append(Issue("error", f"CNAME {name} is defined {len(targets)} times",
                                f"Targets: {', '.join(targets)}"))

    # 4. Bare names without domain that also exist with domain
    if domain:
        for name in sorted(set(a) | set(cmap)):
            if "." in name:
                continue
            full = f"{name}.{domain}"
            if full in a or full in cmap:
                a_ips, b_ips = snap.resolve(name), snap.resolve(full)
                if set(a_ips) != set(b_ips):
                    issues.append(Issue(
                        "warning", f"{name} and {full} point to different hosts",
                        f"{name} → {', '.join(a_ips) or '–'}, {full} → {', '.join(b_ips) or '–'}",
                    ))
                else:
                    issues.append(Issue("info", f"{name} exists without domain", f"Also defined as {full}."))

    # 5. Same A name on several IPs
    for name, ips in sorted(a.items()):
        if len(set(ips)) > 1:
            issues.append(Issue("warning", f"{name} has A records on {len(set(ips))} IPs",
                                ", ".join(sorted(set(ips)))))

    # 6. Several A records on one IP: PTR answers with the first one
    for ip, lines in sorted(host_lines_by_ip.items()):
        names = [n for line in lines for n in line.names]
        if len(names) > 1 and not any(norm(n) in misplaced for n in names):
            issues.append(Issue("info", f"{ip} has {len(names)} A records",
                                f"Reverse lookup (PTR) returns {names[0]}. Others: {', '.join(names[1:])}. "
                                "Use CNAMEs for additional names."))

    # 7. Static DHCP conflicts
    seen_mac: dict[str, str] = {}
    seen_ip: dict[str, str] = {}
    for d in snap.dhcp:
        if d.mac and d.mac in seen_mac:
            issues.append(Issue("error", f"MAC {d.mac} has two static DHCP leases", f"{seen_mac[d.mac]} and {d.ip}"))
        if d.ip and d.ip in seen_ip:
            issues.append(Issue("error", f"{d.ip} is statically assigned twice", f"{seen_ip[d.ip]} and {d.mac}"))
        seen_mac[d.mac], seen_ip[d.ip] = d.ip, d.mac

    order = {"error": 0, "warning": 1, "info": 2}
    if not use_elements:
        issues.sort(key=lambda i: order[i.severity])
        return issues

    # --- periodic table naming scheme ---
    for number, (symbol, english, german) in ELEMENTS.items():
        ip = element_ip(number)
        if not ip:
            continue
        lines = host_lines_by_ip.get(ip, [])
        names = [n for line in lines for n in line.names]
        expected = {english, german} | {k for k, v in enames.items() if v == number}

        # 8. No A record at all
        if not names:
            new = f"{ip} {fqdn(german, domain)}"
            issues.append(Issue("error", f"{ip} ({english}) has no A record", "",
                                [("hosts", "add", new)], f"Add {fqdn(german, domain)}"))
            continue

        # 9. Element name A records placed on this IP that belong to another element
        for line in lines:
            for n in line.names:
                if norm(n) in misplaced:
                    other = enames[short(n)]
                    fixes, fix_text = [], ""
                    if len(line.names) == 1:
                        fixes = [("hosts", "delete", line.raw)]
                        fix_text = f"Remove {n} from {ip}"
                    issues.append(Issue(
                        "error", f"{n} is on {ip}, but {ELEMENTS[other][1]} has number {other}",
                        f"Expected on {element_ip(other)}.", fixes, fix_text))

        # 10. None of the names matches the element
        if not any(short(n) in expected for n in names):
            first = lines[0]
            guess = _closest(short(first.names[0]), sorted(expected)) or german
            new_name = fqdn(guess, domain) if "." in first.names[0] else guess
            referenced = norm(first.names[0]) in {t for ts in cmap.values() for t in ts}
            fixes, fix_text = [], ""
            if len(first.names) == 1 and not referenced:
                fixes = [("hosts", "delete", first.raw), ("hosts", "add", f"{ip} {new_name}")]
                fix_text = f"Rename {first.names[0]} to {new_name}"
            wanted = german if english == german else f"{english}/{german}"
            issues.append(Issue(
                "warning", f"{ip} is named {', '.join(names)}, expected {wanted}",
                "Probably a typo." if fixes else "Rename it in the DNS tab.", fixes, fix_text))

        # 11. Symbol CNAME missing or pointing elsewhere
        sym = norm(fqdn(symbol, domain))
        sym_short = symbol.lower()
        target_names = cmap.get(sym) or cmap.get(sym_short)
        main = names[0]
        if not target_names:
            if sym in a or sym_short in a:
                continue
            new = f"{fqdn(symbol, domain)},{main}"
            issues.append(Issue("warning", f"Symbol {symbol} is missing for {ip}", "",
                                [("cname", "add", new)], f"Add CNAME {fqdn(symbol, domain)} → {main}"))
            continue
        resolved = snap.resolve(sym if sym in cmap else sym_short)
        if resolved and ip not in resolved:
            if norm(target_names[0]) in misplaced:
                issues.append(Issue(
                    "error", f"Symbol {symbol} resolves to {', '.join(resolved)} instead of {ip}",
                    f"It points to {target_names[0]}; fixing the misplaced A record above solves this."))
            else:
                raw = next(c.raw for c in snap.cnames if norm(c.name) in (sym, sym_short))
                cname = next(c for c in snap.cnames if c.raw == raw)
                issues.append(Issue(
                    "error", f"Symbol {symbol} resolves to {', '.join(resolved)} instead of {ip}", "",
                    [("cname", "delete", raw), ("cname", "add", f"{cname.name},{main}")],
                    f"Point {cname.name} to {main}"))

    order = {"error": 0, "warning": 1, "info": 2}
    issues.sort(key=lambda i: order[i.severity])
    return issues
