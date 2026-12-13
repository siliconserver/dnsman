"""Turns raw Pi-hole lists into something useful: per-IP view, validation, draft handling."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .pihole import PiholeState

MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)
TRANSLIT = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss",
                          "Ä": "Ae", "Ö": "Oe", "Ü": "Ue", " ": "-", "_": "-"})


# --- names -----------------------------------------------------------------

def norm(name: str) -> str:
    return name.strip().rstrip(".").lower()


def short(name: str) -> str:
    return norm(name).split(".")[0]


def fqdn(name: str, domain: str) -> str:
    """Append the default domain to bare names."""
    name = name.strip().rstrip(".")
    if domain and "." not in name:
        return f"{name}.{domain}"
    return name


def suggest_hostname(text: str) -> str:
    """'Großes NAS' -> 'grosses-nas'."""
    s = text.strip().translate(TRANSLIT).lower()
    s = re.sub(r"[^a-z0-9.-]", "", s)
    s = re.sub(r"-{2,}", "-", s).strip("-.")
    return s


def valid_hostname(name: str) -> bool:
    name = name.rstrip(".")
    if not name or len(name) > 253:
        return False
    return all(LABEL_RE.match(label) for label in name.split("."))


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def ip_key(ip: str):
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (9, 0)


# --- parsing ---------------------------------------------------------------

@dataclass
class HostEntry:
    raw: str
    ip: str
    names: list[str]


@dataclass
class CnameEntry:
    raw: str
    name: str
    target: str
    ttl: str = ""


@dataclass
class DhcpEntry:
    raw: str
    mac: str = ""
    ip: str = ""
    hostname: str = ""
    extra: list[str] = field(default_factory=list)


def parse_host(raw: str) -> HostEntry | None:
    parts = raw.split()
    if len(parts) < 2:
        return None
    return HostEntry(raw=raw, ip=parts[0], names=parts[1:])


def parse_cname(raw: str) -> CnameEntry | None:
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) < 2:
        return None
    return CnameEntry(raw=raw, name=parts[0], target=parts[1], ttl=parts[2] if len(parts) > 2 else "")


def parse_dhcp(raw: str) -> DhcpEntry:
    entry = DhcpEntry(raw=raw)
    for part in (p.strip() for p in raw.split(",")):
        if not part:
            continue
        if not entry.mac and MAC_RE.match(part):
            entry.mac = part.lower()
        elif not entry.ip and valid_ip(part) and "." in part:
            entry.ip = part
        elif (not entry.hostname and valid_hostname(part) and not part[0].isdigit()
              and part not in ("ignore", "infinite") and ":" not in part):
            entry.hostname = part
        else:
            entry.extra.append(part)
    return entry


def normalize_entry(kind: str, value: str) -> str:
    if kind == "hosts":
        return " ".join(value.split())
    return ",".join(p.strip() for p in value.split(","))


# --- the parsed snapshot -----------------------------------------------------

@dataclass
class Snapshot:
    hosts: list[HostEntry]
    cnames: list[CnameEntry]
    dhcp: list[DhcpEntry]
    leases: list[dict]
    devices: list[dict]
    domain: str

    @classmethod
    def from_state(cls, state: PiholeState, domain: str) -> Snapshot:
        return cls(
            hosts=[h for h in (parse_host(r) for r in state.hosts) if h],
            cnames=[c for c in (parse_cname(r) for r in state.cnames) if c],
            dhcp=[parse_dhcp(r) for r in state.dhcp_hosts],
            leases=state.leases,
            devices=state.devices,
            domain=domain,
        )

    # name -> list of IPs (A records and DHCP host names)
    def a_records(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {}
        for h in self.hosts:
            for n in h.names:
                result.setdefault(norm(n), []).append(h.ip)
        return result

    def dhcp_names(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {}
        for d in self.dhcp:
            if d.hostname and d.ip:
                for n in {norm(d.hostname), norm(fqdn(d.hostname, self.domain))}:
                    result.setdefault(n, []).append(d.ip)
        return result

    def cname_map(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {}
        for c in self.cnames:
            result.setdefault(norm(c.name), []).append(norm(c.target))
        return result

    def resolve(self, name: str, depth: int = 0) -> list[str]:
        """Resolve a name to IPs like dnsmasq would (A records, DHCP names, CNAME chains)."""
        name = norm(name)
        a = self.a_records()
        if name in a:
            return a[name]
        if depth < 8:
            cmap = self.cname_map()
            if name in cmap:
                return self.resolve(cmap[name][0], depth + 1)
        dn = self.dhcp_names()
        if name in dn:
            return dn[name]
        # bare name without domain: try with the default domain
        if "." not in name and self.domain:
            full = f"{name}.{self.domain}"
            if full in a or full in self.cname_map():
                return self.resolve(full, depth + 1)
        return []

    def aliases_for(self, names: list[str]) -> list[str]:
        """All CNAMEs that (directly or via other CNAMEs) point to one of the names."""
        targets = {norm(n) for n in names}
        found: list[str] = []
        changed = True
        while changed:
            changed = False
            for c in self.cnames:
                n, t = norm(c.name), norm(c.target)
                if t in targets and n not in targets:
                    targets.add(n)
                    found.append(c.name)
                    changed = True
        return found


# --- per-IP view -------------------------------------------------------------

@dataclass
class IpInfo:
    ip: str
    octet: int
    names: list[str] = field(default_factory=list)  # A records, first one is the PTR name
    aliases: list[str] = field(default_factory=list)
    dhcp_static: DhcpEntry | None = None
    lease: dict | None = None
    seen: dict | None = None
    in_range: bool = False
    special: str = ""  # "network", "broadcast", "router"
    device: str = ""
    note: str = ""
    mac_device: str = ""
    ping: bool | None = None
    element: tuple | None = None

    @property
    def ptr(self) -> str:
        if self.names:
            return self.names[0]
        if self.dhcp_static and self.dhcp_static.hostname:
            return self.dhcp_static.hostname
        return ""

    @property
    def status(self) -> str:
        if self.special in ("network", "broadcast"):
            return "reserved"
        if self.device:
            return "assigned"
        if self.dhcp_static:
            return "dhcp-static"
        if self.lease:
            return "lease"
        if self.mac_device:
            return "assigned"
        if self.ping or self.special == "router":
            return "unknown"
        return "free"

    @property
    def free_static(self) -> bool:
        """Free for a new static assignment: unused and outside the DHCP range."""
        return self.status == "free" and not self.in_range

    @property
    def display_device(self) -> str:
        return self.device or self.mac_device


def ip_in_range(ip: str, start: str, end: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return ipaddress.ip_address(start) <= a <= ipaddress.ip_address(end)
    except ValueError:
        return False


def build_ip_map(snap: Snapshot, network: str, dhcp_start: str, dhcp_end: str, router: str,
                 ip_labels: dict, mac_labels: dict, ping: dict[str, bool],
                 elements: dict | None = None) -> list[IpInfo]:
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return []
    if net.version != 4 or net.num_addresses > 4096:
        return []

    by_ip: dict[str, list[str]] = {}
    for h in snap.hosts:
        by_ip.setdefault(h.ip, []).extend(h.names)
    dhcp_by_ip = {d.ip: d for d in snap.dhcp if d.ip}
    lease_by_ip = {l.get("ip"): l for l in snap.leases}
    seen_by_ip: dict[str, dict] = {}
    for dev in snap.devices:
        for addr in dev.get("ips", []):
            seen_by_ip[addr.get("ip")] = {**addr, "hwaddr": dev.get("hwaddr", "")}

    result = []
    for addr in net:
        ip = str(addr)
        info = IpInfo(ip=ip, octet=int(addr) & 0xFF)
        if addr == net.network_address and net.prefixlen < 31:
            info.special = "network"
        elif addr == net.broadcast_address and net.prefixlen < 31:
            info.special = "broadcast"
        elif ip == router:
            info.special = "router"
        info.names = by_ip.get(ip, [])
        info.aliases = snap.aliases_for(info.names) if info.names else []
        info.dhcp_static = dhcp_by_ip.get(ip)
        info.lease = lease_by_ip.get(ip)
        info.seen = seen_by_ip.get(ip)
        info.in_range = ip_in_range(ip, dhcp_start, dhcp_end)
        label = ip_labels.get(ip)
        if label:
            info.device, info.note = label["device"], label["note"]
        mac = ""
        if info.dhcp_static:
            mac = info.dhcp_static.mac
        elif info.lease:
            mac = (info.lease.get("hwaddr") or "").lower()
        if mac and mac in mac_labels:
            info.mac_device = mac_labels[mac]["device"]
        info.ping = ping.get(ip)
        if elements and net.prefixlen >= 24:
            info.element = elements.get(info.octet)
        result.append(info)
    return result


# --- drafts --------------------------------------------------------------------

def apply_drafts(current: list[str], kind: str, drafts: list) -> tuple[list[str], list[str]]:
    """Apply staged changes to a Pi-hole list. Returns (new list, problems)."""
    result = list(current)
    normalized = [normalize_entry(kind, v) for v in result]
    problems: list[str] = []
    for d in drafts:
        if d["kind"] != kind:
            continue
        value = normalize_entry(kind, d["value"])
        if d["op"] == "delete":
            if value in normalized:
                i = normalized.index(value)
                del result[i], normalized[i]
            else:
                problems.append(f"'{d['value']}' no longer exists in Pi-hole")
        else:
            if value in normalized:
                problems.append(f"'{d['value']}' already exists in Pi-hole")
            else:
                result.append(value)
                normalized.append(value)
    return result, problems


def validate_new(kind: str, value: str, snap: Snapshot, network: str = "") -> list[str]:
    """Validate a value before it is staged. Returns error messages (empty = ok)."""
    errors: list[str] = []
    if kind == "hosts":
        h = parse_host(value)
        if not h:
            return ["Enter an IP address and a hostname"]
        if not valid_ip(h.ip):
            errors.append(f"'{h.ip}' is not a valid IP address")
        for n in h.names:
            if not valid_hostname(n):
                errors.append(f"'{n}' is not a valid hostname (try '{suggest_hostname(n)}')")
            elif norm(n) in snap.cname_map():
                errors.append(f"'{n}' already exists as CNAME")
    elif kind == "cname":
        c = parse_cname(value)
        if not c:
            return ["Enter a name and a target"]
        for n in (c.name, c.target):
            if not valid_hostname(n):
                errors.append(f"'{n}' is not a valid hostname (try '{suggest_hostname(n)}')")
        if c.ttl and not c.ttl.isdigit():
            errors.append("TTL must be a number of seconds")
        if norm(c.name) in snap.a_records():
            errors.append(f"'{c.name}' already exists as A record")
        if norm(c.name) in snap.cname_map():
            errors.append(f"'{c.name}' already exists as CNAME")
        if norm(c.name) == norm(c.target):
            errors.append("A CNAME cannot point to itself")
    elif kind == "dhcp":
        d = parse_dhcp(value)
        if not d.mac:
            errors.append("Enter a valid MAC address (aa:bb:cc:dd:ee:ff)")
        if not d.ip:
            errors.append("Enter a valid IPv4 address")
        if d.extra:
            errors.append(f"Could not understand: {', '.join(d.extra)}")
        for other in snap.dhcp:
            if d.mac and other.mac == d.mac:
                errors.append(f"MAC {d.mac} already has a static lease ({other.ip})")
            if d.ip and other.ip == d.ip:
                errors.append(f"{d.ip} is already assigned to {other.mac}")
        if d.ip and network:
            try:
                if ipaddress.ip_address(d.ip) not in ipaddress.ip_network(network, strict=False):
                    errors.append(f"{d.ip} is outside the network {network}")
            except ValueError:
                pass
    return errors
