"""Minimal client for the Pi-hole v6 REST API.

Only the parts DNSman needs: local DNS hosts, CNAME records, static DHCP hosts,
DHCP leases, the network table and a few config values. Changes are written with
a single PATCH /api/config so several edits land in one go.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

import httpx


class PiholeError(Exception):
    pass


@dataclass
class PiholeState:
    """Snapshot of everything DNSman reads from Pi-hole."""

    hosts: list[str] = field(default_factory=list)  # "IP NAME [NAME ...]"
    cnames: list[str] = field(default_factory=list)  # "CNAME,TARGET[,TTL]"
    dhcp_hosts: list[str] = field(default_factory=list)  # "MAC,IP,NAME[,...]"
    dhcp_active: bool = False
    dhcp_start: str = ""
    dhcp_end: str = ""
    dhcp_router: str = ""
    domain: str = ""
    leases: list[dict] = field(default_factory=list)
    devices: list[dict] = field(default_factory=list)


class PiholeClient:
    def __init__(self, url: str, password: str, verify_tls: bool = True,
                 transport: httpx.BaseTransport | None = None, timeout: float = 10.0):
        self.base = url.rstrip("/")
        if self.base and not self.base.endswith("/api"):
            self.base += "/api"
        self.password = password
        self._client = httpx.Client(verify=verify_tls, timeout=timeout, transport=transport)
        self._sid: str | None = None
        self._lock = threading.Lock()

    # --- auth -----------------------------------------------------------
    def _login(self) -> None:
        if not self.base:
            raise PiholeError("Pi-hole URL is not configured")
        try:
            r = self._client.post(f"{self.base}/auth", json={"password": self.password})
        except httpx.HTTPError as exc:
            raise PiholeError(f"Pi-hole not reachable: {exc}") from exc
        if r.status_code == 401:
            raise PiholeError("Pi-hole rejected the password")
        if r.status_code >= 400:
            raise PiholeError(f"Pi-hole login failed (HTTP {r.status_code})")
        session = r.json().get("session", {})
        if not session.get("valid"):
            raise PiholeError(session.get("message") or "Pi-hole login failed")
        # sid is null when Pi-hole has no password set at all.
        self._sid = session.get("sid") or ""

    def _request(self, method: str, path: str, **kwargs) -> dict:
        with self._lock:
            for attempt in range(2):
                if self._sid is None:
                    self._login()
                headers = {"X-FTL-SID": self._sid} if self._sid else {}
                try:
                    r = self._client.request(method, f"{self.base}{path}", headers=headers, **kwargs)
                except httpx.HTTPError as exc:
                    raise PiholeError(f"Pi-hole not reachable: {exc}") from exc
                if r.status_code == 401 and attempt == 0:
                    self._sid = None  # session expired, log in again
                    continue
                if r.status_code >= 400:
                    raise PiholeError(_error_message(r))
                return r.json() if r.content else {}
        raise PiholeError("Pi-hole authentication failed")

    def logout(self) -> None:
        if self._sid:
            try:
                self._client.delete(f"{self.base}/auth", headers={"X-FTL-SID": self._sid})
            except httpx.HTTPError:
                pass
        self._sid = None

    # --- reading --------------------------------------------------------
    def config(self) -> dict:
        return self._request("GET", "/config")["config"]

    def leases(self) -> list[dict]:
        return self._request("GET", "/dhcp/leases").get("leases", [])

    def network_devices(self) -> list[dict]:
        params = {"max_devices": 999, "max_addresses": 8}
        return self._request("GET", "/network/devices", params=params).get("devices", [])

    def state(self) -> PiholeState:
        cfg = self.config()
        dns = cfg.get("dns", {})
        dhcp = cfg.get("dhcp", {})
        domain = dns.get("domain", "")
        if isinstance(domain, dict):  # FTL >= 6.1 nests it as {name, local}
            domain = domain.get("name", "")
        state = PiholeState(
            hosts=list(dns.get("hosts", [])),
            cnames=list(dns.get("cnameRecords", [])),
            dhcp_hosts=list(dhcp.get("hosts", [])),
            dhcp_active=bool(dhcp.get("active", False)),
            dhcp_start=dhcp.get("start", ""),
            dhcp_end=dhcp.get("end", ""),
            dhcp_router=dhcp.get("router", ""),
            domain=domain,
        )
        try:
            state.leases = self.leases()
        except PiholeError:
            state.leases = []
        try:
            state.devices = self.network_devices()
        except PiholeError:
            state.devices = []
        return state

    # --- writing --------------------------------------------------------
    def write_lists(self, hosts: list[str] | None = None, cnames: list[str] | None = None,
                    dhcp_hosts: list[str] | None = None) -> None:
        """Replace the given lists in one PATCH request (one FTL reload)."""
        config: dict = {}
        if hosts is not None or cnames is not None:
            config["dns"] = {}
            if hosts is not None:
                config["dns"]["hosts"] = hosts
            if cnames is not None:
                config["dns"]["cnameRecords"] = cnames
        if dhcp_hosts is not None:
            config["dhcp"] = {"hosts": dhcp_hosts}
        if config:
            self._request("PATCH", "/config", json={"config": config})

    def test(self) -> str:
        """Log in and read the version. Returns a short status text."""
        self._sid = None
        self._login()
        try:
            info = self._request("GET", "/info/version")
            ftl = info.get("version", {}).get("ftl", {}).get("local", {}).get("version", "")
        except PiholeError:
            ftl = ""
        writable = True
        try:
            # A harmless no-op write tells us whether this session may change config.
            self._request("PATCH", "/config", json={"config": {}})
        except PiholeError as exc:
            if "read-only" in str(exc).lower() or "app_sudo" in str(exc):
                writable = False
        text = f"Connected to Pi-hole FTL {ftl}".strip()
        if not writable:
            text += " (read-only: enable webserver.api.app_sudo on the Pi-hole to allow changes)"
        return text


def _error_message(r: httpx.Response) -> str:
    try:
        err = r.json().get("error", {})
        msg = err.get("message") or err.get("key") or r.text
        hint = err.get("hint")
        if hint:
            msg = f"{msg} ({hint})"
        return f"Pi-hole error: {msg}"
    except ValueError:
        return f"Pi-hole error: HTTP {r.status_code}"
