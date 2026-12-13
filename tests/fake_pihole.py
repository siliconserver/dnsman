"""An in-memory stand-in for the Pi-hole v6 API, used by tests and the demo."""

from __future__ import annotations

import json
import time

import httpx

from app.elements import ELEMENTS


class FakePihole:
    def __init__(self, password: str = "secret", domain: str = "home.lan", app_sudo: bool = True):
        self.password = password
        self.app_sudo = app_sudo
        self.sids: set[str] = set()
        self.patches: list[dict] = []
        self.config = {
            "dns": {"hosts": [], "cnameRecords": [], "domain": {"name": domain, "local": True}},
            "dhcp": {"active": True, "start": "", "end": "", "router": "", "hosts": []},
        }
        self.leases: list[dict] = []
        self.devices: list[dict] = []

    # httpx.MockTransport handler
    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/auth" and request.method == "POST":
            body = json.loads(request.content or b"{}")
            if body.get("password") != self.password:
                return httpx.Response(401, json={"session": {"valid": False, "message": "password incorrect"}})
            sid = f"sid{len(self.sids) + 1}"
            self.sids.add(sid)
            return httpx.Response(200, json={"session": {"valid": True, "sid": sid, "validity": 1800}})
        if request.headers.get("X-FTL-SID") not in self.sids:
            return httpx.Response(401, json={"error": {"key": "unauthorized", "message": "Unauthorized"}})
        if path == "/api/auth" and request.method == "DELETE":
            self.sids.discard(request.headers.get("X-FTL-SID"))
            return httpx.Response(204)
        if path == "/api/config" and request.method == "GET":
            return httpx.Response(200, json={"config": self.config})
        if path == "/api/config" and request.method == "PATCH":
            if not self.app_sudo:
                return httpx.Response(403, json={"error": {
                    "key": "forbidden", "message": "Unable to change configuration (read-only)",
                    "hint": "The current app session is not allowed to modify Pi-hole config settings "
                            "(webserver.api.app_sudo is false)"}})
            body = json.loads(request.content)["config"]
            self.patches.append(body)
            for section, values in body.items():
                self.config.setdefault(section, {}).update(values)
            return httpx.Response(200, json={"config": self.config})
        if path == "/api/dhcp/leases":
            return httpx.Response(200, json={"leases": self.leases})
        if path == "/api/network/devices":
            return httpx.Response(200, json={"devices": self.devices})
        if path == "/api/info/version":
            return httpx.Response(200, json={"version": {"ftl": {"local": {"version": "v6.6"}}}})
        return httpx.Response(404, json={"error": {"key": "not_found", "message": "Not found"}})

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def demo_pihole() -> FakePihole:
    """A home network that follows the periodic table naming scheme, with a few mistakes."""
    p = FakePihole(domain="home.lan")
    d = "home.lan"
    hosts, cnames = [], []
    for n, (sym, en, de) in ELEMENTS.items():
        name = de
        if n == 23:
            name = "vandium"  # typo, the check finds it
        hosts.append(f"10.0.0.{n} {name}.{d}")
        if n not in (19,):  # potassium symbol missing
            target = "vanadium" if n == 23 else name
            cnames.append(f"{sym.lower()}.{d},{target}.{d}")
        if en != de and n not in (23,):
            cnames.append(f"{en}.{d},{de}.{d}")
    for alias in ("nextcloud", "immich", "jellyfin", "traefik", "grafana"):
        cnames.append(f"{alias}.{d},radon.{d}")
    cnames.append(f"paperless.{d},strontium.{d}")
    cnames.append(f"homeassistant.{d},krypton.{d}")
    hosts.append(f"10.0.0.200 printer.{d}")
    hosts.append(f"192.168.178.1 fritzbox.{d}")
    p.config["dns"]["hosts"] = hosts
    p.config["dns"]["cnameRecords"] = cnames
    p.config["dhcp"].update(start="10.0.0.20", end="10.0.0.80", router="10.0.0.1",
                            hosts=["dc:a6:32:11:22:38,10.0.0.38,strontium",
                                   "b8:27:eb:aa:bb:01,10.0.0.36,krypton"])
    now = int(time.time())
    p.leases = [
        {"expires": now + 3600 * 20, "name": "strontium", "hwaddr": "dc:a6:32:11:22:38", "interface": "eth0",
         "ip": "10.0.0.38", "clientid": "*"},
        {"expires": now + 3600 * 5, "name": "pixel-9", "hwaddr": "3c:28:6d:10:20:30", "interface": "eth0",
         "ip": "10.0.0.21", "clientid": "*"},
        {"expires": now + 3600 * 11, "name": "macbook", "hwaddr": "a4:83:e7:40:50:60", "interface": "eth0",
         "ip": "10.0.0.24", "clientid": "*"},
        {"expires": now + 3600 * 2, "name": "*", "hwaddr": "7c:2e:bd:70:80:90", "interface": "eth0",
         "ip": "10.0.0.27", "clientid": "*"},
        {"expires": now + 3600 * 17, "name": "tv-living-room", "hwaddr": "00:1a:11:aa:bb:cc", "interface": "eth0",
         "ip": "10.0.0.33", "clientid": "*"},
        {"expires": now + 3600 * 9, "name": "krypton", "hwaddr": "b8:27:eb:aa:bb:01", "interface": "eth0",
         "ip": "10.0.0.36", "clientid": "*"},
    ]
    p.devices = [
        {"hwaddr": "00:11:32:aa:00:56", "ips": [{"ip": "10.0.0.86", "name": "radon.home.lan", "lastSeen": now - 30}]},
        {"hwaddr": "00:0d:b9:00:00:01", "ips": [{"ip": "10.0.0.1", "name": "", "lastSeen": now - 10}]},
        {"hwaddr": "f0:9f:c2:00:00:0d", "ips": [{"ip": "10.0.0.13", "name": "", "lastSeen": now - 300}]},
    ]
    return p
