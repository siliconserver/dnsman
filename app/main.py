"""DNSman web application."""

from __future__ import annotations

import ipaddress
import os
import secrets
import time
from datetime import datetime
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import ping as pingmod
from .checks import run_checks
from .config import Config, get_config
from .db import Database
from .elements import ELEMENTS
from .model import (
    Snapshot,
    apply_drafts,
    build_ip_map,
    fqdn,
    normalize_entry,
    parse_cname,
    parse_dhcp,
    parse_host,
    suggest_hostname,
    validate_new,
)
from .pihole import PiholeClient, PiholeError, PiholeState
from .security import (
    LoginThrottle,
    SecretBox,
    csrf_ok,
    hash_password,
    new_csrf_token,
    verify_password,
)

BASE_DIR = os.path.dirname(__file__)
REPO_URL = "https://github.com/siliconserver/dnsman"
KINDS = {"hosts": "Local DNS", "cname": "CNAME", "dhcp": "Static DHCP"}
STATE_TTL = 15  # seconds; the Pi-hole runs on small hardware, don't hammer it


class LoginRequired(Exception):
    pass


class Services:
    """Everything that needs config: database, secret box, Pi-hole client, cached state."""

    def __init__(self, config: Config, transport=None):
        self.config = config
        self.db = Database(config.db_path)
        self.box = SecretBox(config.secret_key)
        self.throttle = LoginThrottle()
        self.transport = transport  # tests inject a fake Pi-hole here
        self._client: PiholeClient | None = None
        self._client_key: tuple | None = None
        self._state: PiholeState | None = None
        self._state_ts = 0.0
        self._bootstrap()

    def _bootstrap(self) -> None:
        cfg = self.config
        if self.db.user_count() == 0:
            password = cfg.admin_password
            if not password:
                password = secrets.token_urlsafe(12)
                print(f"[dnsman] ADMIN_PASSWORD not set, generated one for '{cfg.admin_user}': {password}",
                      flush=True)
            self.db.create_user(cfg.admin_user, hash_password(password))
        if not self.db.get_setting("pihole_url") and cfg.pihole_url:
            self.db.set_setting("pihole_url", cfg.pihole_url)
        if not self.db.get_setting("pihole_password") and cfg.pihole_password:
            self.db.set_setting("pihole_password", self.box.encrypt(cfg.pihole_password))
        if not self.db.get_setting("session_epoch"):
            self.db.set_setting("session_epoch", secrets.token_hex(8))

    # --- Pi-hole --------------------------------------------------------
    def client(self) -> PiholeClient:
        s = self.db.get_settings()
        key = (s.get("pihole_url", ""), s.get("pihole_password", ""), s.get("pihole_verify_tls", "1"))
        if self._client is None or key != self._client_key:
            if self._client:
                self._client.logout()
            self._client = PiholeClient(
                key[0], self.box.decrypt(key[1]), verify_tls=key[2] == "1", transport=self.transport
            )
            self._client_key = key
            self._state = None
        return self._client

    def state(self, fresh: bool = False) -> PiholeState:
        if fresh or self._state is None or time.time() - self._state_ts > STATE_TTL:
            self._state = self.client().state()
            self._state_ts = time.time()
        return self._state

    def invalidate(self) -> None:
        self._state = None

    def snapshot(self, fresh: bool = False) -> Snapshot:
        return Snapshot.from_state(self.state(fresh), self.db.get_setting("domain"))

    def import_from_pihole(self) -> list[str]:
        """Copy domain, DHCP range and a guessed network from Pi-hole into the settings."""
        st = self.state(fresh=True)
        changed = []
        if st.domain:
            self.db.set_setting("domain", st.domain)
            changed.append(f"domain {st.domain}")
        if st.dhcp_start and st.dhcp_end:
            self.db.set_setting("dhcp_start", st.dhcp_start)
            self.db.set_setting("dhcp_end", st.dhcp_end)
            changed.append(f"DHCP range {st.dhcp_start}–{st.dhcp_end}")
        if st.dhcp_router:
            self.db.set_setting("router", st.dhcp_router)
        if not self.db.get_setting("network"):
            seed = st.dhcp_start or st.dhcp_router or (st.hosts[0].split()[0] if st.hosts else "")
            try:
                net = ipaddress.ip_network(f"{seed}/24", strict=False)
                self.db.set_setting("network", str(net))
                changed.append(f"network {net}")
            except ValueError:
                pass
        return changed


def create_app(config: Config | None = None, transport=None) -> FastAPI:
    config = config or get_config()
    svc = Services(config, transport)

    app = FastAPI(title="DNSman", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.svc = svc
    app.add_middleware(
        SessionMiddleware,
        secret_key=config.secret_key,
        session_cookie="dnsman_session",
        max_age=config.session_hours * 3600,
        same_site="lax",
        https_only=config.cookie_secure,
    )
    app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
    templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))
    templates.env.globals.update(repo_url=REPO_URL, version=config.version, kinds=KINDS, zip=zip)
    templates.env.filters["dt"] = lambda ts: datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "–"

    # --- helpers --------------------------------------------------------
    def current_user(request: Request) -> str:
        user = request.session.get("user")
        if not user or request.session.get("epoch") != svc.db.get_setting("session_epoch"):
            raise LoginRequired()
        return user

    async def form(request: Request) -> dict[str, Any]:
        data = await request.form()
        if not csrf_ok(request.session.get("csrf"), data.get("csrf")):
            raise HTTPException(400, "Invalid or expired form, please reload the page")
        return data

    def flash(request: Request, message: str, level: str = "ok") -> None:
        request.session.setdefault("flash", []).append([level, message])

    def redirect(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def render(request: Request, name: str, **ctx) -> HTMLResponse:
        if "csrf" not in request.session:
            request.session["csrf"] = new_csrf_token()
        messages = request.session.pop("flash", [])
        settings = svc.db.get_settings()
        ctx.setdefault("pihole_error", None)
        return templates.TemplateResponse(request, name, {
            "user": request.session.get("user"),
            "csrf": request.session["csrf"],
            "messages": messages,
            "settings": settings,
            "draft_count": svc.db.draft_count() if request.session.get("user") else 0,
            "path": request.url.path,
            **ctx,
        })

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    def load_snapshot() -> tuple[Snapshot | None, str | None]:
        try:
            return svc.snapshot(), None
        except PiholeError as exc:
            return None, str(exc)

    def empty_snapshot() -> Snapshot:
        return Snapshot([], [], [], [], [], svc.db.get_setting("domain"))

    def ip_map(snap: Snapshot):
        s = svc.db.get_settings()
        pings, _ = svc.db.ping_results()
        return build_ip_map(
            snap, s.get("network", ""), s.get("dhcp_start", ""), s.get("dhcp_end", ""), s.get("router", ""),
            svc.db.ip_labels(), svc.db.mac_labels(), pings,
            ELEMENTS if s.get("element_scheme") == "1" else None,
        )

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return redirect("/login")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        return response

    # --- auth -----------------------------------------------------------
    @app.get("/healthz")
    def healthz():
        return JSONResponse({"status": "ok", "version": config.version})

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return render(request, "login.html")

    @app.post("/login")
    async def login(request: Request):
        data = await form(request)
        key = client_ip(request)
        if svc.throttle.blocked(key):
            flash(request, "Too many failed logins. Try again in 15 minutes.", "error")
            return redirect("/login")
        username = str(data.get("username", "")).strip()
        user = svc.db.get_user(username)
        if not user or not verify_password(user["password_hash"], str(data.get("password", ""))):
            svc.throttle.fail(key)
            flash(request, "Wrong username or password.", "error")
            return redirect("/login")
        svc.throttle.reset(key)
        request.session.clear()
        request.session.update(user=username, epoch=svc.db.get_setting("session_epoch"), csrf=new_csrf_token())
        if not svc.db.get_setting("domain") and svc.db.get_setting("pihole_url"):
            try:
                svc.import_from_pihole()
            except PiholeError:
                pass
        return redirect("/")

    @app.post("/logout")
    async def logout(request: Request):
        await form(request)
        request.session.clear()
        return redirect("/login")

    # --- IP map ---------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, show: str = "all"):
        current_user(request)
        snap, error = load_snapshot()
        infos = ip_map(snap or empty_snapshot())
        counts: dict[str, int] = {}
        for i in infos:
            counts[i.status] = counts.get(i.status, 0) + 1
        free_static = [i for i in infos if i.free_static]
        _, ping_ts = svc.db.ping_results()
        outside = []
        if snap:
            try:
                net = ipaddress.ip_network(svc.db.get_setting("network"), strict=False)
                outside = [h for h in snap.hosts
                           if ipaddress.ip_address(h.ip).version == 4 and ipaddress.ip_address(h.ip) not in net]
            except ValueError:
                pass
        return render(request, "index.html", infos=infos, counts=counts, free_static=free_static,
                      show=show, ping_ts=ping_ts, pihole_error=error, outside=outside,
                      labels=svc.db.ip_labels())

    @app.get("/ip/{ip}", response_class=HTMLResponse)
    def ip_detail(request: Request, ip: str):
        current_user(request)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(404) from None
        snap, error = load_snapshot()
        info = next((i for i in ip_map(snap or empty_snapshot()) if i.ip == ip), None)
        label = svc.db.ip_labels().get(ip)
        return render(request, "ip.html", ip=ip, info=info, label=label, pihole_error=error)

    @app.post("/ip/{ip}/label")
    async def ip_label(request: Request, ip: str):
        user = current_user(request)
        data = await form(request)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(404) from None
        device = str(data.get("device", ""))[:120]
        note = str(data.get("note", ""))[:500]
        if data.get("action") == "clear":
            device = ""
        svc.db.set_ip_label(ip, device, note)
        svc.db.log(user, f"{ip}: {'assigned to ' + device.strip() if device.strip() else 'assignment cleared'}")
        flash(request, f"{ip} {'assigned to ' + device.strip() if device.strip() else 'is free again'}.")
        return redirect(str(data.get("next") or f"/ip/{ip}"))

    @app.post("/ping")
    async def ping_sweep(request: Request):
        user = current_user(request)
        await form(request)
        network = svc.db.get_setting("network")
        try:
            results = await pingmod.sweep(network)
        except (RuntimeError, ValueError) as exc:
            flash(request, f"Ping scan failed: {exc}", "error")
            return redirect("/")
        svc.db.save_ping_results(results)
        alive = sum(results.values())
        svc.db.log(user, f"Ping scan of {network}: {alive} hosts answered")
        flash(request, f"Ping scan done: {alive} of {len(results)} addresses answered.")
        return redirect("/")

    # --- DNS ------------------------------------------------------------
    @app.get("/dns", response_class=HTMLResponse)
    def dns(request: Request, tab: str = "hosts", q: str = ""):
        current_user(request)
        if tab not in KINDS:
            tab = "hosts"
        snap, error = load_snapshot()
        snap = snap or empty_snapshot()
        drafts = svc.db.drafts()
        pending_delete = {(d["kind"], normalize_entry(d["kind"], d["value"])) for d in drafts if d["op"] == "delete"}
        ql = q.lower().strip()
        rows: list[dict] = []
        if tab == "hosts":
            for h in sorted(snap.hosts, key=lambda h: _ip_sort(h.ip)):
                rows.append({"raw": h.raw, "cols": [h.ip, " ".join(h.names)],
                             "edit": [h.ip, " ".join(h.names), ""]})
        elif tab == "cname":
            for c in sorted(snap.cnames, key=lambda c: c.name.lower()):
                ips = snap.resolve(c.target)
                rows.append({"raw": c.raw, "cols": [c.name, c.target, ", ".join(ips) or "unresolved", c.ttl],
                             "broken": not ips, "edit": [c.name, c.target, c.ttl]})
        else:
            macs = svc.db.mac_labels()
            for d in sorted(snap.dhcp, key=lambda d: _ip_sort(d.ip)):
                label = macs.get(d.mac)
                rows.append({"raw": d.raw, "cols": [d.mac, d.ip, d.hostname, label["device"] if label else ""],
                             "edit": [d.mac, d.ip, d.hostname]})
        if ql:
            rows = [r for r in rows if ql in r["raw"].lower() or any(ql in str(c).lower() for c in r["cols"])]
        for r in rows:
            r["pending_delete"] = (tab, normalize_entry(tab, r["raw"])) in pending_delete
        new_rows = [d for d in drafts if d["kind"] == tab and d["op"] == "add"]
        return render(request, "dns.html", tab=tab, rows=rows, q=q, new_rows=new_rows, pihole_error=error,
                      domain=svc.db.get_setting("domain"), counts={
                          "hosts": len(snap.hosts), "cname": len(snap.cnames), "dhcp": len(snap.dhcp)},
                      suggestion=_free_suggestion(ip_map(snap)) if tab == "dhcp" else "")

    @app.post("/dns/add")
    async def dns_add(request: Request):
        current_user(request)
        data = await form(request)
        kind = str(data.get("kind"))
        if kind not in KINDS:
            raise HTTPException(400)
        snap, error = load_snapshot()
        if error:
            flash(request, error, "error")
            return redirect(f"/dns?tab={kind}")
        domain = svc.db.get_setting("domain")
        added, failed = 0, []
        a_list, b_list, c_list = data.getlist("a"), data.getlist("b"), data.getlist("c")
        for i, a in enumerate(a_list):
            a = a.strip()
            b = (b_list[i] if i < len(b_list) else "").strip()
            c = (c_list[i] if i < len(c_list) else "").strip()
            if not a and not b:
                continue
            value = _compose(kind, a, b, c, domain)
            errors = validate_new(kind, value, snap, svc.db.get_setting("network"))
            if errors:
                failed.append(f"{value}: {'; '.join(errors)}")
                continue
            svc.db.add_draft(kind, "add", value)
            added += 1
        if added:
            flash(request, f"{added} {'entry' if added == 1 else 'entries'} staged. "
                           "Review and save them under Changes.")
        for f in failed:
            flash(request, f, "error")
        return redirect(f"/dns?tab={kind}")

    @app.post("/dns/delete")
    async def dns_delete(request: Request):
        current_user(request)
        data = await form(request)
        kind = str(data.get("kind"))
        if kind not in KINDS:
            raise HTTPException(400)
        for value in data.getlist("value"):
            svc.db.add_draft(kind, "delete", value)
        flash(request, "Deletion staged. Review and save it under Changes.")
        return redirect(f"/dns?tab={kind}&q={data.get('q', '')}")

    @app.post("/dns/edit")
    async def dns_edit(request: Request):
        current_user(request)
        data = await form(request)
        kind = str(data.get("kind"))
        if kind not in KINDS:
            raise HTTPException(400)
        old = str(data.get("old", ""))
        new = _compose(kind, str(data.get("a", "")).strip(), str(data.get("b", "")).strip(),
                       str(data.get("c", "")).strip(), svc.db.get_setting("domain"))
        snap, error = load_snapshot()
        if error:
            flash(request, error, "error")
            return redirect(f"/dns?tab={kind}")
        if normalize_entry(kind, old) == normalize_entry(kind, new):
            return redirect(f"/dns?tab={kind}")
        # validate against the data without the old entry
        reduced = _without(snap, kind, old)
        errors = validate_new(kind, new, reduced, svc.db.get_setting("network"))
        if errors:
            flash(request, f"{new}: {'; '.join(errors)}", "error")
            return redirect(f"/dns?tab={kind}")
        svc.db.add_draft(kind, "delete", old)
        svc.db.add_draft(kind, "add", new)
        flash(request, "Change staged. Review and save it under Changes.")
        return redirect(f"/dns?tab={kind}")

    # --- DHCP -----------------------------------------------------------
    @app.get("/dhcp", response_class=HTMLResponse)
    def dhcp(request: Request):
        current_user(request)
        snap, error = load_snapshot()
        snap = snap or empty_snapshot()
        static_macs = {d.mac for d in snap.dhcp}
        static_ips = {d.ip for d in snap.dhcp}
        macs = svc.db.mac_labels()
        leases = []
        for lease in sorted(snap.leases, key=lambda l: _ip_sort(l.get("ip", ""))):
            mac = (lease.get("hwaddr") or "").lower()
            leases.append({**lease, "mac": mac, "static": mac in static_macs or lease.get("ip") in static_ips,
                           "label": macs.get(mac)})
        statics = []
        for d in sorted(snap.dhcp, key=lambda d: _ip_sort(d.ip)):
            statics.append({"entry": d, "label": macs.get(d.mac),
                            "lease": next((l for l in snap.leases if (l.get("hwaddr") or "").lower() == d.mac), None)})
        s = svc.db.get_settings()
        return render(request, "dhcp.html", leases=leases, statics=statics, pihole_error=error,
                      dhcp_active=svc._state.dhcp_active if svc._state else False,
                      range=(s.get("dhcp_start", ""), s.get("dhcp_end", "")),
                      suggestion=_free_suggestion(ip_map(snap)))

    @app.post("/dhcp/label")
    async def dhcp_label(request: Request):
        user = current_user(request)
        data = await form(request)
        mac = str(data.get("mac", "")).lower()
        device = "" if data.get("action") == "clear" else str(data.get("device", ""))[:120]
        svc.db.set_mac_label(mac, device, str(data.get("note", ""))[:500])
        svc.db.log(user, f"{mac}: {'labelled ' + device.strip() if device.strip() else 'label cleared'}")
        flash(request, f"Label for {mac} saved.")
        return redirect(str(data.get("next") or "/dhcp"))

    @app.post("/dhcp/make-static")
    async def dhcp_make_static(request: Request):
        current_user(request)
        data = await form(request)
        snap, error = load_snapshot()
        if error:
            flash(request, error, "error")
            return redirect("/dhcp")
        mac = str(data.get("mac", "")).strip()
        ip = str(data.get("ip", "")).strip()
        name = suggest_hostname(str(data.get("name", "")))
        value = ",".join(p for p in (mac, ip, name) if p)
        errors = validate_new("dhcp", value, snap, svc.db.get_setting("network"))
        if errors:
            flash(request, f"{value}: {'; '.join(errors)}", "error")
        else:
            svc.db.add_draft("dhcp", "add", value)
            if data.get("device"):
                svc.db.set_mac_label(mac, str(data.get("device"))[:120], "")
            flash(request, f"Static lease {value} staged. Review and save it under Changes.")
        return redirect("/dhcp")

    # --- consistency check -----------------------------------------------
    @app.get("/check", response_class=HTMLResponse)
    def check(request: Request):
        current_user(request)
        snap, error = load_snapshot()
        issues = []
        if snap:
            issues = run_checks(snap, svc.db.get_setting("network"), svc.db.get_setting("element_scheme") == "1")
        counts = {s: sum(1 for i in issues if i.severity == s) for s in ("error", "warning", "info")}
        return render(request, "check.html", issues=issues, counts=counts, pihole_error=error)

    @app.post("/check/apply")
    async def check_apply(request: Request):
        current_user(request)
        data = await form(request)
        snap, error = load_snapshot()
        if error:
            flash(request, error, "error")
            return redirect("/check")
        wanted = set(data.getlist("fix"))
        issues = run_checks(snap, svc.db.get_setting("network"), svc.db.get_setting("element_scheme") == "1")
        staged = 0
        for issue in issues:
            if issue.fixes and (issue.key in wanted or data.get("all")):
                for kind, op, value in issue.fixes:
                    svc.db.add_draft(kind, op, value)
                staged += 1
        flash(request, f"{staged} {'fix' if staged == 1 else 'fixes'} staged. Review and save them under Changes.")
        return redirect("/changes" if staged else "/check")

    # --- pending changes --------------------------------------------------
    @app.get("/changes", response_class=HTMLResponse)
    def changes(request: Request):
        current_user(request)
        drafts = svc.db.drafts()
        grouped = {k: [d for d in drafts if d["kind"] == k] for k in KINDS}
        return render(request, "changes.html", grouped=grouped, total=len(drafts))

    @app.post("/changes/save")
    async def changes_save(request: Request):
        user = current_user(request)
        await form(request)
        drafts = svc.db.drafts()
        if not drafts:
            return redirect("/changes")
        try:
            st = svc.state(fresh=True)
        except PiholeError as exc:
            flash(request, str(exc), "error")
            return redirect("/changes")
        new_lists: dict[str, list[str]] = {}
        problems: list[str] = []
        for kind, current in (("hosts", st.hosts), ("cname", st.cnames), ("dhcp", st.dhcp_hosts)):
            if any(d["kind"] == kind for d in drafts):
                new_lists[kind], p = apply_drafts(current, kind, drafts)
                problems += p
        if problems:
            for p in problems:
                flash(request, p, "error")
            flash(request, "Nothing was written. Pi-hole changed in the meantime; remove the "
                           "conflicting changes and try again.", "error")
            return redirect("/changes")
        try:
            svc.client().write_lists(
                hosts=new_lists.get("hosts"), cnames=new_lists.get("cname"), dhcp_hosts=new_lists.get("dhcp"))
        except PiholeError as exc:
            flash(request, f"Saving failed: {exc}", "error")
            return redirect("/changes")
        svc.invalidate()
        details = "\n".join(f"{'+' if d['op'] == 'add' else '-'} [{d['kind']}] {d['value']}" for d in drafts)
        svc.db.log(user, f"Saved {len(drafts)} {'change' if len(drafts) == 1 else 'changes'} to Pi-hole", details)
        svc.db.clear_drafts()
        flash(request, f"{len(drafts)} {'change' if len(drafts) == 1 else 'changes'} written to Pi-hole.")
        return redirect("/changes")

    @app.post("/changes/discard")
    async def changes_discard(request: Request):
        current_user(request)
        data = await form(request)
        if data.get("id"):
            svc.db.remove_draft(int(data["id"]))
        else:
            svc.db.clear_drafts()
            flash(request, "All pending changes discarded.")
        return redirect("/changes")

    # --- settings ---------------------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        current_user(request)
        return render(request, "settings.html")

    @app.post("/settings")
    async def settings_save(request: Request):
        user = current_user(request)
        data = await form(request)
        errors = []
        domain = str(data.get("domain", "")).strip().strip(".").lower()
        network = str(data.get("network", "")).strip()
        start, end = str(data.get("dhcp_start", "")).strip(), str(data.get("dhcp_end", "")).strip()
        router = str(data.get("router", "")).strip()
        try:
            if network:
                network = str(ipaddress.ip_network(network, strict=False))
        except ValueError:
            errors.append("Network must be in CIDR notation, e.g. 10.0.0.0/24")
        for label, v in (("DHCP start", start), ("DHCP end", end), ("Router", router)):
            if v:
                try:
                    ipaddress.ip_address(v)
                except ValueError:
                    errors.append(f"{label} is not a valid IP address")
        url = str(data.get("pihole_url", "")).strip()
        if url and not url.startswith(("http://", "https://")):
            errors.append("Pi-hole URL must start with http:// or https://")
        if errors:
            for e in errors:
                flash(request, e, "error")
            return redirect("/settings")
        for key, value in (("domain", domain), ("network", network), ("dhcp_start", start), ("dhcp_end", end),
                           ("router", router), ("pihole_url", url)):
            svc.db.set_setting(key, value)
        svc.db.set_setting("pihole_verify_tls", "1" if data.get("pihole_verify_tls") else "0")
        svc.db.set_setting("element_scheme", "1" if data.get("element_scheme") else "0")
        password = str(data.get("pihole_password", ""))
        if password:
            svc.db.set_setting("pihole_password", svc.box.encrypt(password))
        svc.db.log(user, "Settings changed")
        flash(request, "Settings saved.")
        return redirect("/settings")

    @app.post("/settings/test")
    async def settings_test(request: Request):
        current_user(request)
        await form(request)
        try:
            flash(request, svc.client().test())
        except PiholeError as exc:
            flash(request, str(exc), "error")
        return redirect("/settings")

    @app.post("/settings/import")
    async def settings_import(request: Request):
        user = current_user(request)
        await form(request)
        try:
            changed = svc.import_from_pihole()
            svc.db.log(user, "Settings imported from Pi-hole")
            flash(request, "Imported from Pi-hole: " + (", ".join(changed) or "nothing to import"))
        except PiholeError as exc:
            flash(request, str(exc), "error")
        return redirect("/settings")

    @app.post("/settings/password")
    async def settings_password(request: Request):
        user = current_user(request)
        data = await form(request)
        row = svc.db.get_user(user)
        new = str(data.get("new_password", ""))
        if not row or not verify_password(row["password_hash"], str(data.get("current_password", ""))):
            flash(request, "Current password is wrong.", "error")
        elif len(new) < 10:
            flash(request, "The new password needs at least 10 characters.", "error")
        elif new != data.get("confirm_password"):
            flash(request, "The new passwords do not match.", "error")
        else:
            svc.db.set_password(user, hash_password(new))
            epoch = secrets.token_hex(8)
            svc.db.set_setting("session_epoch", epoch)  # log out all other sessions
            request.session["epoch"] = epoch
            svc.db.log(user, "Admin password changed")
            flash(request, "Password changed. Other sessions were logged out.")
        return redirect("/settings")

    # --- log --------------------------------------------------------------
    @app.get("/log", response_class=HTMLResponse)
    def log(request: Request):
        current_user(request)
        return render(request, "log.html", entries=svc.db.changelog())

    return app


# --- small helpers -----------------------------------------------------------

def _ip_sort(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def _compose(kind: str, a: str, b: str, c: str, domain: str) -> str:
    """Build a Pi-hole list entry from form fields; bare names get the default domain."""
    if kind == "hosts":
        names = [fqdn(n, domain) for n in b.replace(",", " ").split()]
        return " ".join([a] + names)
    if kind == "cname":
        parts = [fqdn(a, domain), fqdn(b, domain)] + ([c] if c else [])
        return ",".join(parts)
    # dhcp: mac, ip, hostname (no domain for DHCP host names)
    return ",".join(p for p in (a, b, suggest_hostname(c) if c else "") if p)


def _without(snap: Snapshot, kind: str, raw: str) -> Snapshot:
    target = normalize_entry(kind, raw)
    return Snapshot(
        hosts=[h for h in snap.hosts if not (kind == "hosts" and normalize_entry(kind, h.raw) == target)],
        cnames=[c for c in snap.cnames if not (kind == "cname" and normalize_entry(kind, c.raw) == target)],
        dhcp=[d for d in snap.dhcp if not (kind == "dhcp" and normalize_entry(kind, d.raw) == target)],
        leases=snap.leases, devices=snap.devices, domain=snap.domain,
    )


def _free_suggestion(infos) -> str:
    """First free IP outside the DHCP range, otherwise the first free one at all."""
    for want_outside in (True, False):
        for i in infos:
            if i.status == "free" and i.special == "" and (not want_outside or not i.in_range):
                return i.ip
    return ""


def app_factory() -> FastAPI:
    return create_app()


# Imported names kept for templates/tests
__all__ = ["create_app", "app_factory", "parse_host", "parse_cname", "parse_dhcp"]
