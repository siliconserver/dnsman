from app.main import create_app
from tests.conftest import Client, make_config


def test_login_required(app):
    c = Client(app)
    r = c.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_wrong_password(app):
    c = Client(app)
    r = c.login(password="nope")
    assert "Wrong username or password" in r.text


def test_csrf_required(client):
    r = client.http.post("/ping", data={"csrf": "wrong"})
    assert r.status_code == 400


def test_first_login_imports_settings(client, app):
    s = app.state.svc.db.get_settings()
    assert s["domain"] == "home.lan"
    assert s["network"] == "10.0.0.0/24"
    assert s["dhcp_start"] == "10.0.0.20"


def test_pihole_password_encrypted(app):
    stored = app.state.svc.db.get_setting("pihole_password")
    assert stored and "secret" not in stored
    assert app.state.svc.box.decrypt(stored) == "secret"


def test_ip_map_and_label(client):
    client.post("/settings", {"domain": "home.lan", "network": "10.0.0.0/24", "dhcp_start": "10.0.0.20",
                              "dhcp_end": "10.0.0.80", "router": "10.0.0.1", "pihole_url": "http://pihole.test",
                              "element_scheme": "on", "pihole_verify_tls": "on"})
    r = client.get("/")
    assert r.status_code == 200 and "radon" in r.text and ">Rn<" in r.text
    r = client.post("/ip/10.0.0.86/label", {"device": "big NAS", "note": "basement"})
    assert "assigned to big NAS" in r.text
    r = client.get("/ip/10.0.0.86")
    assert "big NAS" in r.text and "nextcloud.home.lan" in r.text
    r = client.post("/ip/10.0.0.86/label", {"action": "clear"})
    assert "is free again" in r.text


def test_stage_and_save_multiple(client, pihole):
    r = client.post("/dns/add", {"kind": "hosts", "a": ["10.0.0.201", "10.0.0.202"], "b": ["scanner", "camera"], "c": ["", ""]})
    assert "2 entries staged" in r.text
    r = client.post("/dns/add", {"kind": "cname", "a": ["scan"], "b": ["scanner"], "c": [""]})
    assert "1 entry staged" in r.text
    assert pihole.patches == []  # nothing written yet
    r = client.get("/changes")
    assert "10.0.0.201 scanner.home.lan" in r.text and "scan.home.lan,scanner.home.lan" in r.text
    r = client.post("/changes/save")
    assert "3 changes written to Pi-hole" in r.text
    assert len(pihole.patches) == 1  # one request for everything
    assert "10.0.0.202 camera.home.lan" in pihole.config["dns"]["hosts"]
    assert "scan.home.lan,scanner.home.lan" in pihole.config["dns"]["cnameRecords"]
    assert "Saved 3 changes" in client.get("/log").text


def test_invalid_entries_are_rejected(client):
    r = client.post("/dns/add", {"kind": "hosts", "a": ["10.0.0.5"], "b": ["großes-nas"], "c": [""]})
    assert "not a valid hostname" in r.text and "grosses-nas" in r.text
    assert client.app.state.svc.db.draft_count() == 0


def test_delete_and_conflict(client, pihole):
    client.post("/dns/delete", {"kind": "hosts", "value": ["10.0.0.200 printer.home.lan"]})
    pihole.config["dns"]["hosts"].remove("10.0.0.200 printer.home.lan")  # changed behind our back
    client.app.state.svc.invalidate()
    r = client.post("/changes/save")
    assert "no longer exists" in r.text and "Nothing was written" in r.text
    assert pihole.patches == []


def test_edit_entry(client, pihole):
    r = client.post("/dns/edit", {"kind": "hosts", "old": "10.0.0.200 printer.home.lan", "a": "10.0.0.200", "b": "laser", "c": ""})
    assert "Change staged" in r.text
    client.post("/changes/save")
    assert "10.0.0.200 laser.home.lan" in pihole.config["dns"]["hosts"]
    assert "10.0.0.200 printer.home.lan" not in pihole.config["dns"]["hosts"]


def test_make_lease_static(client, pihole):
    r = client.post("/dhcp/make-static", {"mac": "3c:28:6d:10:20:30", "ip": "10.0.0.21", "name": "pixel-9", "device": "Phone"})
    assert "staged" in r.text
    client.post("/changes/save")
    assert "3c:28:6d:10:20:30,10.0.0.21,pixel-9" in pihole.config["dhcp"]["hosts"]
    assert "Phone" in client.get("/dhcp").text


def test_check_and_apply_fixes(client, pihole):
    client.post("/settings", {"domain": "home.lan", "network": "10.0.0.0/24", "dhcp_start": "10.0.0.20",
                              "dhcp_end": "10.0.0.80", "router": "10.0.0.1", "pihole_url": "http://pihole.test",
                              "element_scheme": "on"})
    r = client.get("/check")
    assert "Symbol K is missing" in r.text and "vandium" in r.text
    r = client.post("/check/apply", {"all": "1"})
    assert "staged" in r.text
    client.post("/changes/save")
    client.app.state.svc.invalidate()
    r = client.get("/check")
    assert "Symbol K is missing" not in r.text
    assert "K.home.lan,kalium.home.lan" in pihole.config["dns"]["cnameRecords"]


def test_read_only_app_password(tmp_path, pihole):
    pihole.app_sudo = False
    app = create_app(make_config(tmp_path), transport=pihole.transport())
    c = Client(app)
    c.login()
    r = c.post("/settings/test")
    assert "read-only" in r.text
    c.post("/dns/add", {"kind": "hosts", "a": ["10.0.0.201"], "b": ["x"], "c": [""]})
    r = c.post("/changes/save")
    assert "app_sudo" in r.text


def test_password_change_logs_out_other_sessions(app):
    a, b = Client(app), Client(app)
    a.login()
    b.login()
    r = a.post("/settings/password", {"current_password": "adminpass123", "new_password": "newpassword99",
                                      "confirm_password": "newpassword99"})
    assert "Password changed" in r.text
    assert a.get("/").status_code == 200
    assert b.get("/").status_code == 303


def test_unreachable_pihole(tmp_path):
    app = create_app(make_config(tmp_path, pihole_url=""))
    c = Client(app)
    c.login()
    r = c.get("/dns")
    assert r.status_code == 200 and "not configured" in r.text


def test_healthz(app):
    assert Client(app).get("/healthz").json()["status"] == "ok"
