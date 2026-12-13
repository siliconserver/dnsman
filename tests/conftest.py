import re

import pytest
from fastapi.testclient import TestClient

from app.config import Config
from app.main import create_app
from tests.fake_pihole import demo_pihole


def make_config(tmp_path, **kw) -> Config:
    base = dict(secret_key="x" * 40, data_dir=str(tmp_path), admin_user="admin", admin_password="adminpass123",
                cookie_secure=False, session_hours=12, pihole_url="http://pihole.test", pihole_password="secret",
                version="test")
    base.update(kw)
    return Config(**base)


class Client:
    """TestClient wrapper that handles login and CSRF tokens."""

    def __init__(self, app):
        self.app = app
        self.http = TestClient(app, follow_redirects=False)
        self.csrf = ""

    def get(self, url, **kw):
        r = self.http.get(url, **kw)
        m = re.search(r'name="csrf" value="([^"]+)"', r.text)
        if m:
            self.csrf = m.group(1)
        return r

    def post(self, url, data=None, follow=True):
        if not self.csrf:
            self.get("/login")
        data = dict(data or {})
        data.setdefault("csrf", self.csrf)
        r = self.http.post(url, data=data, follow_redirects=False)
        if follow and r.status_code == 303:
            return self.get(r.headers["location"])
        return r

    def login(self, user="admin", password="adminpass123"):
        self.get("/login")
        return self.post("/login", {"username": user, "password": password})


@pytest.fixture
def pihole():
    return demo_pihole()


@pytest.fixture
def app(tmp_path, pihole):
    return create_app(make_config(tmp_path), transport=pihole.transport())


@pytest.fixture
def client(app):
    c = Client(app)
    c.login()
    return c
