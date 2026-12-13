"""Run DNSman against a fake Pi-hole with demo data (for screenshots and trying the UI).

    python -m scripts.demo            # http://127.0.0.1:8765  login: admin / demo-password
"""

import os
import sys
import tempfile

import uvicorn

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import Config  # noqa: E402
from app.main import create_app  # noqa: E402
from tests.fake_pihole import demo_pihole  # noqa: E402


def build():
    data_dir = os.environ.get("DEMO_DATA", tempfile.mkdtemp(prefix="dnsman-demo-"))
    config = Config(secret_key="demo-" * 8, data_dir=data_dir, admin_user="admin", admin_password="demo-password",
                    cookie_secure=False, session_hours=12, pihole_url="http://pihole.demo",
                    pihole_password="secret", version="demo")
    app = create_app(config, transport=demo_pihole().transport())
    svc = app.state.svc
    svc.import_from_pihole()
    svc.db.set_setting("element_scheme", "1")
    for ip, device, note in [
        ("10.0.0.1", "Router", "rack, top"), ("10.0.0.2", "Pi-hole", "Raspberry Pi"),
        ("10.0.0.3", "Core switch", ""), ("10.0.0.5", "Access point attic", ""),
        ("10.0.0.6", "Access point office", ""), ("10.0.0.10", "Hypervisor", ""),
        ("10.0.0.12", "Backup NAS", "offsite sync"), ("10.0.0.15", "Printer office", ""),
        ("10.0.0.86", "Big NAS", "basement, 4x 12 TB"), ("10.0.0.88", "Home server", ""),
        ("10.0.0.92", "Weather station", ""), ("10.0.0.95", "Camera garage", ""),
        ("10.0.0.110", "Workstation", ""), ("10.0.0.200", "Laser printer", ""),
    ]:
        svc.db.set_ip_label(ip, device, note)
    svc.db.set_mac_label("dc:a6:32:11:22:38", "Docker host (Pi 5)", "")
    svc.db.set_mac_label("b8:27:eb:aa:bb:01", "Home Assistant", "")
    svc.db.set_mac_label("3c:28:6d:10:20:30", "Phone", "")
    svc.db.save_ping_results({f"10.0.0.{n}": n in (1, 2, 3, 5, 6, 10, 12, 13, 21, 24, 33, 36, 38, 86, 88, 110)
                              for n in range(1, 255)})
    svc.db.log("admin", "Saved 3 changes to Pi-hole",
               "+ [hosts] 10.0.0.110 darmstadtium.home.lan\n+ [cname] ds.home.lan,darmstadtium.home.lan\n"
               "- [hosts] 10.0.0.111 old-pc.home.lan")
    return app


if __name__ == "__main__":
    uvicorn.run(build(), host="127.0.0.1", port=int(os.environ.get("PORT", "8765")))
