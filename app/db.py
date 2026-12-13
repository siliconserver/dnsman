"""SQLite storage: admin user, settings, device labels, pending changes, change log."""

import os
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Which device stands behind an IP (e.g. 10.0.0.86 = "big NAS").
CREATE TABLE IF NOT EXISTS ip_labels (
    ip TEXT PRIMARY KEY,
    device TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);
-- Which device stands behind a MAC address (DHCP clients).
CREATE TABLE IF NOT EXISTS mac_labels (
    mac TEXT PRIMARY KEY,
    device TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);
-- Staged Pi-hole changes, written only when the user presses "Save".
CREATE TABLE IF NOT EXISTS drafts (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('hosts', 'cname', 'dhcp')),
    op TEXT NOT NULL CHECK (op IN ('add', 'delete')),
    value TEXT NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE (kind, op, value)
);
CREATE TABLE IF NOT EXISTS changelog (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    username TEXT NOT NULL,
    summary TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ping_results (
    ip TEXT PRIMARY KEY,
    alive INTEGER NOT NULL,
    ts REAL NOT NULL
);
"""


class Database:
    def __init__(self, path: str):
        self.path = path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with self.conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        try:
            yield c
            c.commit()
        finally:
            c.close()

    # --- settings -------------------------------------------------------
    def get_setting(self, key: str, default: str = "") -> str:
        with self.conn() as c:
            row = c.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def get_settings(self) -> dict[str, str]:
        with self.conn() as c:
            return {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM settings")}

    def set_setting(self, key: str, value: str) -> None:
        with self.conn() as c:
            c.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    # --- users ----------------------------------------------------------
    def get_user(self, username: str) -> sqlite3.Row | None:
        with self.conn() as c:
            return c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_count(self) -> int:
        with self.conn() as c:
            return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, username: str, password_hash: str) -> None:
        with self.conn() as c:
            c.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )

    def set_password(self, username: str, password_hash: str) -> None:
        with self.conn() as c:
            c.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                (password_hash, username),
            )

    # --- labels ---------------------------------------------------------
    def ip_labels(self) -> dict[str, sqlite3.Row]:
        with self.conn() as c:
            return {r["ip"]: r for r in c.execute("SELECT * FROM ip_labels")}

    def set_ip_label(self, ip: str, device: str, note: str) -> None:
        with self.conn() as c:
            if device.strip():
                c.execute(
                    "INSERT INTO ip_labels (ip, device, note, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(ip) DO UPDATE SET device = excluded.device, "
                    "note = excluded.note, updated_at = excluded.updated_at",
                    (ip, device.strip(), note.strip(), time.time()),
                )
            else:
                c.execute("DELETE FROM ip_labels WHERE ip = ?", (ip,))

    def mac_labels(self) -> dict[str, sqlite3.Row]:
        with self.conn() as c:
            return {r["mac"]: r for r in c.execute("SELECT * FROM mac_labels")}

    def set_mac_label(self, mac: str, device: str, note: str) -> None:
        mac = mac.lower()
        with self.conn() as c:
            if device.strip():
                c.execute(
                    "INSERT INTO mac_labels (mac, device, note, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(mac) DO UPDATE SET device = excluded.device, "
                    "note = excluded.note, updated_at = excluded.updated_at",
                    (mac, device.strip(), note.strip(), time.time()),
                )
            else:
                c.execute("DELETE FROM mac_labels WHERE mac = ?", (mac,))

    # --- drafts ---------------------------------------------------------
    def drafts(self) -> list[sqlite3.Row]:
        with self.conn() as c:
            return list(c.execute("SELECT * FROM drafts ORDER BY id"))

    def draft_count(self) -> int:
        with self.conn() as c:
            return c.execute("SELECT COUNT(*) FROM drafts").fetchone()[0]

    def add_draft(self, kind: str, op: str, value: str) -> None:
        with self.conn() as c:
            # Adding and deleting the same value cancel each other out.
            opposite = "delete" if op == "add" else "add"
            cur = c.execute(
                "DELETE FROM drafts WHERE kind = ? AND op = ? AND value = ?",
                (kind, opposite, value),
            )
            if cur.rowcount:
                return
            c.execute(
                "INSERT OR IGNORE INTO drafts (kind, op, value, created_at) VALUES (?, ?, ?, ?)",
                (kind, op, value, time.time()),
            )

    def remove_draft(self, draft_id: int) -> None:
        with self.conn() as c:
            c.execute("DELETE FROM drafts WHERE id = ?", (draft_id,))

    def clear_drafts(self) -> None:
        with self.conn() as c:
            c.execute("DELETE FROM drafts")

    # --- changelog ------------------------------------------------------
    def log(self, username: str, summary: str, details: str = "") -> None:
        with self.conn() as c:
            c.execute(
                "INSERT INTO changelog (ts, username, summary, details) VALUES (?, ?, ?, ?)",
                (time.time(), username, summary, details),
            )

    def changelog(self, limit: int = 200) -> list[sqlite3.Row]:
        with self.conn() as c:
            return list(c.execute("SELECT * FROM changelog ORDER BY id DESC LIMIT ?", (limit,)))

    # --- ping -----------------------------------------------------------
    def save_ping_results(self, results: dict[str, bool]) -> None:
        now = time.time()
        with self.conn() as c:
            c.execute("DELETE FROM ping_results")
            c.executemany(
                "INSERT INTO ping_results (ip, alive, ts) VALUES (?, ?, ?)",
                [(ip, int(alive), now) for ip, alive in results.items()],
            )

    def ping_results(self) -> tuple[dict[str, bool], float | None]:
        with self.conn() as c:
            rows = list(c.execute("SELECT * FROM ping_results"))
        if not rows:
            return {}, None
        return {r["ip"]: bool(r["alive"]) for r in rows}, max(r["ts"] for r in rows)
