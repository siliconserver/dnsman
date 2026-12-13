"""Settings that come from the environment (.env). Everything else lives in SQLite."""

import os
from dataclasses import dataclass
from functools import lru_cache


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    secret_key: str
    data_dir: str
    admin_user: str
    admin_password: str
    cookie_secure: bool
    session_hours: int
    # Optional seed values, only used on the very first start.
    pihole_url: str
    pihole_password: str
    version: str

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "dnsman.db")


@lru_cache
def get_config() -> Config:
    secret = os.environ.get("SECRET_KEY", "")
    if len(secret) < 32:
        raise RuntimeError(
            "SECRET_KEY must be set and at least 32 characters long "
            "(generate one with: openssl rand -hex 32)"
        )
    return Config(
        secret_key=secret,
        data_dir=os.environ.get("DATA_DIR", "/data"),
        admin_user=os.environ.get("ADMIN_USER", "admin"),
        admin_password=os.environ.get("ADMIN_PASSWORD", ""),
        cookie_secure=_bool(os.environ.get("COOKIE_SECURE"), True),
        session_hours=int(os.environ.get("SESSION_HOURS", "12")),
        pihole_url=os.environ.get("PIHOLE_URL", ""),
        pihole_password=os.environ.get("PIHOLE_PASSWORD", ""),
        version=os.environ.get("DNSMAN_VERSION", "dev"),
    )
