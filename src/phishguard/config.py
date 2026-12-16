"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env", override=False)

APP_NAME = "PhishGuard"
APP_VERSION = "1.0.0"

DEMO_ADMIN_KEY = "pg_admin_local_demo_key"
DEMO_EXTENSION_KEY = "pg_ext_local_demo_key"
DEMO_SESSION_SECRET = "pg_session_local_demo_secret_change_me"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def _env_float(name: str, minimum: float = 0.0, maximum: float = 1.0) -> float | None:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return None
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _env_path(name: str, default: Path) -> Path:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    path = Path(raw).expanduser()
    return path if path.is_absolute() else (PROJECT_ROOT / path).resolve()


@dataclass(frozen=True)
class Settings:
    app_name: str
    version: str
    env: str
    admin_key: str
    extension_key: str
    session_secret: str
    session_max_age_seconds: int
    cookie_secure: bool
    db_path: Path
    model_dir: Path
    extension_dir: Path
    sample_dir: Path
    snapshot_path: Path
    cache_ttl_seconds: int
    cache_max_entries: int
    suspicious_threshold: float | None
    phishing_threshold: float | None
    rate_limit_per_minute: int
    rate_limit_window_seconds: int
    admin_rate_limit_per_minute: int
    login_rate_limit: int
    login_rate_limit_window_seconds: int
    log_level: str
    popular_domain_guard: bool = True
    max_request_bytes: int = 1_048_576
    page_fetch_url: str = ""
    page_fetch_timeout_seconds: float = 6.0
    page_fetch_token: str = ""

    @property
    def database_url(self) -> str:
        return f"sqlite:///{self.db_path.as_posix()}"

    @property
    def admin_rate_limit_requests(self) -> int:
        # Admin limit is configured per minute; convert to the shared window.
        return max(1, int(self.admin_rate_limit_per_minute * self.rate_limit_window_seconds / 60))

    @property
    def api_rate_limit_requests(self) -> int:
        return max(1, int(self.rate_limit_per_minute * self.rate_limit_window_seconds / 60))

    @property
    def using_demo_keys(self) -> bool:
        return (
            self.admin_key == DEMO_ADMIN_KEY
            or self.extension_key == DEMO_EXTENSION_KEY
            or self.session_secret == DEMO_SESSION_SECRET
        )

    def validate(self) -> None:
        if not self.admin_key or not self.extension_key:
            raise ValueError("PHISHGUARD_ADMIN_KEY and PHISHGUARD_EXTENSION_KEY must be set")
        if self.admin_key == self.extension_key:
            raise ValueError("PHISHGUARD_ADMIN_KEY and PHISHGUARD_EXTENSION_KEY must differ")
        if not self.session_secret:
            raise ValueError("PHISHGUARD_SESSION_SECRET must be set")
        if self.env not in {"development", "test"} and self.using_demo_keys:
            raise ValueError(
                "Refusing to start with the published demo keys or demo session secret. "
                "Generate real keys with 'python -m phishguard.cli gen-keys' and set "
                "PHISHGUARD_ADMIN_KEY, PHISHGUARD_EXTENSION_KEY and PHISHGUARD_SESSION_SECRET. "
                "Set PHISHGUARD_ENV=development only for a throwaway local demo."
            )
        low = self.suspicious_threshold
        high = self.phishing_threshold
        if low is not None and high is not None and low >= high:
            raise ValueError(
                "PHISHGUARD_SUSPICIOUS_THRESHOLD must be lower than PHISHGUARD_PHISHING_THRESHOLD"
            )
        if self.rate_limit_window_seconds < 1:
            raise ValueError("PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS must be at least 1")
        if self.cache_ttl_seconds < 0:
            raise ValueError("PHISHGUARD_CACHE_TTL_SECONDS must be >= 0")


def load_settings() -> Settings:
    """Build settings from the current process environment and optional .env file."""

    # Re-read .env each call (without overriding real environment variables) so
    # tests and CLI commands that adjust the environment behave predictably.
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    settings = Settings(
        app_name=APP_NAME,
        version=APP_VERSION,
        env=os.getenv("PHISHGUARD_ENV", "production").strip() or "production",
        admin_key=os.getenv("PHISHGUARD_ADMIN_KEY", DEMO_ADMIN_KEY).strip(),
        extension_key=os.getenv("PHISHGUARD_EXTENSION_KEY", DEMO_EXTENSION_KEY).strip(),
        session_secret=os.getenv("PHISHGUARD_SESSION_SECRET", DEMO_SESSION_SECRET).strip(),
        session_max_age_seconds=_env_int("PHISHGUARD_SESSION_MAX_AGE_SECONDS", 28800, 60),
        cookie_secure=_env_bool("PHISHGUARD_COOKIE_SECURE", False),
        db_path=_env_path("PHISHGUARD_DB_PATH", PROJECT_ROOT / "data" / "phishguard.db"),
        model_dir=_env_path("PHISHGUARD_MODEL_DIR", PROJECT_ROOT / "models"),
        extension_dir=_env_path("PHISHGUARD_EXTENSION_DIR", PROJECT_ROOT / "extension"),
        sample_dir=_env_path("PHISHGUARD_SAMPLE_DIR", PROJECT_ROOT / "data" / "sample"),
        snapshot_path=_env_path(
            "PHISHGUARD_DATASET_SNAPSHOT", PROJECT_ROOT / "data" / "dataset" / "phishguard_urls.csv.gz"
        ),
        cache_ttl_seconds=_env_int("PHISHGUARD_CACHE_TTL_SECONDS", 300, 0),
        cache_max_entries=_env_int("PHISHGUARD_CACHE_MAX_ENTRIES", 5000, 1),
        suspicious_threshold=_env_float("PHISHGUARD_SUSPICIOUS_THRESHOLD"),
        phishing_threshold=_env_float("PHISHGUARD_PHISHING_THRESHOLD"),
        rate_limit_per_minute=_env_int("PHISHGUARD_RATE_LIMIT_PER_MINUTE", 120, 1),
        rate_limit_window_seconds=_env_int("PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS", 60, 1),
        admin_rate_limit_per_minute=_env_int("PHISHGUARD_ADMIN_RATE_LIMIT_PER_MINUTE", 240, 1),
        login_rate_limit=_env_int("PHISHGUARD_LOGIN_RATE_LIMIT", 10, 1),
        login_rate_limit_window_seconds=_env_int("PHISHGUARD_LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300, 1),
        log_level=os.getenv("PHISHGUARD_LOG_LEVEL", "INFO").strip().upper() or "INFO",
        popular_domain_guard=_env_bool("PHISHGUARD_POPULAR_DOMAIN_GUARD", True),
        max_request_bytes=_env_int("PHISHGUARD_MAX_REQUEST_BYTES", 1_048_576, 1024),
        page_fetch_url=os.getenv("PHISHGUARD_PAGE_FETCH_URL", "").strip(),
        page_fetch_timeout_seconds=_env_float(
            "PHISHGUARD_PAGE_FETCH_TIMEOUT_SECONDS", 0.5, 20.0
        )
        or 6.0,
        page_fetch_token=os.getenv("PHISHGUARD_PAGE_FETCH_TOKEN", "").strip(),
    )
    settings.validate()
    if (
        settings.suspicious_threshold is not None
        and settings.phishing_threshold is None
        and settings.suspicious_threshold >= 0.99
    ):
        raise ValueError("PHISHGUARD_SUSPICIOUS_THRESHOLD leaves no room for a phishing threshold")
    if (
        settings.phishing_threshold is not None
        and settings.suspicious_threshold is None
        and settings.phishing_threshold <= 0.01
    ):
        raise ValueError("PHISHGUARD_PHISHING_THRESHOLD leaves no room for a suspicious threshold")
    return settings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()
