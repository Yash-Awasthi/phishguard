"""Shared pytest fixtures: temporary databases and model copies, never real app data."""

from __future__ import annotations

import dataclasses
import json
import shutil
from collections.abc import Iterator
from typing import Any

import joblib
import pytest
from fastapi.testclient import TestClient

from phishguard.app import create_app
from phishguard.config import PROJECT_ROOT, Settings, load_settings

ADMIN_KEY = "test_admin_key"
EXTENSION_KEY = "test_extension_key"


def build_settings(tmp_path: Any, **overrides: Any) -> Settings:
    models_dir = tmp_path / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    for name in ("phishguard-v1.joblib", "phishguard-v1.meta.json"):
        target = models_dir / name
        if not target.exists():
            shutil.copy2(PROJECT_ROOT / "models" / name, target)
    base = load_settings()
    settings = dataclasses.replace(
        base,
        env="test",
        admin_key=ADMIN_KEY,
        extension_key=EXTENSION_KEY,
        session_secret="test_session_secret_not_for_production",
        cookie_secure=False,
        db_path=tmp_path / "test.db",
        model_dir=models_dir,
        extension_dir=PROJECT_ROOT / "extension",
        sample_dir=PROJECT_ROOT / "data" / "sample",
        snapshot_path=tmp_path / "snapshot.csv.gz",
        cache_ttl_seconds=300,
        cache_max_entries=1000,
        suspicious_threshold=None,
        phishing_threshold=None,
        rate_limit_per_minute=600,
        rate_limit_window_seconds=60,
        admin_rate_limit_per_minute=1200,
        login_rate_limit=10,
        login_rate_limit_window_seconds=300,
        log_level="WARNING",
    )
    if overrides:
        settings = dataclasses.replace(settings, **overrides)
    return settings


@pytest.fixture
def settings(tmp_path: Any) -> Settings:
    return build_settings(tmp_path)


@pytest.fixture
def app(settings: Settings) -> Any:
    return create_app(settings)


@pytest.fixture
def client(app: Any) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def ext_headers() -> dict[str, str]:
    return {"X-API-Key": EXTENSION_KEY}


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return {"X-API-Key": ADMIN_KEY}


def copy_model_as(settings: Settings, version: str, *, metrics: dict[str, Any] | None = None) -> str:
    """Write a copy of the bundled artifact under a new version for activation tests."""

    bundle = joblib.load(settings.model_dir / "phishguard-v1.joblib")
    bundle["version"] = version
    candidates = settings.model_dir / "candidates"
    candidates.mkdir(parents=True, exist_ok=True)
    artifact = candidates / f"{version}.joblib"
    joblib.dump(bundle, artifact, compress=3)
    meta = json.loads((settings.model_dir / "phishguard-v1.meta.json").read_text(encoding="utf-8"))
    meta["version"] = version
    if metrics is not None:
        meta["metrics"] = metrics
    artifact.with_suffix(".meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return version
