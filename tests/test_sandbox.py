"""Tests for the optional sandboxed page fetch and derived page signals."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from phishguard import services
from phishguard.features import normalize_url
from phishguard.page_signals import (
    PageSignals,
    credential_post_risk,
    derive_page_signals,
    page_reasons,
)
from phishguard.sandbox_client import (
    PageFetchRefused,
    PageFetchResult,
    check_fetch_allowed,
    fetch_page_signals,
)
from tests.conftest import build_settings

LOGIN_HTML = """
<html><head><title>  Sign in to   Acme Mail </title></head>
<body>
  <iframe src="https://ads.example/frame" style="display:none"></iframe>
  <form action="https://collector.other.example/steal" method="post">
    <input type="email" name="user">
    <input type="password" name="pass">
  </form>
</body></html>
"""


def test_derive_page_signals_extracts_only_derived_facts() -> None:
    signals = derive_page_signals("https://login.acme.example/inbox", LOGIN_HTML)
    assert signals.title == "Sign in to Acme Mail"
    assert signals.password_fields == 1
    assert signals.form_count == 1
    assert signals.form_posts_other_domain is True
    assert signals.iframe_count == 1
    assert signals.hidden_iframe_count == 1
    assert signals.external_script_hosts == ()
    dumped = json.dumps(signals.as_dict())
    assert "<html" not in dumped.lower() and "collector" not in dumped
    assert credential_post_risk(signals) is True


def test_same_site_form_is_not_credential_risk() -> None:
    html = "<form action='/login'><input type='password'></form>"
    signals = derive_page_signals("https://portal.acme.example/signin", html)
    assert signals.password_fields == 1
    assert signals.form_posts_other_domain is False
    assert credential_post_risk(signals) is False


def test_page_reasons_are_plain_sentences_in_reason_shape() -> None:
    signals = PageSignals(
        status=200,
        title="Acme Mail",
        password_fields=1,
        form_posts_other_domain=True,
        hidden_iframe_count=1,
    )
    reasons = page_reasons(signals, page_domain="acme.example", verdict="suspicious")
    codes = [reason["code"] for reason in reasons]
    assert codes == ["page_password_form_offsite", "page_hidden_iframe", "page_title"]
    for reason in reasons:
        assert isinstance(reason["text"], str) and reason["text"].endswith(".")
        assert "contribution" in reason


def test_fetch_is_disabled_without_a_sandbox_url(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "disabled")
    parsed = normalize_url("https://acme.example/login")
    result = fetch_page_signals(settings, parsed)
    assert result == PageFetchResult(None, "")


def test_private_and_loopback_targets_are_refused() -> None:
    for url in (
        "http://127.0.0.1/",
        "http://10.0.0.5/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://localhost:8080/",
        "http://router.local/",
    ):
        with pytest.raises(PageFetchRefused):
            check_fetch_allowed(normalize_url(url))
    check_fetch_allowed(normalize_url("https://acme.example/login"))


def test_sandbox_client_posts_url_and_parses_signals(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "enabled", page_fetch_url="http://sandbox:8000")
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"signals": {"status": 200, "title": "Acme", "password_fields": 1}})

    result = fetch_page_signals(
        settings, normalize_url("https://acme.example/login"), transport=httpx.MockTransport(handler)
    )
    assert seen["url"] == "http://sandbox:8000/fetch"
    assert seen["body"] == {"url": "https://acme.example/login", "timeout_seconds": 6.0}
    assert result.signals is not None
    assert result.signals.title == "Acme" and result.signals.password_fields == 1


def test_sandbox_client_degrades_to_no_signals_on_failure(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "fail", page_fetch_url="http://sandbox:8000")

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    def server_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="down")

    def bad_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not json")

    parsed = normalize_url("https://acme.example/login")
    assert fetch_page_signals(settings, parsed, transport=httpx.MockTransport(timeout)).error == "timeout"
    assert fetch_page_signals(settings, parsed, transport=httpx.MockTransport(server_error)).error == "status 503"
    assert fetch_page_signals(settings, parsed, transport=httpx.MockTransport(bad_json)).error == "invalid response"


def test_check_path_applies_page_signals_and_stores_them(tmp_path: Path, monkeypatch) -> None:
    settings = build_settings(tmp_path / "fetch", page_fetch_url="http://sandbox:8000")
    from phishguard.app import create_app
    from tests.conftest import EXTENSION_KEY

    page = PageSignals(
        status=200,
        title="Acme Mail",
        password_fields=1,
        form_posts_other_domain=True,
    )
    monkeypatch.setattr(
        services, "fetch_page_signals", lambda _settings, _parsed: PageFetchResult(page, "")
    )

    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": EXTENSION_KEY}
        checked = client.post("/api/v1/check", headers=headers, json={"url": "https://www.example.com/"})
        assert checked.status_code == 200
        body = checked.json()
        assert body["verdict"] in {"suspicious", "phishing"}
        assert any(reason["code"] == "page_password_form_offsite" for reason in body["reasons"])
        assert len(body["reasons"]) >= 2

        with client.app.state.db.session() as session:
            row = session.execute(
                text("SELECT page_signals_json FROM verdicts WHERE id = :id"), {"id": body["verdict_id"]}
            ).one()
            stored = json.loads(row[0])
        assert stored["password_fields"] == 1 and stored["form_posts_other_domain"] is True

        admin = {"X-API-Key": "test_admin_key"}
        detail = client.get(f"/api/v1/admin/verdicts/{body['verdict_id']}", headers=admin).json()
        assert detail["page_signals"]["password_fields"] == 1

        # A cache hit must return the same reasons and stored page signals.
        again = client.post("/api/v1/check", headers=headers, json={"url": "https://www.example.com/"})
        assert again.json()["cached"] is True
        assert any(reason["code"] == "page_password_form_offsite" for reason in again.json()["reasons"])


def test_check_path_without_page_fetch_does_not_call_sandbox(tmp_path: Path, monkeypatch) -> None:
    settings = build_settings(tmp_path / "no-fetch")
    from phishguard.app import create_app
    from tests.conftest import EXTENSION_KEY

    called = {"count": 0}

    def boom(*_args, **_kwargs):
        called["count"] += 1
        raise AssertionError("sandbox must not be called when disabled")

    monkeypatch.setattr(services, "fetch_page_signals", boom)
    with TestClient(create_app(settings)) as client:
        response = client.post(
            "/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": "https://www.example.com/"}
        )
        assert response.status_code == 200
        assert called["count"] == 0


def test_allow_list_still_wins_over_page_signals(tmp_path: Path, monkeypatch) -> None:
    settings = build_settings(tmp_path / "allow-fetch", page_fetch_url="http://sandbox:8000")
    from phishguard.app import create_app
    from tests.conftest import EXTENSION_KEY

    page = PageSignals(status=200, password_fields=1, form_posts_other_domain=True)
    monkeypatch.setattr(services, "fetch_page_signals", lambda _s, _p: PageFetchResult(page, ""))
    with TestClient(create_app(settings)) as client:
        engine = client.app.state.db
        from phishguard.db import ListEntry

        with engine.session() as session:
            session.add(ListEntry(kind="allow", domain="example.com", note="", created_by="test"))
        response = client.post(
            "/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": "https://www.example.com/"}
        )
        assert response.json()["verdict"] == "safe"
        assert response.json()["source"] == "allowlist"


def _load_sandbox_module():
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "sandbox" / "app.py"
    spec = importlib.util.spec_from_file_location("phishguard_sandbox_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules["phishguard_sandbox_app"] = module
    spec.loader.exec_module(module)
    return module


def test_sandbox_target_policy_blocks_private_and_rebinds() -> None:
    sandbox = _load_sandbox_module()

    def public(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    def rebind(host: str, port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.7"]

    assert sandbox.validate_target("https://acme.example/login", resolver=public) == "https://acme.example/login"
    for bad in (
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/",
        "http://localhost/",
        "file:///etc/passwd",
    ):
        with pytest.raises(sandbox.PolicyError):
            sandbox.validate_target(bad, resolver=public)
    with pytest.raises(sandbox.PolicyError):
        sandbox.validate_target("https://rebind.example/", resolver=rebind)


def test_sandbox_http_surface_requires_token_and_rejects_private_hosts() -> None:
    sandbox = _load_sandbox_module()

    async def fake_factory():
        return (object(), lambda: None)

    app = sandbox.create_app("secret-token", browser_factory=fake_factory)
    with TestClient(app) as client:
        assert client.get("/health").json() == {"status": "ok"}
        assert client.post("/fetch", json={"url": "https://acme.example/"}).status_code == 401
        blocked = client.post(
            "/fetch",
            json={"url": "http://169.254.169.254/latest/meta-data/"},
            headers={"X-Sandbox-Token": "secret-token"},
        )
        assert blocked.status_code == 422
        assert "private" in blocked.json()["detail"]


def test_verdict_detail_page_shows_page_signals_without_html(tmp_path: Path, monkeypatch) -> None:
    settings = build_settings(tmp_path / "page-detail", page_fetch_url="http://sandbox:8000")
    from phishguard.app import create_app
    from tests.conftest import EXTENSION_KEY

    page = PageSignals(
        status=200,
        title="Acme <script>alert(1)</script>",
        password_fields=2,
        form_posts_other_domain=True,
    )
    monkeypatch.setattr(services, "fetch_page_signals", lambda _s, _p: PageFetchResult(page, ""))
    with TestClient(create_app(settings)) as client:
        checked = client.post(
            "/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": "https://www.example.com/"}
        ).json()
        login_page = client.get("/admin/login").text
        import re as _re

        match = _re.search(r'name="csrf_token" value="([^"]+)"', login_page)
        assert match
        client.post("/admin/login", data={"key": "test_admin_key", "csrf_token": match.group(1)})
        page_html = client.get(f"/admin/verdicts/{checked['verdict_id']}").text
        assert "Page signals from the sandbox" in page_html
        assert "password_fields" in page_html and "Acme &lt;script&gt;" in page_html
        assert "<script>alert(1)</script>" not in page_html


def test_existing_database_gets_the_new_column_on_startup(tmp_path: Path) -> None:
    from phishguard.db import Database

    db_path = tmp_path / "old.db"
    db = Database.from_path(db_path)
    db.create_schema()
    with db.engine.begin() as connection:
        connection.execute(text("ALTER TABLE verdicts DROP COLUMN page_signals_json"))
        names = {row[1] for row in connection.execute(text("PRAGMA table_info(verdicts)"))}
        assert "page_signals_json" not in names
    db.dispose()
    upgraded = Database.from_path(db_path)
    upgraded.create_schema()
    with upgraded.engine.connect() as connection:
        names = {row[1] for row in connection.execute(text("PRAGMA table_info(verdicts)"))}
    assert "page_signals_json" in names
    upgraded.dispose()
