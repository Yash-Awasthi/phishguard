from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from phishguard.app import create_app
from phishguard.features import FEATURE_NAMES
from tests.conftest import ADMIN_KEY, EXTENSION_KEY, build_settings

RISKY_URL = "http://paypal-secure-login.example/verify/account"
SAFE_URL = "https://www.example.com/"


# ---------------------------------------------------------------------------
# Health and auth
# ---------------------------------------------------------------------------


def test_health_is_public_and_reports_model(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "phishguard"
    assert body["version"] == "1.0.0"
    assert body["database"] == "ok"
    assert body["model_version"] == "v1"
    assert body["uptime_seconds"] >= 0.0
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-request-id"]


def test_auth_errors_and_roles(client: TestClient, ext_headers, admin_headers) -> None:
    missing = client.post("/api/v1/check", json={"url": SAFE_URL})
    assert missing.status_code == 401
    assert missing.json() == {
        "error": {
            "code": "missing_api_key",
            "message": "Provide an API key in the X-API-Key header.",
            "details": None,
        }
    }
    wrong = client.post("/api/v1/check", headers={"X-API-Key": "nope"}, json={"url": SAFE_URL})
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "invalid_api_key"

    me_ext = client.get("/api/v1/me", headers=ext_headers)
    assert me_ext.status_code == 200
    assert me_ext.json() == {"role": "extension", "client": "extension", "staff_header": "X-User-Email"}
    me_admin = client.get("/api/v1/me", headers=admin_headers)
    assert me_admin.json()["role"] == "admin"

    forbidden = client.get("/api/v1/admin/verdicts", headers=ext_headers)
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "forbidden"

    admin_check = client.post("/api/v1/admin/check", headers=admin_headers, json={"url": SAFE_URL})
    assert admin_check.status_code == 200
    assert admin_check.json()["source"] in {"model", "allowlist"}
    assert admin_check.headers["x-ratelimit-limit"]
    assert admin_check.headers["x-cache"] in {"MISS", "HIT", "BYPASS"}

    # Admin key also works on the regular check route, recorded as the admin client.
    regular = client.post("/api/v1/check", headers=admin_headers, json={"url": "https://www.example.org/"})
    assert regular.status_code == 200
    detail = client.get(
        f"/api/v1/admin/verdicts/{regular.json()['verdict_id']}", headers=admin_headers
    ).json()
    assert detail["api_client"] == "admin"


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("payload", "status", "code"),
    [
        ({"url": "not a url"}, 400, "invalid_url"),
        ({"url": "ftp://example.com/file"}, 400, "invalid_url"),
        ({"url": "http://exa mple.com/"}, 400, "invalid_url"),
        ({"url": "http://example.com/" + "a" * 4100}, 422, "validation_error"),
        ({"url": ""}, 422, "validation_error"),
        ({}, 422, "validation_error"),
        ({"url": SAFE_URL, "user_email": "not-an-email"}, 422, "validation_error"),
        ({"url": SAFE_URL, "unknown": True}, 422, "validation_error"),
    ],
)
def test_check_validation_errors_use_one_envelope(
    client: TestClient, ext_headers, payload, status, code
) -> None:
    response = client.post("/api/v1/check", headers=ext_headers, json=payload)
    assert response.status_code == status
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == code
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    assert "details" in body["error"]


def test_check_returns_full_payload_for_risky_url(client: TestClient, ext_headers) -> None:
    response = client.post(
        "/api/v1/check",
        headers={**ext_headers, "X-User-Email": "Asha@Client.Example"},
        json={"url": RISKY_URL, "user_email": "someone-else@client.example"},
    )
    assert response.status_code == 200
    body = response.json()
    expected_keys = {
        "verdict_id",
        "url",
        "normalized_url",
        "hostname",
        "domain",
        "user",
        "verdict",
        "action",
        "score",
        "source",
        "reasons",
        "model_version",
        "cached",
        "checked_at",
        "thresholds",
        "latency_ms",
    }
    assert expected_keys <= set(body)
    assert body["verdict"] == "phishing"
    assert body["action"] == "block"
    assert body["source"] == "model"
    assert body["model_version"] == "v1"
    assert body["cached"] is False
    assert body["user"] == "Asha@Client.Example"  # header wins over body
    assert body["hostname"] == "paypal-secure-login.example"
    assert body["domain"] == "paypal-secure-login.example"
    assert body["normalized_url"] == RISKY_URL
    assert body["checked_at"].endswith("Z")
    assert 0.0 <= body["thresholds"]["suspicious"] < body["thresholds"]["phishing"] <= 1.0
    assert body["score"] >= body["thresholds"]["phishing"]
    assert body["latency_ms"] >= 0.0
    assert len(body["reasons"]) >= 2
    for reason in body["reasons"]:
        assert set(reason) == {"code", "text", "contribution"}
        assert reason["text"].endswith(".")
    assert response.headers["x-cache"] == "MISS"
    assert "no-store" in response.headers["cache-control"]


@pytest.mark.parametrize(
    "url",
    [
        "https://faceb00k.com/login",
        "https://xn--pypal-4ve.com/",
        "https://xn--80ak6aa92e.com/",
        "https://apple-id-locked.verify-account.top/",
    ],
)
def test_canonical_lookalikes_are_blocked(client: TestClient, ext_headers, url: str) -> None:
    body = client.post("/api/v1/check", headers=ext_headers, json={"url": url}).json()
    assert body["verdict"] == "phishing"
    assert body["action"] == "block"
    assert len(body["reasons"]) >= 2
    assert all(reason["text"].endswith(".") for reason in body["reasons"])


@pytest.mark.parametrize("url", ["https://bit.ly/abc", "https://t.co/abc", "https://tinyurl.com/abc"])
def test_url_shorteners_are_warned_not_blocked(client: TestClient, ext_headers, url: str) -> None:
    body = client.post("/api/v1/check", headers=ext_headers, json={"url": url}).json()
    assert body["verdict"] == "suspicious"
    assert body["action"] == "warn"
    assert any("shortener" in reason["text"].lower() for reason in body["reasons"])


def test_check_user_defaults_and_body_email(client: TestClient, ext_headers) -> None:
    default_user = client.post("/api/v1/check", headers=ext_headers, json={"url": SAFE_URL}).json()
    assert default_user["user"] == "extension"
    assert default_user["verdict"] == "safe"
    assert default_user["action"] == "allow"
    assert default_user["source"] == "model"
    assert len(default_user["reasons"]) == 1

    body_user = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": SAFE_URL, "user_email": "ravi@client.example"}
    ).json()
    assert body_user["user"] == "ravi@client.example"

    bad_header = client.post(
        "/api/v1/check", headers={**ext_headers, "X-User-Email": "bad"}, json={"url": SAFE_URL}
    )
    assert bad_header.status_code == 422


def test_check_normalizes_url_before_storing(client: TestClient, ext_headers, admin_headers) -> None:
    response = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "HTTPS://WWW.Example.COM:443/#frag"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["normalized_url"] == "https://www.example.com/"
    assert body["hostname"] == "www.example.com"
    assert body["domain"] == "example.com"
    assert body["url"] == "HTTPS://WWW.Example.COM:443/#frag"
    detail = client.get(f"/api/v1/admin/verdicts/{body['verdict_id']}", headers=admin_headers).json()
    assert detail["features"] is not None
    assert len(detail["features"]) == len(FEATURE_NAMES)
    assert detail["reasons"] == body["reasons"]


def test_rate_limit_returns_429_and_admin_bucket_is_separate(tmp_path) -> None:
    settings = build_settings(
        tmp_path, rate_limit_per_minute=2, admin_rate_limit_per_minute=60, db_path=tmp_path / "low.db"
    )
    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": EXTENSION_KEY}
        for _ in range(2):
            assert client.post("/api/v1/check", headers=headers, json={"url": SAFE_URL}).status_code == 200
        limited = client.post("/api/v1/check", headers=headers, json={"url": SAFE_URL})
        assert limited.status_code == 429
        body = limited.json()
        assert body["error"]["code"] == "rate_limited"
        assert "Retry-After" in limited.headers
        assert int(limited.headers["Retry-After"]) >= 1
        assert limited.headers["x-ratelimit-limit"] == "2"
        assert limited.headers["x-ratelimit-remaining"] == "0"

        # The admin API uses its own bucket and still works.
        admin = client.get("/api/v1/admin/verdicts", headers={"X-API-Key": ADMIN_KEY})
        assert admin.status_code == 200


def test_admin_check_honours_admin_rate_limit(tmp_path) -> None:
    from sqlalchemy import select

    from phishguard.db import Verdict

    settings = build_settings(
        tmp_path,
        admin_rate_limit_per_minute=1,
        rate_limit_window_seconds=60,
        db_path=tmp_path / "admin-limit.db",
    )
    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": ADMIN_KEY}
        first = client.post("/api/v1/admin/check", headers=headers, json={"url": SAFE_URL})
        assert first.status_code == 200
        second = client.post("/api/v1/admin/check", headers=headers, json={"url": SAFE_URL})
        assert second.status_code == 429
        assert second.headers["x-ratelimit-limit"] == "1"
        assert second.json()["error"]["code"] == "rate_limited"
        with client.app.state.db.session() as session:
            row = session.scalars(select(Verdict)).one()
            assert row.api_client == "admin"
            assert row.source == "model"


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def test_reports_create_conflict_and_defaults(client: TestClient, ext_headers, admin_headers) -> None:
    verdict = client.post(
        "/api/v1/check",
        headers={**ext_headers, "X-User-Email": "asha@client.example"},
        json={"url": RISKY_URL},
    ).json()
    verdict_id = verdict["verdict_id"]

    missing = client.post("/api/v1/reports", headers=ext_headers, json={"verdict_id": 9999})
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "verdict_not_found"

    created = client.post(
        "/api/v1/reports",
        headers=ext_headers,
        json={"verdict_id": verdict_id, "note": "  This is our supplier's portal.  "},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["verdict_id"] == verdict_id
    assert body["status"] == "open"
    assert body["note"] == "This is our supplier's portal."
    assert body["reporter_email"] == "asha@client.example"  # falls back to the verdict user
    assert body["created_at"].endswith("Z")
    assert body["reviewed_at"] is None

    duplicate = client.post("/api/v1/reports", headers=ext_headers, json={"verdict_id": verdict_id})
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "already_reported"

    safe = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://www.example.com/"}
    ).json()
    assert safe["verdict"] == "safe"
    not_applicable = client.post(
        "/api/v1/reports", headers=ext_headers, json={"verdict_id": safe["verdict_id"]}
    )
    assert not_applicable.status_code == 422
    assert not_applicable.json()["error"]["code"] == "report_not_applicable"

    invalid_email = client.post(
        "/api/v1/reports",
        headers=ext_headers,
        json={"verdict_id": verdict_id, "reporter_email": "nope"},
    )
    assert invalid_email.status_code == 422

    control_note = client.post(
        "/api/v1/reports",
        headers=ext_headers,
        json={"verdict_id": verdict_id, "note": "hello\u0000world"},
    )
    assert control_note.status_code == 422
    assert control_note.json()["error"]["code"] == "validation_error"

    # Second report with header identity and empty body fields.
    second = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "http://microsoft-account-update.example/signin/confirm"},
    ).json()
    second_report = client.post(
        "/api/v1/reports",
        headers={**ext_headers, "X-User-Email": "ravi@client.example"},
        json={"verdict_id": second["verdict_id"]},
    )
    assert second_report.status_code == 201
    assert second_report.json()["reporter_email"] == "ravi@client.example"

    # Admin reports list joins verdict fields, reasons and filter by status.
    reports = client.get("/api/v1/admin/reports?status=open", headers=admin_headers).json()
    assert reports["total"] == 2
    first = next(item for item in reports["items"] if item["verdict_id"] == verdict_id)
    assert first["url"] == RISKY_URL
    assert first["domain"] == "paypal-secure-login.example"
    assert first["verdict"] == "phishing"
    assert len(first["reasons"]) >= 2
    assert client.get("/api/v1/admin/reports?status=reviewed", headers=admin_headers).json()["total"] == 0

    report_id = body["id"]
    patched = client.patch(
        f"/api/v1/admin/reports/{report_id}", headers=admin_headers, json={"status": "dismissed"}
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "dismissed"
    assert patched.json()["reviewed_by"] == "admin"
    assert patched.json()["reviewed_at"].endswith("Z")

    reopened = client.patch(
        f"/api/v1/admin/reports/{report_id}", headers=admin_headers, json={"status": "open"}
    )
    assert reopened.json()["status"] == "open"
    assert reopened.json()["reviewed_at"] is None
    assert reopened.json()["reviewed_by"] is None

    bad_status = client.patch(
        f"/api/v1/admin/reports/{report_id}", headers=admin_headers, json={"status": "closed"}
    )
    assert bad_status.status_code == 422
    not_found = client.patch("/api/v1/admin/reports/9999", headers=admin_headers, json={"status": "reviewed"})
    assert not_found.status_code == 404
    assert not_found.json()["error"]["code"] == "report_not_found"


# ---------------------------------------------------------------------------
# Admin verdict queries
# ---------------------------------------------------------------------------


def _create_mixed_history(client: TestClient, ext_headers, admin_headers) -> list[dict]:
    client.post(
        "/api/v1/check", headers=ext_headers, json={"url": RISKY_URL, "user_email": "asha@client.example"}
    )
    client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={
            "url": "http://microsoft-account-update.example/signin/confirm",
            "user_email": "ravi@client.example",
        },
    )
    client.post(
        "/api/v1/check", headers=ext_headers, json={"url": SAFE_URL, "user_email": "meera@client.example"}
    )
    client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "block", "domain": "blocked.example", "note": "test"},
    )
    client.post("/api/v1/check", headers=ext_headers, json={"url": "http://login.blocked.example/"})
    return client.get("/api/v1/admin/verdicts", headers=admin_headers).json()["items"]


def test_admin_verdict_filters_search_and_pagination(client: TestClient, ext_headers, admin_headers) -> None:
    _create_mixed_history(client, ext_headers, admin_headers)
    all_items = client.get("/api/v1/admin/verdicts", headers=admin_headers).json()
    assert all_items["total"] == 4
    assert all_items["limit"] == 50 and all_items["offset"] == 0
    # Newest first.
    assert all_items["items"][0]["domain"] == "blocked.example"

    phishing = client.get("/api/v1/admin/verdicts?verdict=phishing", headers=admin_headers).json()
    assert phishing["total"] == 3
    assert all(item["verdict"] == "phishing" for item in phishing["items"])
    safe = client.get("/api/v1/admin/verdicts?verdict=safe", headers=admin_headers).json()
    assert safe["total"] == 1
    assert safe["items"][0]["url"] == SAFE_URL

    by_user = client.get("/api/v1/admin/verdicts?q=ravi@client", headers=admin_headers).json()
    assert by_user["total"] == 1
    assert by_user["items"][0]["user"] == "ravi@client.example"
    by_domain = client.get("/api/v1/admin/verdicts?q=paypal-secure", headers=admin_headers).json()
    assert by_domain["total"] == 1
    wildcard = client.get("/api/v1/admin/verdicts?q=%25", headers=admin_headers).json()
    assert wildcard["total"] == 0  # SQL wildcard characters are escaped in search

    page1 = client.get("/api/v1/admin/verdicts?limit=2&offset=0", headers=admin_headers).json()
    page2 = client.get("/api/v1/admin/verdicts?limit=2&offset=2", headers=admin_headers).json()
    assert len(page1["items"]) == 2 and len(page2["items"]) == 2
    ids = {item["verdict_id"] for item in page1["items"]} | {item["verdict_id"] for item in page2["items"]}
    assert len(ids) == 4

    assert client.get("/api/v1/admin/verdicts?verdict=bogus", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/admin/verdicts?limit=0", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/admin/verdicts?offset=-1", headers=admin_headers).status_code == 422


def test_admin_verdict_detail_and_not_found(client: TestClient, ext_headers, admin_headers) -> None:
    items = _create_mixed_history(client, ext_headers, admin_headers)
    risky = next(
        item
        for item in items
        if item["source"] == "model" and item["domain"] == "paypal-secure-login.example"
    )
    detail = client.get(f"/api/v1/admin/verdicts/{risky['verdict_id']}", headers=admin_headers).json()
    assert detail["verdict_id"] == risky["verdict_id"]
    assert detail["normalized_url"] == RISKY_URL
    assert detail["hostname"] == "paypal-secure-login.example"
    assert detail["api_client"] == "extension"
    assert detail["reasons_count"] == len(detail["reasons"]) >= 2
    assert isinstance(detail["features"], dict) and len(detail["features"]) == len(FEATURE_NAMES)
    assert detail["report"] is None

    block_item = next(item for item in items if item["source"] == "blocklist")
    block_detail = client.get(
        f"/api/v1/admin/verdicts/{block_item['verdict_id']}", headers=admin_headers
    ).json()
    assert block_detail["features"] is None

    missing = client.get("/api/v1/admin/verdicts/99999", headers=admin_headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "verdict_not_found"
    assert client.get("/api/v1/admin/verdicts/0", headers=admin_headers).status_code == 422


# ---------------------------------------------------------------------------
# Model registry API
# ---------------------------------------------------------------------------


def test_admin_models_endpoints(client: TestClient, admin_headers, ext_headers) -> None:
    models = client.get("/api/v1/admin/models", headers=admin_headers)
    assert models.status_code == 200
    body = models.json()
    assert body["active"]["version"] == "v1"
    assert body["active"]["status"] == "active"
    assert body["active"]["metrics"]["test"]["f1"] >= 0.92
    assert body["versions"][0]["version"] == "v1"
    assert "cache" in body and body["cache"]["enabled"] is True
    assert body["thresholds"]["phishing"] > body["thresholds"]["suspicious"]
    assert client.get("/api/v1/admin/models", headers=ext_headers).status_code == 403

    missing = client.post("/api/v1/admin/models/nope/activate", headers=admin_headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "model_not_found"

    bad_name = client.post("/api/v1/admin/models/bad%20name/activate", headers=admin_headers)
    assert bad_name.status_code == 404

    reject_active = client.post("/api/v1/admin/models/v1/reject", headers=admin_headers)
    assert reject_active.status_code == 400
    assert reject_active.json()["error"]["code"] == "model_not_candidate"

    # Activating the already active version is a harmless no-op.
    again = client.post("/api/v1/admin/models/v1/activate", headers=admin_headers)
    assert again.status_code == 200
    assert again.json()["active"] is True


def test_unknown_routes_use_error_envelope(client: TestClient, admin_headers) -> None:
    missing = client.get("/api/v1/does-not-exist", headers=admin_headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    wrong_method = client.get("/api/v1/check", headers=admin_headers)
    assert wrong_method.status_code == 405
    assert wrong_method.json()["error"]["code"] == "method_not_allowed"


def test_health_degrades_when_database_unavailable(client: TestClient) -> None:
    client.app.state.db.dispose()
    original = client.app.state.db

    class BrokenDb:
        def session(self):
            raise RuntimeError("database is down")

    client.app.state.db = BrokenDb()
    try:
        response = client.get("/health")
        assert response.status_code == 503
        assert response.json()["status"] == "degraded"
        assert response.json()["database"] == "error"
    finally:
        client.app.state.db = original
