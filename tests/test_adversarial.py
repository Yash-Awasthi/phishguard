"""Adversarial, negative and regression tests for hostile input and edge cases."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from phishguard.app import create_app
from phishguard.db import ListEntry, Verdict
from phishguard.features import extract_url
from phishguard.services import _hard_signal_present
from tests.conftest import ADMIN_KEY, EXTENSION_KEY, build_settings

RISKY = "http://paypal-secure-login.example/verify/account"
SAFE = "https://www.example.com/"


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)


def _login(client: TestClient) -> None:
    page = client.get("/admin/login")
    response = client.post(
        "/admin/login",
        data={"csrf_token": _csrf(page.text), "key": ADMIN_KEY},
        follow_redirects=False,
    )
    assert response.status_code == 303


def _row_count(client: TestClient) -> int:
    with client.app.state.db.session() as session:
        return int(session.scalar(select(func.count()).select_from(Verdict)) or 0)


def test_hostile_urls_never_produce_server_errors(client: TestClient, ext_headers: dict[str, str]) -> None:
    schema_invalid = ["", "http://example.com/" + "a" * 4096]
    normalization_invalid = [
        "not-a-url",
        "javascript:alert(1)",
        "ftp://example.com/file",
        "http://",
        "http://exa mple.com/",
        "http://example.com:99999/",
        "http://" + "u" * 200 + "@example.com/",
        "http://example\x00.com/",
        "https://example.com/\nSet-Cookie: x=1",
        "//example.com/path",
    ]
    for payload in schema_invalid + normalization_invalid:
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": payload})
        assert response.status_code in {400, 422}, payload
        assert "error" in response.json(), payload

    rejected = client.post("/api/v1/check/bulk", headers=ext_headers, json={"urls": schema_invalid})
    assert rejected.status_code == 422
    assert rejected.json()["error"]["code"] == "validation_error"

    bulk = client.post("/api/v1/check/bulk", headers=ext_headers, json={"urls": normalization_invalid})
    assert bulk.status_code == 200
    assert bulk.json()["summary"]["errors"] == len(normalization_invalid)
    for item in bulk.json()["results"]:
        assert "error" in item


def test_negation_and_boundary_samples(client: TestClient, ext_headers: dict[str, str]) -> None:
    for safe_url in (
        SAFE,
        "https://en.wikipedia.org/wiki/Phishing",
        "https://www.example.com/not-a-phishing-page",
        "https://www.google.com/search?q=phishing",
        "https://github.com/features/actions",
    ):
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": safe_url})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "safe", (safe_url, body["verdict"])
        assert body["action"] == "allow"

    for risky_url in (
        RISKY,
        "http://192.168.1.10/login",
        "https://faceb00k.com/login",
        "http://paypa1.com/account/verify",
    ):
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": risky_url})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] in {"suspicious", "phishing"}, risky_url
        assert len(body["reasons"]) >= 2, risky_url
        assert body["source"] == "model"


def test_allow_list_never_blocks_even_when_both_lists_match(client: TestClient, ext_headers: dict[str, str]) -> None:
    with client.app.state.db.session() as session:
        session.add(ListEntry(kind="allow", domain="dual.example", note="trusted"))
        session.add(ListEntry(kind="block", domain="dual.example", note="legacy conflict"))
    response = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://login.dual.example/account"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "safe"
    assert body["action"] == "allow"
    assert body["source"] == "allowlist"


def test_bulk_invalid_items_create_no_history_rows(client: TestClient, ext_headers: dict[str, str]) -> None:
    before = _row_count(client)
    response = client.post(
        "/api/v1/check/bulk",
        headers=ext_headers,
        json={"urls": ["not-a-url", "javascript:alert(1)", "http://", "//example.com/path"]},
    )
    assert response.status_code == 200
    assert response.json()["summary"]["errors"] == 4
    assert _row_count(client) == before


def test_bulk_duplicate_urls_are_checked_separately(client: TestClient, ext_headers: dict[str, str]) -> None:
    before = _row_count(client)
    response = client.post(
        "/api/v1/check/bulk", headers=ext_headers, json={"urls": [SAFE, SAFE, SAFE]}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 3
    assert _row_count(client) == before + 3
    ids = {item["verdict_id"] for item in body["results"]}
    assert len(ids) == 3


def test_csv_export_neutralises_formula_cells(client: TestClient, ext_headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": SAFE, "user_email": "+sum@example.com"},
    )
    assert response.status_code == 200
    _login(client)
    export = client.get("/admin/verdicts.csv?days=7")
    assert export.status_code == 200
    assert "'+sum@example.com" in export.text
    assert ",+sum@example.com," not in export.text


def test_auth_rejects_missing_wrong_and_wrong_role_keys(client: TestClient) -> None:
    assert client.get("/api/v1/me", headers={"X-API-Key": ""}).status_code == 401
    assert client.get("/api/v1/me", headers={"X-API-Key": "   "}).status_code == 401
    assert client.get("/api/v1/me", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/metrics", headers={"X-API-Key": "wrong"}).status_code == 401
    forbidden = client.get(
        "/api/v1/admin/verdicts", headers={"X-API-Key": "test_extension_key"}
    )
    assert forbidden.status_code == 403


def test_model_version_path_traversal_is_rejected(client: TestClient, admin_headers: dict[str, str]) -> None:
    for version in ("..", "..%2F..%2Fevil", quote("../evil", safe=""), "v1/../../evil"):
        response = client.post(
            f"/api/v1/admin/models/{version}/activate", headers=admin_headers
        )
        assert response.status_code in {400, 404, 422}, (version, response.status_code)
        assert response.status_code != 500
    models = client.get("/api/v1/admin/models", headers=admin_headers).json()
    active = [item for item in models["versions"] if item["status"] == "active"]
    assert [item["version"] for item in active] == ["v1"]


def test_https_requests_get_hsts(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "https")
    with TestClient(create_app(settings), base_url="https://testserver") as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.headers["strict-transport-security"].startswith("max-age=31536000")


def test_docs_and_openapi_are_hidden_in_production(tmp_path: Path) -> None:
    base = build_settings(tmp_path / "prod")
    settings = dataclasses.replace(base, env="production")
    with TestClient(create_app(settings)) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_docs_are_available_outside_production(client: TestClient) -> None:
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_popular_domain_guard_downgrades_login_paths(client: TestClient, ext_headers: dict[str, str]) -> None:
    for url in (
        "https://github.com/login",
        "https://www.facebook.com/login",
        "https://www.linkedin.com/login",
    ):
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": url})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "suspicious", (url, body)
        assert body["action"] == "warn"
        assert body["source"] == "model"
        assert body["reasons"][0]["code"] == "popular_domain"
        assert len(body["reasons"]) >= 2


def test_popular_domain_guard_can_be_disabled(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "no-guard", popular_domain_guard=False)
    with TestClient(create_app(settings)) as guarded:
        body = guarded.post(
            "/api/v1/check",
            headers={"X-API-Key": EXTENSION_KEY},
            json={"url": "https://github.com/login"},
        ).json()
        assert body["verdict"] == "phishing"
        assert all(reason["code"] != "popular_domain" for reason in body["reasons"])


def test_popular_domain_guard_never_overrides_allow_list(client: TestClient, ext_headers: dict[str, str]) -> None:
    with client.app.state.db.session() as session:
        session.add(ListEntry(kind="allow", domain="github.com", note="developer docs"))
    body = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://github.com/login"}
    ).json()
    assert body["verdict"] == "safe"
    assert body["source"] == "allowlist"


def test_serving_process_caps_numeric_thread_pools() -> None:
    import os
    import subprocess
    import sys

    code = (
        "import phishguard.app; "
        "import os; "
        "print(','.join(os.environ.get(n, '') for n in "
        "('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS')))"
    )
    env = {k: v for k, v in os.environ.items() if not k.endswith("_NUM_THREADS")}
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "1,1,1,1"


def test_metrics_requires_admin_role(client: TestClient, ext_headers: dict[str, str]) -> None:
    assert client.get("/metrics", headers=ext_headers).status_code == 403
    assert client.get("/metrics", headers={"X-API-Key": "not-a-key"}).status_code == 401
    assert client.get("/metrics").status_code == 401


def test_oversized_request_body_is_rejected_before_parsing(client: TestClient, ext_headers: dict[str, str]) -> None:
    huge = b'{"url":"https://example.com/' + b"a" * 1_200_000 + b'"}'
    response = client.post("/api/v1/check", headers=ext_headers, content=huge)
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_chunked_body_without_content_length_is_capped(
    client: TestClient, ext_headers: dict[str, str]
) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(3):
            yield b"a" * 400_000

    response = client.post("/api/v1/check", headers=ext_headers, content=chunks())
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_chunked_body_within_limit_reaches_the_route(
    client: TestClient, ext_headers: dict[str, str]
) -> None:
    body = b'{"url":"https://example.com/chunked"}'
    headers = {**ext_headers, "Content-Type": "application/json"}

    def chunks() -> Iterator[bytes]:
        yield body[:10]
        yield body[10:]

    response = client.post("/api/v1/check", headers=headers, content=chunks())
    assert response.status_code == 200, response.text
    assert response.json()["url"].startswith("https://example.com/")


def test_hard_signal_detection_matches_guard_expectations() -> None:
    assert _hard_signal_present(extract_url("http://192.168.1.10/login"))
    assert _hard_signal_present(extract_url("https://faceb00k.com/login"))
    assert _hard_signal_present(extract_url("https://xn--bcher-kva.example/login"))
    assert _hard_signal_present(extract_url("http://bit.ly/abc"))
    assert not _hard_signal_present(extract_url("https://github.com/login"))
    assert not _hard_signal_present(extract_url("https://www.google.com/search?q=test"))


def test_userinfo_url_is_never_safe(client: TestClient, ext_headers: dict[str, str]) -> None:
    for url, host in (
        ("https://supplier.example@evil.example/", "evil.example"),
        ("https://user:pass@example.com/", "example.com"),
    ):
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": url})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] in {"suspicious", "phishing"}, url
        assert body["hostname"] == host, url
        texts = [reason["text"] for reason in body["reasons"]]
        assert any("'@'" in text for text in texts), texts
        assert body["score"] >= body["thresholds"]["suspicious"]


def test_all_lookalike_punycode_host_is_blocked(client: TestClient, ext_headers: dict[str, str]) -> None:
    body = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://xn--80ak6aa92e.com/login"}
    ).json()
    assert body["verdict"] == "phishing"
    assert body["action"] == "block"
    assert any(reason["code"] == "has_punycode" for reason in body["reasons"])
