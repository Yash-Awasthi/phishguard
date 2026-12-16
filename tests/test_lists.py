from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from phishguard.db import AuditLog, ListEntry
from phishguard.domains import (
    DomainError,
    domain_matches,
    domains_overlap,
    most_specific_match,
    normalize_list_domain,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("supplier.example", "supplier.example"),
        ("  Supplier.Example.  ", "supplier.example"),
        ("https://Supplier.Example:443/invoice/login.php?x=1", "supplier.example"),
        ("http://portal.example:8080/", "portal.example"),
        ("sub.supplier.example", "sub.supplier.example"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize_list_domain_accepts_domains_and_urls(raw: str, expected: str) -> None:
    assert normalize_list_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "*",
        "*.example.com",
        "exa mple.com",
        "http://192.168.1.10/login",
        "192.168.1.10",
        "localhost",
        "singlelabel",
        "ftp://example.com/",
        "-bad.example",
        "bad-.example",
        "bad..example",
        "http://example.com:notaport/",
        "a" * 64 + ".example",
        "x" * 250 + ".example",
        "evil.example\r\nheader: x",
        "127.1",
        "999.1.1.1",
        "exa\u200bmple.com",
    ],
)
def test_normalize_list_domain_rejects_bad_entries(raw: str) -> None:
    with pytest.raises(DomainError):
        normalize_list_domain(raw)


def test_domain_matching_and_overlap() -> None:
    assert domain_matches("supplier.example", "supplier.example")
    assert domain_matches("login.supplier.example", "supplier.example")
    assert not domain_matches("notsupplier.example", "supplier.example")
    assert domain_matches("A.B.Example", "b.example")
    assert domains_overlap("supplier.example", "login.supplier.example")
    assert domains_overlap("login.supplier.example", "supplier.example")
    assert not domains_overlap("supplier.example", "supplier.example.org")
    assert most_specific_match("login.supplier.example", ["supplier.example", "login.supplier.example"]) == (
        "login.supplier.example"
    )
    assert most_specific_match("other.example", ["supplier.example"]) is None
    assert not domain_matches("supplier.example", "")
    assert not domain_matches("", "supplier.example")


def test_add_list_entry_serializes_overlap_checks(tmp_path: Path) -> None:
    from phishguard.db import Database, ListEntry
    from phishguard.errors import ApiError
    from phishguard.ml import bootstrap_model
    from phishguard.services import CheckService
    from tests.conftest import build_settings

    settings = build_settings(tmp_path / "lock")
    db = Database.from_path(settings.db_path)
    db.create_schema()
    model = bootstrap_model(db, settings)
    service = CheckService(settings, db, model)
    assert service._list_lock is not None
    with db.session() as session:
        service.add_list_entry(session, kind="allow", domain="parent.example", note="", actor="test")
    with db.session() as session:
        with pytest.raises(ApiError) as excinfo:
            service.add_list_entry(session, kind="block", domain="sub.parent.example", note="", actor="test")
        assert excinfo.value.code == "list_conflict"
        assert session.scalars(select(ListEntry)).all() == session.scalars(
            select(ListEntry).where(ListEntry.kind == "allow")
        ).all()
    db.dispose()


def test_second_writer_waits_for_the_list_lock(tmp_path: Path) -> None:
    import threading
    import time

    from phishguard.db import Database, ListEntry
    from phishguard.ml import bootstrap_model
    from phishguard.services import CheckService
    from tests.conftest import build_settings

    settings = build_settings(tmp_path / "lock-thread")
    db = Database.from_path(settings.db_path)
    db.create_schema()
    service = CheckService(settings, db, bootstrap_model(db, settings))
    finished = threading.Event()
    outcome: list[object] = []

    def worker() -> None:
        with db.session() as session:
            outcome.append(
                service.add_list_entry(session, kind="allow", domain="thread.example", note="", actor="test")
            )
        finished.set()

    with service._list_lock:
        thread = threading.Thread(target=worker)
        thread.start()
        time.sleep(0.2)
        assert not finished.is_set()
    thread.join(timeout=5)
    assert finished.is_set()
    assert outcome and outcome[0]["domain"] == "thread.example"
    with db.session() as session:
        assert len(session.scalars(select(ListEntry)).all()) == 1
    db.dispose()


def test_list_api_crud_and_validation(client: TestClient, admin_headers, ext_headers) -> None:
    created = client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "allow", "domain": "https://Supplier.Example/invoice", "note": "Invoice portal"},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["kind"] == "allow"
    assert body["domain"] == "supplier.example"
    assert body["note"] == "Invoice portal"
    assert body["created_by"] == "admin"
    entry_id = body["id"]

    # Duplicate and conflict responses.
    bad_note = client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "allow", "domain": "note.example", "note": "bad\u0007bell"},
    )
    assert bad_note.status_code == 422
    assert bad_note.json()["error"]["code"] == "validation_error"

    duplicate = client.post(
        "/api/v1/admin/lists", headers=admin_headers, json={"kind": "allow", "domain": "supplier.example"}
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "already_listed"

    conflict = client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "block", "domain": "login.supplier.example"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "list_conflict"
    assert "supplier.example" in conflict.json()["error"]["message"]

    # A parent block entry also conflicts with an existing allow subdomain entry.
    sub_entry = client.post(
        "/api/v1/admin/lists", headers=admin_headers, json={"kind": "allow", "domain": "deep.portal.example"}
    )
    assert sub_entry.status_code == 201
    reverse_conflict = client.post(
        "/api/v1/admin/lists", headers=admin_headers, json={"kind": "block", "domain": "portal.example"}
    )
    assert reverse_conflict.status_code == 409
    assert reverse_conflict.json()["error"]["code"] == "list_conflict"

    invalid_kind = client.post(
        "/api/v1/admin/lists", headers=admin_headers, json={"kind": "deny", "domain": "example.com"}
    )
    assert invalid_kind.status_code == 422
    assert invalid_kind.json()["error"]["code"] == "validation_error"

    invalid_domain = client.post(
        "/api/v1/admin/lists", headers=admin_headers, json={"kind": "allow", "domain": "*.example.com"}
    )
    assert invalid_domain.status_code == 400
    assert invalid_domain.json()["error"]["code"] == "invalid_domain"

    forbidden = client.post(
        "/api/v1/admin/lists", headers=ext_headers, json={"kind": "allow", "domain": "supplier.example"}
    )
    assert forbidden.status_code == 403

    deleted_extra = client.delete(f"/api/v1/admin/lists/{sub_entry.json()['id']}", headers=admin_headers)
    assert deleted_extra.status_code == 204
    listed = client.get("/api/v1/admin/lists", headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert client.get("/api/v1/admin/lists?kind=block", headers=admin_headers).json()["total"] == 0
    assert (
        client.get("/api/v1/admin/lists?kind=allow", headers=admin_headers).json()["items"][0]["id"]
        == entry_id
    )

    deleted = client.delete(f"/api/v1/admin/lists/{entry_id}", headers=admin_headers)
    assert deleted.status_code == 204
    assert deleted.content == b""
    missing = client.delete(f"/api/v1/admin/lists/{entry_id}", headers=admin_headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "list_entry_not_found"

    session = client.app.state.db.session()
    with session as s:
        actions = [row.action for row in s.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()]
    assert "list.add" in actions
    assert "list.delete" in actions


def test_list_overrides_in_check_pipeline(client: TestClient, admin_headers, ext_headers) -> None:
    client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "allow", "domain": "supplier.example", "note": "Supplier portal"},
    )
    client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "block", "domain": "known-bad.example", "note": "Campaign"},
    )

    allowed = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "http://login.supplier.example/invoice/verify/account?token=abc"},
    )
    assert allowed.status_code == 200
    assert allowed.headers["x-cache"] == "BYPASS"
    body = allowed.json()
    assert body["verdict"] == "safe" and body["action"] == "allow"
    assert body["source"] == "allowlist"
    assert body["score"] == 0.0
    assert body["reasons"] == [
        {
            "code": "allowlist",
            "text": "supplier.example is on your organisation's allow list, so PhishGuard lets this link open.",
            "contribution": 0.0,
        }
    ]
    assert body["cached"] is False

    blocked = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "http://login.deep.known-bad.example/portal"}
    )
    assert blocked.status_code == 200
    assert blocked.headers["x-cache"] == "BYPASS"
    body = blocked.json()
    assert body["verdict"] == "phishing" and body["action"] == "block"
    assert body["source"] == "blocklist"
    assert body["score"] == 1.0
    assert body["reasons"][0]["code"] == "blocklist"
    assert "known-bad.example" in body["reasons"][0]["text"]
    assert len(body["reasons"]) >= 2
    assert body["reasons"][1]["code"] == "blocklist_context"
    assert "Campaign" in body["reasons"][1]["text"]

    # Model scores are not applied to list decisions.
    history = client.get("/api/v1/admin/verdicts", headers=admin_headers).json()
    assert history["total"] == 2
    sources = {item["source"] for item in history["items"]}
    assert sources == {"allowlist", "blocklist"}


def test_allow_list_wins_if_both_lists_contain_the_domain(
    client: TestClient, admin_headers, ext_headers
) -> None:
    # Bypass the service conflict guard to simulate manually seeded or legacy data.
    with client.app.state.db.session() as session:
        session.add(ListEntry(kind="allow", domain="both.example", note="", created_by="test"))
        session.add(ListEntry(kind="block", domain="both.example", note="", created_by="test"))
    response = client.post("/api/v1/check", headers=ext_headers, json={"url": "https://both.example/login"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "safe"
    assert body["action"] == "allow"
    assert body["source"] == "allowlist"


def test_list_entries_do_not_cover_lookalike_or_userinfo_hosts(
    client: TestClient, admin_headers, ext_headers
) -> None:
    with client.app.state.db.session() as session:
        session.add(ListEntry(kind="allow", domain="supplier.example", note="", created_by="test"))
        session.add(ListEntry(kind="block", domain="known-phish.example", note="", created_by="test"))

    not_allowed = (
        "https://supplier.example@evil.example/",
        "https://supplier.example.evil.example/",
        "https://notsupplier.example/",
    )
    for url in not_allowed:
        body = client.post("/api/v1/check", headers=ext_headers, json={"url": url}).json()
        assert body["source"] != "allowlist", url

    not_blocked = (
        "https://known-phish.example@evil.example/",
        "https://known-phish.example.evil.example/",
    )
    for url in not_blocked:
        body = client.post("/api/v1/check", headers=ext_headers, json={"url": url}).json()
        assert body["source"] != "blocklist", url

    covered = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://sub.supplier.example/login"}
    ).json()
    assert covered["source"] == "allowlist"
    assert covered["verdict"] == "safe"


def test_allow_report_domain_refuses_a_safe_verdict(client: TestClient, ext_headers) -> None:
    from phishguard.db import Report
    from phishguard.errors import ApiError
    from phishguard.services import CheckService

    safe = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://www.example.com/"}
    ).json()
    with client.app.state.db.session() as session:
        report = Report(verdict_id=int(safe["verdict_id"]), note="old", status="open")
        session.add(report)
        session.flush()
        report_id = report.id
        service: CheckService = client.app.state.service
        with pytest.raises(ApiError) as excinfo:
            service.allow_report_domain(session, report_id, actor="admin")
        assert excinfo.value.code == "report_not_applicable"


def test_adding_allow_entry_for_reported_domain(client: TestClient, admin_headers, ext_headers) -> None:
    check = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "http://paypal-secure-login.example/verify/account"},
    ).json()
    assert check["verdict"] == "phishing"
    report = client.post(
        "/api/v1/reports",
        headers=ext_headers,
        json={"verdict_id": check["verdict_id"], "note": "Supplier portal"},
    )
    assert report.status_code == 201
    report_id = report.json()["id"]

    with client.app.state.db.session() as session:
        from phishguard.services import CheckService

        service: CheckService = client.app.state.service
        result = service.allow_report_domain(session, report_id, actor="admin")
    domain = result["domain"]
    assert domain == "paypal-secure-login.example"
    assert result["already_allowed"] is False
    assert result["report"]["status"] == "reviewed"
    assert result["created_entry"]["kind"] == "allow"

    again = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "http://paypal-secure-login.example/verify/account"},
    ).json()
    assert again["verdict"] == "safe"
    assert again["source"] == "allowlist"
