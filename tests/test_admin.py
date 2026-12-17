from __future__ import annotations

import csv
import io
import json
import re
import zipfile

from fastapi.testclient import TestClient
from markupsafe import escape as html_escape

from phishguard.app import create_app
from phishguard.db import Report
from phishguard.ml import register_model_version
from tests.conftest import ADMIN_KEY, EXTENSION_KEY, build_settings, copy_model_as

RISKY_URL = "http://paypal-secure-login.example/verify/account"


def csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "page should contain a CSRF token field"
    return match.group(1)


def login(client: TestClient, key: str = ADMIN_KEY) -> object:
    page = client.get("/admin/login")
    assert page.status_code == 200
    return client.post(
        "/admin/login",
        data={"csrf_token": csrf_token(page.text), "key": key},
        follow_redirects=False,
    )


def test_root_redirects_to_console(client: TestClient) -> None:
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/admin"


def test_protected_pages_redirect_to_login(client: TestClient) -> None:
    for path in (
        "/admin",
        "/admin/verdicts",
        "/admin/domains",
        "/admin/lists",
        "/admin/reports",
        "/admin/model",
        "/admin/audit",
        "/admin/extension.zip",
    ):
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 303, path
        assert response.headers["location"] == "/admin/login"


def test_login_rejects_bad_csrf_and_wrong_key(client: TestClient) -> None:
    page = client.get("/admin/login")
    assert "Admin console" in page.text
    assert "pg_session" in client.cookies

    no_csrf = client.post("/admin/login", data={"key": ADMIN_KEY}, follow_redirects=False)
    assert no_csrf.status_code == 403
    assert "expired" in no_csrf.text.lower()

    wrong_token = client.post(
        "/admin/login", data={"csrf_token": "wrong", "key": ADMIN_KEY}, follow_redirects=False
    )
    assert wrong_token.status_code == 403

    # A fresh login page gets a fresh token; then try the wrong key.
    page = client.get("/admin/login")
    wrong_key = client.post(
        "/admin/login",
        data={"csrf_token": csrf_token(page.text), "key": "not-the-key"},
        follow_redirects=False,
    )
    assert wrong_key.status_code == 401
    assert "not recognised" in wrong_key.text
    assert client.get("/admin", follow_redirects=False).status_code == 303

    # Empty key is rejected the same way.
    page = client.get("/admin/login")
    empty = client.post(
        "/admin/login", data={"csrf_token": csrf_token(page.text), "key": ""}, follow_redirects=False
    )
    assert empty.status_code == 401


def test_login_sets_hardened_session_cookie_and_logout(client: TestClient) -> None:
    response = login(client)
    assert response.status_code == 303
    assert response.headers["location"] == "/admin"
    cookie_header = response.headers.get("set-cookie", "").lower()
    assert "pg_session=" in cookie_header
    assert "httponly" in cookie_header
    assert "samesite=lax" in cookie_header
    assert "secure" not in cookie_header  # PHISHGUARD_COOKIE_SECURE is off in tests

    dashboard = client.get("/admin")
    assert dashboard.status_code == 200
    assert "Link checks at a glance" in dashboard.text
    assert "Sign out" in dashboard.text
    csp = dashboard.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp

    # Login page redirects to the dashboard once signed in.
    already = client.get("/admin/login", follow_redirects=False)
    assert already.status_code == 303
    assert already.headers["location"] == "/admin"

    token = csrf_token(dashboard.text)
    # Logout requires the CSRF token.
    rejected = client.post("/admin/logout", data={"csrf_token": "bad"}, follow_redirects=False)
    assert rejected.status_code == 403
    assert "Security check failed" in rejected.text

    logged_out = client.post("/admin/logout", data={"csrf_token": token}, follow_redirects=False)
    assert logged_out.status_code == 303
    assert logged_out.headers["location"] == "/admin/login"
    after = client.get("/admin", follow_redirects=False)
    assert after.status_code == 303

    page = client.get("/admin/login")
    assert "You have been signed out." in page.text


def test_empty_database_pages_render_without_errors(client: TestClient) -> None:
    assert login(client).status_code == 303
    checks = {
        "/admin": "Link checks at a glance",
        "/admin/verdicts": "No verdicts match these filters.",
        "/admin/domains": "No flagged domains yet.",
        "/admin/lists": "The allow list is empty",
        "/admin/reports": "No reports",
        "/admin/model": "Active model",
        "/admin/audit": "Registered the bundled model",
    }
    for path, expected in checks.items():
        response = client.get(path)
        assert response.status_code == 200, path
        assert expected in response.text, path
        assert "Traceback" not in response.text


def test_audit_page_shows_newest_two_hundred_entries(client: TestClient) -> None:
    from phishguard.db import AuditLog

    with client.app.state.db.session() as session:
        for index in range(210):
            session.add(
                AuditLog(
                    actor="test",
                    action="list.add",
                    target=f"entry-{index}.example",
                    detail_json="{}",
                )
            )
        session.commit()
    assert login(client).status_code == 303
    page = client.get("/admin/audit").text
    assert "newest 200 entries" in page
    assert "entry-209.example" in page
    assert "entry-0.example" not in page


def test_dashboard_explains_when_no_model_is_loaded(client: TestClient) -> None:
    service = client.app.state.service
    previous = service.model
    assert previous is not None
    try:
        service.model = None
        assert login(client).status_code == 303
        page = client.get("/admin")
        assert page.status_code == 200
        assert "No active model is loaded" in page.text
    finally:
        service.model = previous


def test_audit_page_shows_human_label_for_threshold_refresh(client: TestClient, settings) -> None:
    from sqlalchemy import select

    from phishguard.db import ModelVersion
    from phishguard.ml import bootstrap_model

    with client.app.state.db.session() as session:
        row = session.scalars(select(ModelVersion)).one()
        row.threshold_suspicious = 0.2
        row.threshold_phishing = 0.62
    bootstrap_model(client.app.state.db, settings)

    assert login(client).status_code == 303
    page = client.get("/admin/audit")
    assert page.status_code == 200
    assert "Refreshed stored model thresholds from the bundled artifact" in page.text


def test_dashboard_counts_filters_and_verdict_detail(client: TestClient) -> None:
    client.post("/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": RISKY_URL})
    client.post(
        "/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": "https://www.example.com/"}
    )
    client.post(
        "/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": "http://192.168.1.10/login"}
    )

    assert login(client).status_code == 303
    dashboard = client.get("/admin").text
    assert "Total checks" in dashboard
    assert "Service 1.0.0, up " in dashboard
    assert 'href="/admin/verdicts?verdict=phishing"' in dashboard
    assert 'href="/admin/reports?status=open"' in dashboard
    assert "paypal-secure-login.example" in dashboard
    assert "192.168.1.10" in dashboard

    listing = client.get("/admin/verdicts")
    assert listing.status_code == 200
    assert "3 verdicts found" in listing.text
    assert "paypal-secure-login.example" in listing.text

    filtered = client.get("/admin/verdicts?verdict=phishing")
    assert filtered.status_code == 200
    assert "2 verdicts found" in filtered.text
    assert "www.example.com" not in filtered.text
    assert "192.168.1.10" in filtered.text

    searched = client.get("/admin/verdicts?q=paypal-secure")
    assert "1 verdict found" in searched.text
    assert "paypal-secure-login.example" in searched.text

    literal_percent = client.get("/admin/verdicts?q=%25")
    assert literal_percent.status_code == 200
    assert "0 verdicts found" in literal_percent.text
    literal_underscore = client.get("/admin/verdicts?q=www_example")
    assert literal_underscore.status_code == 200
    assert "0 verdicts found" in literal_underscore.text

    no_match = client.get("/admin/verdicts?q=zzz-not-present")
    assert "No verdicts match these filters." in no_match.text

    # Unknown filter and odd pagination values fall back safely.
    assert client.get("/admin/verdicts?verdict=bogus&page=-4").status_code == 200
    assert client.get("/admin/verdicts?page=999").status_code == 200

    # Open a detail page: reasons and stored features are rendered.
    item = client.get("/api/v1/admin/verdicts?q=paypal-secure", headers={"X-API-Key": ADMIN_KEY}).json()[
        "items"
    ][0]
    vid = item["verdict_id"]
    detail = client.get(f"/admin/verdicts/{vid}")
    assert detail.status_code == 200
    assert "Why this verdict" in detail.text
    assert "Stored model features" in detail.text
    assert "url_length" in detail.text
    assert "False-positive report" in detail.text

    missing = client.get("/admin/verdicts/9999")
    assert missing.status_code == 404
    assert "Verdict not found" in missing.text

    domains = client.get("/admin/domains")
    assert domains.status_code == 200
    assert "paypal-secure-login.example" in domains.text
    assert "192.168.1.10" in domains.text
    assert "IP host, cannot list" in domains.text

    # The list-status columns still show counts and booleans without overwriting each other.
    client.post(
        "/api/v1/admin/lists",
        headers={"X-API-Key": ADMIN_KEY},
        json={"kind": "allow", "domain": "paypal-secure-login.example"},
    )
    domains = client.get("/admin/domains").text
    assert "allow-listed" in domains


def test_list_add_conflict_and_delete_through_console(client: TestClient) -> None:
    assert login(client).status_code == 303
    page = client.get("/admin/lists")
    token = csrf_token(page.text)

    # Missing CSRF token is rejected.
    no_token = client.post(
        "/admin/lists", data={"kind": "allow", "domain": "supplier.example"}, follow_redirects=False
    )
    assert no_token.status_code == 403
    assert "Security check failed" in no_token.text

    added = client.post(
        "/admin/lists",
        data={
            "csrf_token": token,
            "kind": "allow",
            "domain": "https://Supplier.Example/invoice",
            "note": "Invoice portal",
            "next": "/admin/lists",
        },
        follow_redirects=True,
    )
    assert added.status_code == 200
    assert "supplier.example was added to the allow list." in added.text
    assert "Invoice portal" in added.text
    # Flash messages are shown once.
    assert "was added to the allow list" not in client.get("/admin/lists").text

    # Conflicting block entry shows a flash error and is not created.
    token = csrf_token(client.get("/admin/lists").text)
    conflict = client.post(
        "/admin/lists",
        data={
            "csrf_token": token,
            "kind": "block",
            "domain": "login.supplier.example",
            "note": "",
            "next": "/admin/lists",
        },
        follow_redirects=True,
    )
    assert conflict.status_code == 200
    assert "overlaps the allow list entry" in conflict.text
    entries = client.get("/api/v1/admin/lists", headers={"X-API-Key": ADMIN_KEY}).json()["items"]
    assert len(entries) == 1

    invalid = client.post(
        "/admin/lists",
        data={
            "csrf_token": token,
            "kind": "block",
            "domain": "*.example.com",
            "note": "",
            "next": "/admin/lists",
        },
        follow_redirects=True,
    )
    assert invalid.status_code == 200
    assert "Wildcards are not supported" in invalid.text

    # Unsafe "next" values are ignored.
    token = csrf_token(client.get("/admin/lists").text)
    redirected = client.post(
        "/admin/lists",
        data={
            "csrf_token": token,
            "kind": "block",
            "domain": "known-bad.example",
            "note": "",
            "next": "https://evil.example/",
        },
        follow_redirects=False,
    )
    assert redirected.status_code == 303
    assert redirected.headers["location"] == "/admin/lists"

    entry_id = entries[0]["id"]
    entry_domain = entries[0]["domain"]
    token = csrf_token(client.get("/admin/lists").text)
    removed = client.post(
        f"/admin/lists/{entry_id}/delete",
        data={"csrf_token": token, "next": "/admin/lists"},
        follow_redirects=True,
    )
    assert removed.status_code == 200
    assert "The list entry was removed." in removed.text
    # Deleting a missing entry shows an error flash instead of a crash.
    token = csrf_token(client.get("/admin/lists").text)
    gone = client.post(
        f"/admin/lists/{entry_id}/delete",
        data={"csrf_token": token, "next": "/admin/lists"},
        follow_redirects=True,
    )
    assert gone.status_code == 200
    assert "was not found" in gone.text

    audit = client.get("/admin/audit")
    assert "Added a list entry" in audit.text
    assert "Removed a list entry" in audit.text
    assert entry_domain in audit.text


def test_report_review_actions(client: TestClient) -> None:
    ext = {"X-API-Key": EXTENSION_KEY}
    admin = {"X-API-Key": ADMIN_KEY}
    first = client.post("/api/v1/check", headers=ext, json={"url": RISKY_URL}).json()
    second = client.post(
        "/api/v1/check", headers=ext, json={"url": "http://microsoft-account-update.example/signin/confirm"}
    ).json()
    report1 = client.post(
        "/api/v1/reports", headers=ext, json={"verdict_id": first["verdict_id"], "note": "Supplier portal"}
    ).json()
    report2 = client.post(
        "/api/v1/reports", headers=ext, json={"verdict_id": second["verdict_id"], "note": "IT sign-in page"}
    ).json()

    assert login(client).status_code == 303
    page = client.get("/admin/reports")
    assert page.status_code == 200
    assert "Supplier portal" in page.text
    assert "IT sign-in page" in page.text
    assert "<img src=x" not in page.text
    assert "Open" in page.text

    token = csrf_token(page.text)
    # Dismiss the second report.
    dismissed = client.post(
        f"/admin/reports/{report2['id']}/status",
        data={"csrf_token": token, "status": "dismissed", "next": "/admin/reports"},
        follow_redirects=True,
    )
    assert dismissed.status_code == 200
    assert f"Report #{report2['id']} was marked dismissed." in dismissed.text
    dismissed_filter = client.get("/admin/reports?status=dismissed")
    assert "IT sign-in page" in dismissed_filter.text
    assert "Supplier portal" not in dismissed_filter.text

    # Unknown status shows an error flash.
    token = csrf_token(client.get("/admin/reports").text)
    bad = client.post(
        f"/admin/reports/{report1['id']}/status",
        data={"csrf_token": token, "status": "banana", "next": "/admin/reports"},
        follow_redirects=True,
    )
    assert "Unknown report status." in bad.text

    # Allow the first report's domain: allow entry is added and the report becomes reviewed.
    token = csrf_token(client.get("/admin/reports").text)
    allowed = client.post(
        f"/admin/reports/{report1['id']}/allow", data={"csrf_token": token}, follow_redirects=True
    )
    assert allowed.status_code == 200
    assert "was added to the allow list and report" in allowed.text
    reviewed = client.get("/admin/reports?status=reviewed").text
    assert "Supplier portal" in reviewed
    entries = client.get("/api/v1/admin/lists?kind=allow", headers=admin).json()["items"]
    assert [entry["domain"] for entry in entries] == ["paypal-secure-login.example"]
    assert "false-positive report" in entries[0]["note"].lower()

    # Check now returns the allow-list override.
    overridden = client.post("/api/v1/check", headers=ext, json={"url": RISKY_URL}).json()
    assert overridden["verdict"] == "safe" and overridden["source"] == "allowlist"

    # A reviewed report can be reopened.
    token = csrf_token(client.get("/admin/reports").text)
    reopened = client.post(
        f"/admin/reports/{report1['id']}/status",
        data={"csrf_token": token, "status": "open", "next": "/admin/reports"},
        follow_redirects=True,
    )
    assert f"Report #{report1['id']} was marked open." in reopened.text

    # Allow action on a missing report flashes an error.
    token = csrf_token(client.get("/admin/reports").text)
    missing = client.post("/admin/reports/9999/allow", data={"csrf_token": token}, follow_redirects=True)
    assert missing.status_code == 200
    assert "was not found" in missing.text

    # Allowing a report whose domain is block-listed flashes the conflict message.
    client.post(
        "/api/v1/admin/lists",
        headers=admin,
        json={"kind": "block", "domain": "blocked-portal.example"},
    )
    blocked_check = client.post(
        "/api/v1/check", headers=ext, json={"url": "http://blocked-portal.example/login"}
    ).json()
    assert blocked_check["source"] == "blocklist"
    blocked_report = client.post(
        "/api/v1/reports",
        headers=ext,
        json={"verdict_id": blocked_check["verdict_id"], "note": "supplier portal"},
    ).json()
    token = csrf_token(client.get("/admin/reports").text)
    conflict = client.post(
        f"/admin/reports/{blocked_report['id']}/allow",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert conflict.status_code == 200
    assert "the block list entry" in conflict.text
    assert "Remove that block entry first" in conflict.text


def test_model_page_survives_malformed_metadata(client: TestClient) -> None:
    from sqlalchemy import select

    from phishguard.db import ModelVersion

    with client.app.state.db.session() as session:
        row = session.scalars(select(ModelVersion).where(ModelVersion.version == "v1")).one()
        row.metadata_json = "[]"
        row.metrics_json = "[]"
        session.flush()
    assert login(client).status_code == 303
    page = client.get("/admin/model")
    assert page.status_code == 200
    assert "Active model" in page.text


def test_model_page_renders_candidate_with_partial_metrics(client: TestClient, settings) -> None:
    version = "v-partial-metrics"
    copy_model_as(settings, version)
    with client.app.state.db.session() as session:
        register_model_version(
            session,
            settings,
            version=version,
            artifact_path=settings.model_dir / "candidates" / f"{version}.joblib",
            metadata={"version": version, "metrics": {"test": {"f1": 0.91}}},
            status="candidate",
            notes="partial metrics",
            created_by="test",
        )
    assert login(client).status_code == 303
    page = client.get("/admin/model")
    assert page.status_code == 200
    assert version in page.text
    assert "0.9100" in page.text


def test_model_page_candidate_activation_and_rejection(client: TestClient, settings) -> None:
    version = "v2-admin-test"
    copy_model_as(settings, version)
    with client.app.state.db.session() as session:
        register_model_version(
            session,
            settings,
            version=version,
            artifact_path=settings.model_dir / "candidates" / f"{version}.joblib",
            metadata={
                "version": version,
                "threshold_suspicious": 0.14,
                "threshold_phishing": 0.64,
                "metrics": {"test": {"precision": 0.95, "recall": 0.94, "f1": 0.945, "roc_auc": 0.98}},
                "dataset": {"counts": {"rows_submitted": 100}},
            },
            status="candidate",
            notes="Admin page test candidate",
            created_by="test",
        )

    assert login(client).status_code == 303
    page = client.get("/admin/model")
    assert page.status_code == 200
    assert "Active model" in page.text
    assert "v1" in page.text
    assert version in page.text
    assert "0.9450" in page.text
    assert "F1 change vs active" in page.text
    assert "289520" in page.text  # training split from the bundled metadata
    assert "feature_importance" not in page.text  # raw metadata is not dumped
    assert "Top feature importance" in page.text
    assert "Permutation importance" in page.text

    # Missing CSRF token blocks activation.
    rejected_csrf = client.post(
        f"/admin/model/{version}/activate", data={"csrf_token": "bad"}, follow_redirects=False
    )
    assert rejected_csrf.status_code == 403

    token = csrf_token(page.text)
    activated = client.post(
        f"/admin/model/{version}/activate", data={"csrf_token": token}, follow_redirects=True
    )
    assert activated.status_code == 200
    assert "is now the active model" in activated.text
    check = client.post("/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": RISKY_URL}).json()
    assert check["model_version"] == version

    # Register a second candidate and reject it from the console.
    other = "v3-rejected"
    copy_model_as(settings, other)
    with client.app.state.db.session() as session:
        register_model_version(
            session,
            settings,
            version=other,
            artifact_path=settings.model_dir / "candidates" / f"{other}.joblib",
            metadata={
                "version": other,
                "threshold_suspicious": 0.14,
                "threshold_phishing": 0.64,
                "metrics": {},
            },
            status="candidate",
            notes="Will be rejected",
            created_by="test",
        )
    page = client.get("/admin/model")
    assert other in page.text
    token = csrf_token(page.text)
    rejected = client.post(f"/admin/model/{other}/reject", data={"csrf_token": token}, follow_redirects=True)
    assert rejected.status_code == 200
    assert f"{other} was rejected" in rejected.text
    models = client.get("/api/v1/admin/models", headers={"X-API-Key": ADMIN_KEY}).json()
    statuses = {item["version"]: item["status"] for item in models["versions"]}
    assert statuses[other] == "rejected"
    assert models["active"]["version"] == version

    # Invalid version names and unknown versions produce error flashes, not crashes.
    token = csrf_token(client.get("/admin/model").text)
    unknown = client.post(
        "/admin/model/v-does-not-exist/activate", data={"csrf_token": token}, follow_redirects=True
    )
    assert unknown.status_code == 200
    assert "Could not activate" in unknown.text
    token = csrf_token(client.get("/admin/model").text)
    bad_name = client.post(
        "/admin/model/bad%20name/activate", data={"csrf_token": token}, follow_redirects=True
    )
    assert bad_name.status_code == 200
    assert "Unknown model version" in bad_name.text


def test_model_page_can_roll_back_to_archived_version(client: TestClient, settings) -> None:
    version = "v2-rollback-admin"
    copy_model_as(settings, version)
    with client.app.state.db.session() as session:
        register_model_version(
            session,
            settings,
            version=version,
            artifact_path=settings.model_dir / "candidates" / f"{version}.joblib",
            metadata={
                "version": version,
                "threshold_suspicious": 0.2,
                "threshold_phishing": 0.6,
                "metrics": {},
            },
            status="candidate",
            notes="Rollback test candidate",
            created_by="test",
        )

    assert login(client).status_code == 303
    token = csrf_token(client.get("/admin/model").text)
    assert (
        client.post(
            f"/admin/model/{version}/activate", data={"csrf_token": token}, follow_redirects=True
        ).status_code
        == 200
    )

    page = client.get("/admin/model")
    assert "Roll back to v1" in page.text
    token = csrf_token(page.text)
    rolled_back = client.post("/admin/model/v1/activate", data={"csrf_token": token}, follow_redirects=True)
    assert rolled_back.status_code == 200
    assert "v1 is now the active model" in rolled_back.text
    models = client.get("/api/v1/admin/models", headers={"X-API-Key": ADMIN_KEY}).json()
    assert models["active"]["version"] == "v1"
    statuses = {item["version"]: item["status"] for item in models["versions"]}
    assert statuses[version] == "archived"


def test_extension_zip_download(client: TestClient) -> None:
    assert client.get("/admin/extension.zip", follow_redirects=False).status_code == 303
    assert login(client).status_code == 303
    response = client.get("/admin/extension.zip")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert "attachment" in response.headers["content-disposition"]
    assert "phishguard-extension-1.0.0.zip" in response.headers["content-disposition"]

    archive = zipfile.ZipFile(io.BytesIO(response.content))
    names = set(archive.namelist())
    for required in (
        "phishguard-extension/manifest.json",
        "phishguard-extension/background.js",
        "phishguard-extension/content.js",
        "phishguard-extension/content.css",
        "phishguard-extension/popup.html",
        "phishguard-extension/popup.js",
        "phishguard-extension/warning.html",
        "phishguard-extension/warning.js",
        "phishguard-extension/options.html",
        "phishguard-extension/options.js",
        "phishguard-extension/extension.css",
        "phishguard-extension/icons/icon16.png",
        "phishguard-extension/icons/icon32.png",
        "phishguard-extension/icons/icon48.png",
        "phishguard-extension/icons/icon128.png",
    ):
        assert required in names, required
    manifest = json.loads(archive.read("phishguard-extension/manifest.json"))
    assert manifest["manifest_version"] == 3
    assert manifest["name"] == "PhishGuard"
    assert manifest["version"] == "1.0.0"
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["action"]["default_popup"] == "popup.html"
    assert manifest["options_page"] == "options.html"
    assert manifest["icons"]["128"] == "icons/icon128.png"
    assert any("http://*/*" in script["matches"] for script in manifest["content_scripts"])
    for icon in ("icon16.png", "icon32.png", "icon48.png", "icon128.png"):
        assert archive.read(f"phishguard-extension/icons/{icon}")[:8] == b"\x89PNG\r\n\x1a\n"
    # The archive must not contain source maps, caches or secret values.
    assert not any("__pycache__" in name or ".env" in name for name in names)
    assert EXTENSION_KEY.encode() not in response.content


def test_extension_zip_rebuilds_from_configured_directory(tmp_path) -> None:
    from tests.conftest import build_settings

    custom = tmp_path / "custom-extension"
    custom.mkdir()
    (custom / "manifest.json").write_text(
        json.dumps({"manifest_version": 3, "name": "PhishGuard", "version": "9.9.9"}),
        encoding="utf-8",
    )
    (custom / "extra.txt").write_text("added after the initial build", encoding="utf-8")
    settings = build_settings(tmp_path, extension_dir=custom)
    with TestClient(create_app(settings)) as client:
        assert login(client).status_code == 303
        response = client.get("/admin/extension.zip")
    assert response.status_code == 200
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    manifest = json.loads(archive.read("phishguard-extension/manifest.json"))
    assert manifest["version"] == "9.9.9"
    assert archive.read("phishguard-extension/extra.txt") == b"added after the initial build"


def test_console_zip_contains_the_repository_extension_files(client: TestClient) -> None:
    from pathlib import Path

    ext_dir = Path(__file__).resolve().parents[1] / "extension"
    assert login(client).status_code == 303
    response = client.get("/admin/extension.zip")
    assert response.status_code == 200
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    names = set(archive.namelist())
    for path in ext_dir.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ext_dir).as_posix()
        entry = f"phishguard-extension/{relative}"
        assert entry in names, entry
        assert archive.read(entry) == path.read_bytes(), relative
    assert archive.read("phishguard-extension/manifest.json") == (ext_dir / "manifest.json").read_bytes()


def test_audit_page_escapes_html_in_detail_values(client: TestClient) -> None:
    from phishguard.db import AuditLog

    with client.app.state.db.session() as session:
        session.add(
            AuditLog(
                actor="test",
                action="list.add",
                target="sample.example",
                detail_json=json.dumps({"note": "<img src=x onerror=alert(9)>"}),
            )
        )
        session.commit()
    assert login(client).status_code == 303
    page = client.get("/admin/audit").text
    assert "&lt;img src=x onerror=alert(9)&gt;" in page
    assert "<img src=x onerror=alert(9)>" not in page


def test_audit_page_handles_unknown_action_and_malformed_detail(client: TestClient) -> None:
    from phishguard.db import AuditLog

    with client.app.state.db.session() as session:
        session.add(
            AuditLog(
                actor="test",
                action="custom.unlisted",
                target="sample.example",
                detail_json="[1, 2, 3]",
            )
        )
        session.commit()
    assert login(client).status_code == 303
    page = client.get("/admin/audit")
    assert page.status_code == 200
    assert "custom.unlisted" in page.text
    assert "sample.example" in page.text


def test_report_action_preserves_status_filter(client: TestClient, ext_headers: dict[str, str]) -> None:
    check = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": RISKY_URL}
    ).json()
    report = client.post(
        "/api/v1/reports",
        headers=ext_headers,
        json={"verdict_id": check["verdict_id"], "note": "filter test"},
    ).json()
    assert login(client).status_code == 303
    page = client.get("/admin/reports?status=open").text
    assert 'name="next" value="/admin/reports?status=open"' in page
    token = csrf_token(page)
    dismissed = client.post(
        f"/admin/reports/{report['id']}/status",
        data={"csrf_token": token, "status": "dismissed", "next": "/admin/reports?status=open"},
        follow_redirects=False,
    )
    assert dismissed.status_code == 303
    assert dismissed.headers["location"] == "/admin/reports?status=open"


def test_verdicts_period_filter_boundaries(
    client: TestClient, ext_headers: dict[str, str]
) -> None:
    from datetime import UTC, datetime, timedelta

    from phishguard.db import Verdict

    now = datetime.now(UTC).replace(tzinfo=None)
    with client.app.state.db.session() as session:
        for label, age in (("recent", timedelta(days=3)), ("month", timedelta(days=20)), ("old", timedelta(days=45))):
            session.add(
                Verdict(
                    checked_at=now - age,
                    url=f"https://{label}.example/",
                    normalized_url=f"https://{label}.example/",
                    hostname=f"{label}.example",
                    domain=f"{label}.example",
                    verdict="safe",
                    action="allow",
                    score=0.01,
                    source="model",
                )
            )
        session.commit()
    assert login(client).status_code == 303
    week = client.get("/admin/verdicts?days=7").text
    assert "recent.example" in week and "month.example" not in week and "old.example" not in week
    month = client.get("/admin/verdicts?days=30").text
    assert "recent.example" in month and "month.example" in month and "old.example" not in month
    quarter = client.get("/admin/verdicts?days=90").text
    assert "recent.example" in quarter and "month.example" in quarter and "old.example" in quarter
    all_time = client.get("/admin/verdicts").text
    assert "recent.example" in all_time and "month.example" in all_time and "old.example" in all_time
    invalid = client.get("/admin/verdicts?days=123").text
    assert "recent.example" in invalid and "old.example" in invalid


def test_console_escapes_untrusted_values(client: TestClient) -> None:
    ext = {"X-API-Key": EXTENSION_KEY}
    admin = {"X-API-Key": ADMIN_KEY}
    payload = "https://www.example.com/<script>alert(1)</script>?q=<img/src=x/onerror=alert(2)>"
    check = client.post("/api/v1/check", headers=ext, json={"url": payload, "user_email": "x@client.example"})
    assert check.status_code == 200
    video = check.json()["verdict_id"]
    report = client.post(
        "/api/v1/reports",
        headers=ext,
        json={"verdict_id": video, "note": "<img src=x onerror=alert(3)> supplier portal"},
    )
    assert report.status_code == 201
    client.post(
        "/api/v1/admin/lists",
        headers=admin,
        json={"kind": "block", "domain": "xss.example", "note": "<b>bold</b><script>alert(4)</script>"},
    )

    assert login(client).status_code == 303
    for path in (
        "/admin/verdicts",
        f"/admin/verdicts/{video}",
        "/admin/domains",
        "/admin/lists",
        "/admin/reports",
        "/admin/audit",
    ):
        response = client.get(path)
        assert response.status_code == 200, path
        assert "<script>alert(" not in response.text, path
        assert "<img src=x onerror=" not in response.text, path
    listing = client.get("/admin/verdicts").text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in listing
    reports = client.get("/admin/reports").text
    assert "&lt;img src=x onerror=alert(3)&gt;" in reports
    lists = client.get("/admin/lists").text
    assert "&lt;b&gt;bold&lt;/b&gt;" in lists


def test_login_rate_limit(tmp_path) -> None:
    settings = build_settings(tmp_path, login_rate_limit=3, db_path=tmp_path / "login.db")
    with TestClient(create_app(settings)) as client:
        for _ in range(3):
            page = client.get("/admin/login")
            response = client.post(
                "/admin/login",
                data={"csrf_token": csrf_token(page.text), "key": "wrong"},
                follow_redirects=False,
            )
            assert response.status_code == 401
        page = client.get("/admin/login")
        limited = client.post(
            "/admin/login",
            data={"csrf_token": csrf_token(page.text), "key": "wrong"},
            follow_redirects=False,
        )
        assert limited.status_code == 429
        assert "Too many sign-in attempts" in limited.text
        assert int(limited.headers["Retry-After"]) >= 1
        # The real key is never locked out; a successful sign-in clears the bucket.
        page = client.get("/admin/login")
        signed_in = client.post(
            "/admin/login",
            data={"csrf_token": csrf_token(page.text), "key": ADMIN_KEY},
            follow_redirects=False,
        )
        assert signed_in.status_code == 303
        client.post(
            "/admin/logout",
            data={"csrf_token": csrf_token(client.get("/admin").text)},
            follow_redirects=False,
        )
        page = client.get("/admin/login")
        after_reset = client.post(
            "/admin/login",
            data={"csrf_token": csrf_token(page.text), "key": "wrong"},
            follow_redirects=False,
        )
        assert after_reset.status_code == 401


def test_console_pages_are_keyboard_and_screen_reader_friendly(client: TestClient, ext_headers: dict[str, str]) -> None:
    login(client)
    client.post("/api/v1/check", headers=ext_headers, json={"url": "https://www.example.com/accessibility"})
    for path in ("/admin", "/admin/verdicts", "/admin/domains", "/admin/lists", "/admin/reports", "/admin/model", "/admin/audit"):
        html = client.get(path).text
        assert 'class="skip-link"' in html, path
        assert 'aria-current="page"' in html, path
        for header in re.findall(r'<th\b[^>]*>', html):
            assert 'scope="col"' in header, (path, header)
        ids = set(re.findall(r'<(?:input|select|textarea)\b[^>]*\bid="([^"]+)"', html))
        labels = set(re.findall(r'<label\b[^>]*\bfor="([^"]+)"', html))
        assert not ids - labels, (path, ids - labels)


def test_console_stylesheet_keeps_focus_and_placeholder_contrast() -> None:
    from pathlib import Path

    css = (
        Path(__file__).resolve().parents[1] / "src" / "phishguard" / "static" / "admin.css"
    ).read_text(encoding="utf-8")
    assert "button:focus-visible" in css
    assert "textarea:focus-visible" in css
    assert ".tabs a:focus-visible" in css
    assert "input::placeholder { color: #64748b; }" in css
    assert ".topbar-actions .btn:first-child { display: none; }" not in css


def test_admin_errors_render_html_even_with_json_accept(client: TestClient) -> None:
    response = client.get("/admin/does-not-exist", headers={"Accept": "application/json"})
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("text/html")
    assert "does not exist" in response.text.lower()


def test_uptime_label_formats_seconds_minutes_hours_and_days() -> None:
    from phishguard.admin import _format_duration

    assert _format_duration(0) == "0 s"
    assert _format_duration(45.9) == "45 s"
    assert _format_duration(65) == "1 m"
    assert _format_duration(3_725) == "1 h 2 m"
    assert _format_duration(90_061) == "1 d 1 h"


def test_reports_page_handles_a_report_on_a_safe_verdict(client: TestClient) -> None:
    safe = client.post(
        "/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": "https://www.example.com/"}
    ).json()
    with client.app.state.db.session() as session:
        session.add(Report(verdict_id=int(safe["verdict_id"]), reporter_email="", note="Older report", status="open"))
        session.commit()

    assert login(client).status_code == 303
    page = client.get("/admin/reports").text
    assert "This verdict was allowed" in page
    assert "Why PhishGuard flagged it" not in page
    assert "and mark reviewed" not in page


def test_safe_next_rejects_normalised_external_redirects() -> None:
    from phishguard.admin import _safe_next

    for raw in (
        "/admin/..//evil.example",
        "/admin/\\evil.example",
        "//evil.example",
        "https://evil.example/admin",
        "/admin/\r\nSet-Cookie: x=y",
        "/admin\t@evil.example",
    ):
        assert _safe_next(raw, "/admin/lists") == "/admin/lists", raw
    assert _safe_next("/admin/reports?status=open", "/admin/lists") == "/admin/reports?status=open"


def test_verdicts_page_zero_total_shows_page_one(client: TestClient) -> None:
    assert login(client).status_code == 303
    page = client.get("/admin/verdicts?page=999").text
    assert "Page 999" not in page
    assert "Page 1 of 1" not in page
    assert "0 verdicts found." in page


def test_verdicts_csv_default_matches_all_time_view(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    from datetime import UTC, datetime, timedelta

    from phishguard.db import Verdict

    old = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=45)
    with client.app.state.db.session() as session:
        session.add(
            Verdict(
                checked_at=old,
                url="https://old.example/",
                normalized_url="https://old.example/",
                hostname="old.example",
                domain="old.example",
                verdict="safe",
                action="allow",
                score=0.01,
                source="model",
            )
        )
        session.commit()
    assert login(client).status_code == 303
    export = client.get("/admin/verdicts.csv")
    assert export.status_code == 200
    assert "https://old.example/" in export.text


def test_verdict_list_and_csv_show_reasons(client: TestClient, admin_headers: dict[str, str]) -> None:
    checked = client.post("/api/v1/check", headers={"X-API-Key": EXTENSION_KEY}, json={"url": RISKY_URL})
    assert checked.status_code == 200
    verdict_id = checked.json()["verdict_id"]
    detail = client.get(f"/api/v1/admin/verdicts/{verdict_id}", headers=admin_headers).json()
    reasons = detail["reasons"]
    assert len(reasons) >= 2

    listed = client.get("/api/v1/admin/verdicts", headers=admin_headers).json()["items"]
    row = next(item for item in listed if item["verdict_id"] == verdict_id)
    assert row["reasons"] == reasons
    assert row["reasons_count"] == len(reasons)

    assert login(client).status_code == 303
    page = client.get("/admin/verdicts").text
    assert '<th scope="col">Reasons</th>' in page
    for reason in reasons:
        assert str(html_escape(reason["text"])) in page

    export = client.get("/admin/verdicts.csv")
    assert export.status_code == 200
    reader = csv.DictReader(io.StringIO(export.text))
    assert reader.fieldnames is not None and reader.fieldnames[-1] == "reasons"
    csv_row = next(item for item in reader if item["id"] == str(verdict_id))
    assert csv_row["reasons"] == " | ".join(reason["text"] for reason in reasons)


def test_verdict_list_and_csv_tolerate_rows_without_usable_reasons(client: TestClient) -> None:
    from datetime import UTC, datetime

    from phishguard.db import Verdict

    now = datetime.now(UTC).replace(tzinfo=None)
    with client.app.state.db.session() as session:
        for index, raw in enumerate(("", "not json", '[1, {"code": "x"}]')):
            session.add(
                Verdict(
                    checked_at=now,
                    url=f"https://none-{index}.example/",
                    normalized_url=f"https://none-{index}.example/",
                    hostname=f"none-{index}.example",
                    domain=f"none-{index}.example",
                    verdict="safe",
                    action="allow",
                    score=0.01,
                    source="model",
                    reasons_json=raw,
                )
            )
        session.commit()
    assert login(client).status_code == 303
    page = client.get("/admin/verdicts")
    assert page.status_code == 200
    assert "None stored" in page.text
    export = client.get("/admin/verdicts.csv")
    assert export.status_code == 200
    rows = list(csv.DictReader(io.StringIO(export.text)))
    malformed = [item for item in rows if item["hostname"].startswith("none-")]
    assert len(malformed) == 3
    assert all(item["reasons"] == "" for item in malformed)


def test_reports_status_counts_are_not_capped_at_200(client: TestClient, admin_headers: dict[str, str]) -> None:
    from phishguard.db import Report, Verdict

    with client.app.state.db.session() as session:
        for index in range(205):
            verdict = Verdict(
                url=f"https://r{index}.example/",
                normalized_url=f"https://r{index}.example/",
                hostname=f"r{index}.example",
                domain=f"r{index}.example",
                verdict="suspicious",
                action="warn",
                score=0.4,
                source="model",
            )
            session.add(verdict)
            session.flush()
            session.add(Report(verdict_id=verdict.id, note="", status="open"))
        session.commit()
    assert login(client).status_code == 303
    page = client.get("/admin/reports").text
    assert 'Open <span class="count">205</span>' in page
