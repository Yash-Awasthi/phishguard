"""Tests for the enterprise features: bulk checks, exports, metrics, secrets and maintenance CLI."""

from __future__ import annotations

import dataclasses
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phishguard import cli
from phishguard.app import create_app
from phishguard.config import DEMO_ADMIN_KEY, DEMO_EXTENSION_KEY, DEMO_SESSION_SECRET, Settings
from phishguard.db import Database, Report, Verdict
from tests.conftest import ADMIN_KEY, EXTENSION_KEY, build_settings


def _admin_login(client: TestClient) -> None:
    page = client.get("/admin/login")
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert match
    response = client.post(
        "/admin/login",
        data={"csrf_token": match.group(1), "key": ADMIN_KEY},
        follow_redirects=False,
    )
    assert response.status_code == 303


def test_bulk_check_returns_per_url_results(client: TestClient, ext_headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/check/bulk",
        headers=ext_headers,
        json={
            "urls": [
                "https://www.example.com/",
                "https://paypal-secure-login.example/verify",
                "not-a-url",
            ]
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 3
    assert body["summary"]["errors"] == 1
    assert body["summary"]["safe"] + body["summary"]["suspicious"] + body["summary"]["phishing"] == 2
    assert body["results"][2]["error"]["code"] == "invalid_url"
    assert body["results"][0]["verdict_id"] > 0


def test_bulk_check_cache_hits_match_cached_flags(client: TestClient, ext_headers: dict[str, str]) -> None:
    urls = ["https://www.example.com/", "https://www.example.org/"]
    first = client.post("/api/v1/check/bulk", headers=ext_headers, json={"urls": urls})
    assert first.status_code == 200
    assert first.headers["x-cache-hits"] == "0"
    assert all(item["cached"] is False for item in first.json()["results"])

    second = client.post("/api/v1/check/bulk", headers=ext_headers, json={"urls": urls})
    assert second.status_code == 200
    results = second.json()["results"]
    cached_flags = sum(1 for item in results if item["cached"] is True)
    assert cached_flags == 2
    assert second.headers["x-cache-hits"] == str(cached_flags)
    assert [item["score"] for item in results] == [item["score"] for item in first.json()["results"]]


def test_bulk_check_rejects_empty_and_oversized_batches(
    client: TestClient, ext_headers: dict[str, str]
) -> None:
    empty = client.post("/api/v1/check/bulk", headers=ext_headers, json={"urls": []})
    assert empty.status_code == 422
    too_many = client.post(
        "/api/v1/check/bulk",
        headers=ext_headers,
        json={"urls": [f"https://example.com/{i}" for i in range(51)]},
    )
    assert too_many.status_code == 422


def test_bulk_check_charges_rate_limit_per_url(
    client: TestClient, settings: Settings, ext_headers: dict[str, str]
) -> None:
    # The fixture budget is 600 requests per minute; a 50-URL batch costs 50.
    for _ in range(13):
        response = client.post(
            "/api/v1/check/bulk",
            headers=ext_headers,
            json={"urls": [f"https://www.example.com/page-{_}"] * 50},
        )
    assert response.status_code == 429


def test_bulk_check_single_url_charges_one_unit(tmp_path: Path) -> None:
    settings = dataclasses.replace(
        build_settings(tmp_path), rate_limit_per_minute=1, rate_limit_window_seconds=60
    )
    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": EXTENSION_KEY}
        one = client.post(
            "/api/v1/check/bulk", headers=headers, json={"urls": ["https://www.example.com/"]}
        )
        assert one.status_code == 200
        second = client.post(
            "/api/v1/check/bulk", headers=headers, json={"urls": ["https://www.example.com/"]}
        )
        assert second.status_code == 429


def test_rejected_bulk_batch_does_not_consume_budget(tmp_path: Path) -> None:
    settings = dataclasses.replace(
        build_settings(tmp_path), rate_limit_per_minute=2, rate_limit_window_seconds=60
    )
    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": EXTENSION_KEY}
        rejected = client.post(
            "/api/v1/check/bulk",
            headers=headers,
            json={"urls": [f"https://www.example.com/{i}" for i in range(3)]},
        )
        assert rejected.status_code == 429
        single = client.post(
            "/api/v1/check", headers=headers, json={"url": "https://www.example.com/after"}
        )
        assert single.status_code == 200
        second = client.post(
            "/api/v1/check", headers=headers, json={"url": "https://www.example.com/again"}
        )
        assert second.status_code == 200


def test_json_log_fields_cannot_overwrite_core_keys() -> None:
    import json
    import logging

    from phishguard.obs import JsonFormatter

    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="phishguard.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello",
        args=(),
        exc_info=None,
    )
    record.fields = {"level": "EVIL", "message": "overwrite", "ts": "x", "event": "request"}
    payload = json.loads(formatter.format(record))
    assert payload["level"] == "INFO"
    assert payload["message"] == "hello"
    assert payload["ts"] != "x"
    assert payload["event"] == "request"


def test_metrics_requires_admin_key_and_reports_counters(client: TestClient, admin_headers: dict[str, str]) -> None:
    assert client.get("/metrics").status_code == 401
    client.post("/api/v1/check", headers={"X-API-Key": "test_extension_key"}, json={"url": "https://www.example.com/"})
    client.post("/api/v1/check", headers={"X-API-Key": "test_extension_key"}, json={"url": "https://www.example.com/"})
    response = client.get("/metrics", headers=admin_headers)
    assert response.status_code == 200
    text = response.text
    assert re.search(r"^phishguard_checks_total \d+$", text, re.M), text
    assert 'phishguard_model_info{version="v1"} 1' in text
    assert 'phishguard_app_info{version="1.0.0"} 1' in text
    assert 'phishguard_model_threshold{band="suspicious"} 0.22' in text
    assert 'phishguard_model_threshold{band="phishing"} 0.47' in text
    assert 'phishguard_checks_by_verdict_total{verdict="safe"}' in text
    assert 'phishguard_cache_requests_total{result="hit"} 1' in text
    assert 'phishguard_cache_requests_total{result="miss"} 1' in text
    assert 'phishguard_rate_limited_total{limiter="api"} 0' in text
    assert "phishguard_request_duration_seconds_count" in text
    assert 'phishguard_request_duration_seconds_bucket{route="api",le="+Inf"} ' in text


def test_metrics_counts_rate_limited_requests(tmp_path: Path) -> None:
    settings = dataclasses.replace(
        build_settings(tmp_path), rate_limit_per_minute=1, rate_limit_window_seconds=60
    )
    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": EXTENSION_KEY}
        assert client.post("/api/v1/check", headers=headers, json={"url": "https://www.example.com/"}).status_code == 200
        limited = client.post("/api/v1/check", headers=headers, json={"url": "https://www.example.com/2"})
        assert limited.status_code == 429
        text = client.get("/metrics", headers={"X-API-Key": ADMIN_KEY}).text
        assert 'phishguard_rate_limited_total{limiter="api"} 1' in text


def test_console_csv_export_respects_filters_and_requires_login(client: TestClient, ext_headers: dict[str, str]) -> None:
    unauthorised = client.get("/admin/verdicts.csv", follow_redirects=False)
    assert unauthorised.status_code == 303
    assert unauthorised.headers["location"] == "/admin/login"
    client.post("/api/v1/check", headers=ext_headers, json={"url": "https://www.example.com/"})
    client.post("/api/v1/check", headers=ext_headers, json={"url": "https://www.example.org/about"})
    _admin_login(client)
    export = client.get("/admin/verdicts.csv?verdict=safe&days=7")
    assert export.status_code == 200
    assert export.headers["content-type"].startswith("text/csv")
    lines = export.text.strip().splitlines()
    assert lines[0].startswith("id,checked_at,url,hostname,domain,verdict")
    assert len(lines) == 3
    assert ",safe," in lines[1]

    # Search terms containing LIKE metacharacters are matched literally.
    term = client.get("/admin/verdicts.csv?q=example.org")
    assert term.status_code == 200
    assert "example.org/about" in term.text
    assert "www.example.com" not in term.text
    wildcard = client.get("/admin/verdicts.csv?q=%25")
    assert wildcard.status_code == 200
    assert len(wildcard.text.strip().splitlines()) == 1
    underscore = client.get("/admin/verdicts.csv?q=_", follow_redirects=False)
    assert underscore.status_code in {200, 303}


def test_console_csv_export_caps_rows_at_twenty_thousand(client: TestClient) -> None:
    from datetime import UTC, datetime

    from phishguard.db import Verdict

    now = datetime.now(UTC).replace(tzinfo=None)
    rows = [
        {
            "checked_at": now,
            "url": f"https://bulk-{index}.example/",
            "normalized_url": f"https://bulk-{index}.example/",
            "hostname": f"bulk-{index}.example",
            "domain": f"bulk-{index}.example",
            "user": "extension",
            "api_client": "extension",
            "verdict": "safe",
            "action": "allow",
            "score": 0.01,
            "source": "model",
            "model_version": "v1",
            "reasons_json": "[]",
            "cached": False,
            "latency_ms": 1.0,
        }
        for index in range(20_005)
    ]
    with client.app.state.db.session() as session:
        session.execute(Verdict.__table__.insert(), rows)
    _admin_login(client)
    export = client.get("/admin/verdicts.csv")
    assert export.status_code == 200
    assert export.headers["x-export-rows"] == "20000"
    assert len(export.text.strip().splitlines()) == 20001


def test_huge_ids_return_not_found(client: TestClient, admin_headers: dict[str, str]) -> None:
    huge = "9223372036854775808"
    response = client.get(f"/api/v1/admin/verdicts/{huge}", headers=admin_headers)
    assert response.status_code == 404
    _admin_login(client)
    console = client.get(f"/admin/verdicts/{huge}")
    assert console.status_code == 404


def test_production_refuses_demo_credentials(settings: Settings) -> None:
    production = dataclasses.replace(
        settings,
        env="production",
        admin_key=DEMO_ADMIN_KEY,
        extension_key=DEMO_EXTENSION_KEY,
        session_secret=DEMO_SESSION_SECRET,
    )
    with pytest.raises(ValueError, match="demo keys"):
        production.validate()
    development = dataclasses.replace(production, env="development")
    development.validate()


def test_cli_version_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as version_exit:
        cli.main(["--version"])
    assert version_exit.value.code == 0
    assert "PhishGuard 1.0.0" in capsys.readouterr().out

    with pytest.raises(SystemExit) as help_exit:
        cli.main(["--help"])
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    assert "retrain" in help_text and "seed-demo" in help_text


def test_gen_keys_writes_env_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / ".env"
    target.write_text("PHISHGUARD_ENV=production\nPHISHGUARD_ADMIN_KEY=old\n", encoding="utf-8")
    assert cli.main(["gen-keys", "--write", str(target)]) == 0
    text = target.read_text(encoding="utf-8")
    assert "PHISHGUARD_ENV=production" in text
    match = re.search(r"^PHISHGUARD_ADMIN_KEY=(.+)$", text, re.MULTILINE)
    assert match and match.group(1) != "old" and match.group(1) != DEMO_ADMIN_KEY
    assert re.search(r"^PHISHGUARD_EXTENSION_KEY=pg_ext_", text, re.MULTILINE)
    assert re.search(r"^PHISHGUARD_SESSION_SECRET=\S{20,}$", text, re.MULTILINE)
    assert "written" in capsys.readouterr().out


def test_import_blocklist_dry_run_and_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "cli.db"
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(db_path))
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    source = tmp_path / "domains.txt"
    source.write_text("# comment\nbad-one.example\nhttp://bad-two.example/login\nnot a domain\n", encoding="utf-8")
    assert cli.main(["import-blocklist", str(source)]) == 0
    assert "dry run: 2 new block entries" in capsys.readouterr().out
    assert not db_path.exists()
    assert cli.main(["import-blocklist", str(source), "--apply"]) == 0
    assert "imported 2 block entries" in capsys.readouterr().out
    assert cli.main(["import-blocklist", str(source), "--apply"]) == 0
    assert "imported 0 block entries" in capsys.readouterr().out


def _seed_maintenance_db(db_path: Path) -> None:
    db = Database.from_path(db_path)
    db.create_schema()
    old = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=120)
    with db.session() as session:
        stale = Verdict(
            checked_at=old,
            url="https://old.example/",
            normalized_url="https://old.example/",
            hostname="old.example",
            domain="old.example",
            verdict="phishing",
            action="block",
            score=0.9,
            source="model",
        )
        fresh = Verdict(
            url="https://new.example/",
            normalized_url="https://new.example/",
            hostname="new.example",
            domain="new.example",
            verdict="safe",
            action="allow",
            score=0.01,
            source="model",
        )
        session.add_all([stale, fresh])
        session.flush()
        session.add(Report(verdict_id=stale.id, note="old report"))
    db.dispose()


def test_backup_writes_consistent_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    live = tmp_path / "live.db"
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(live))
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    _seed_maintenance_db(live)

    target = tmp_path / "backup.db"
    assert cli.main(["backup", "--output", str(target)]) == 0
    assert "backup written" in capsys.readouterr().out
    with sqlite3.connect(target) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 2
        assert connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1
    assert cli.main(["backup", "--output", str(live)]) == 1
    assert "not the live database" in capsys.readouterr().out


def test_backup_reports_missing_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(tmp_path / "absent.db"))
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    assert cli.main(["backup"]) == 1
    assert "database not found" in capsys.readouterr().out


def test_retrain_rejects_an_unsafe_version_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = build_settings(tmp_path)
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(settings.db_path))
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(settings.model_dir))
    monkeypatch.setenv(
        "PHISHGUARD_DATASET_SNAPSHOT",
        str(Path(__file__).resolve().parents[1] / "data" / "dataset" / "phishguard_urls.csv.gz"),
    )
    assert cli.main(["retrain", "--offline", "--version", "../escape"]) == 1
    assert "Version names" in capsys.readouterr().err
    assert not (settings.model_dir / "escape.joblib").exists()
    assert not (settings.model_dir / "candidates" / "escape.joblib").exists()
    assert not (tmp_path / "escape.joblib").exists()


def test_seed_demo_is_idempotent_and_seeds_sample_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = build_settings(tmp_path / "seed")
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(settings.db_path))
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(settings.model_dir))
    monkeypatch.setenv("PHISHGUARD_SAMPLE_DIR", str(settings.sample_dir))

    assert cli.main(["seed-demo"]) == 0
    first = capsys.readouterr().out
    assert "checks_created" in first and "9" in first
    with sqlite3.connect(settings.db_path) as connection:
        verdicts = connection.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0]
        reports = connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        entries = connection.execute("SELECT COUNT(*) FROM list_entries").fetchone()[0]
    assert verdicts == 9 and reports == 3 and entries == 2

    assert cli.main(["seed-demo"]) == 0
    second = capsys.readouterr().out
    assert '"already_seeded": true' in second
    with sqlite3.connect(settings.db_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 9
        assert connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 3


def test_request_id_header_is_echoed_and_truncated(client: TestClient) -> None:
    supplied = client.get("/health", headers={"X-Request-ID": "trace-abc-123"})
    assert supplied.headers["x-request-id"] == "trace-abc-123"
    long_id = "x" * 200
    truncated = client.get("/health", headers={"X-Request-ID": long_id})
    assert truncated.headers["x-request-id"] == "x" * 64


def test_metrics_failed_key_guesses_are_throttled(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        headers = {"X-API-Key": "wrong-key"}
        for _ in range(30):
            assert client.get("/metrics", headers=headers).status_code == 401
        blocked = client.get("/metrics", headers=headers)
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_prune_rejects_a_zero_window_and_missing_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "missing.db"
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(db_path))
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    assert cli.main(["prune", "--days", "0"]) == 2
    assert "--days must be at least 1" in capsys.readouterr().out
    assert cli.main(["prune", "--days", "30"]) == 1
    assert "database not found" in capsys.readouterr().out
    assert not db_path.exists()


def test_import_blocklist_rejects_a_negative_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "domains.txt"
    source.write_text("bad.example\n", encoding="utf-8")
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    assert cli.main(["import-blocklist", str(source), "--limit", "-5"]) == 2
    assert "--limit must be zero or positive" in capsys.readouterr().out


def test_train_rejects_an_unsafe_version_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from phishguard.config import PROJECT_ROOT

    settings = build_settings(tmp_path / "train")
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(settings.model_dir))
    monkeypatch.setenv(
        "PHISHGUARD_DATASET_SNAPSHOT",
        str(PROJECT_ROOT / "data" / "dataset" / "phishguard_urls.csv.gz"),
    )
    assert cli.main(["train", "--version", "../escape"]) == 1
    assert "Version names" in capsys.readouterr().err
    assert not (tmp_path / "escape.joblib").exists()


def test_cli_models_and_activate_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = build_settings(tmp_path / "cli-models")
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(settings.db_path))
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(settings.model_dir))

    from phishguard.db import Database
    from phishguard.ml import bootstrap_model

    db = Database.from_path(settings.db_path)
    db.create_schema()
    bootstrap_model(db, settings)
    db.dispose()

    assert cli.main(["models"]) == 0
    listing = capsys.readouterr().out
    assert "v1" in listing and "status=active" in listing

    assert cli.main(["activate", "v-missing"]) == 1
    assert "not found" in capsys.readouterr().out.lower()



def test_release_file_list_contains_required_artifacts() -> None:
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("make_release", root / "scripts" / "make_release.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    names = {path.relative_to(root).as_posix() for path in module._iter_files()}
    for required in (
        "LICENSE",
        "README.md",
        "CHANGELOG.md",
        "Dockerfile",
        "docker-compose.yml",
        "models/phishguard-v1.joblib",
        "models/phishguard-v1.meta.json",
        "tests/extension/test_extension.cjs",
        "tests/test_red_team_vectors.py",
        "scripts/smoke_local.py",
    ):
        assert required in names, required
    assert not any("__pycache__" in name or "/candidates/" in name for name in names)


def test_release_requires_license_and_core_paths(monkeypatch) -> None:
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("make_release", root / "scripts" / "make_release.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert "LICENSE" in module.REQUIRED_PATHS
    assert "models/phishguard-v1.joblib" in module.REQUIRED_PATHS
    monkeypatch.setattr(module, "REQUIRED_PATHS", (*module.REQUIRED_PATHS, "does-not-exist.txt"))
    with pytest.raises(FileNotFoundError, match="does-not-exist.txt"):
        module._iter_files()


def test_smoke_local_script_passes_and_reports_missing_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("smoke_local", root / "scripts" / "smoke_local.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    capsys.readouterr()
    assert module.main() == 0
    assert "smoke test passed" in capsys.readouterr().out

    missing = build_settings(tmp_path / "smoke-missing", sample_dir=tmp_path / "no-such-sample-dir")
    monkeypatch.setattr(module, "build_settings", lambda _path: missing)
    assert module.main() == 1
    assert "Sample file not found" in capsys.readouterr().out


def test_documented_cli_flags_parse() -> None:
    import shlex

    from phishguard.cli import build_parser

    root = Path(__file__).resolve().parents[1]
    text = (root / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
    parser = build_parser()
    checked = 0
    for line in text.splitlines():
        if "phishguard.cli " not in line:
            continue
        tokens = shlex.split(line.strip())
        index = tokens.index("phishguard.cli")
        command = tokens[index + 1 :]
        if not command or command[0].startswith("-"):
            continue
        args = parser.parse_args(command)
        assert args.func is not None
        checked += 1
    assert checked >= 5, f"expected at least 5 documented CLI commands, found {checked}"


def test_documented_api_error_codes_exist_in_source() -> None:
    root = Path(__file__).resolve().parents[1]
    api_doc = (root / "docs" / "API.md").read_text(encoding="utf-8")
    source = "".join(
        (root / "src" / "phishguard" / name).read_text(encoding="utf-8")
        for name in ("api.py", "app.py", "services.py", "admin.py", "errors.py")
    )
    known_generic = {
        "validation_error",
        "not_found",
        "method_not_allowed",
        "http_error",
        "forbidden",
        "rate_limited",
        "internal_error",
        "payload_too_large",
        "missing_api_key",
        "invalid_api_key",
    }
    documented = set(re.findall(r"`([a-z][a-z_]+)`", api_doc))
    codes = {
        code
        for code in documented
        if code.endswith("not_found")
        or code.endswith("not_applicable")
        or code.endswith("not_candidate")
        or code.endswith("load_failed")
        or code.endswith("already_reported")
        or code.endswith("already_listed")
        or code.endswith("list_conflict")
        or code.endswith("invalid_domain")
        or code.endswith("invalid_url")
        or code.endswith("invalid_user_email")
        or code.endswith("invalid_list_kind")
        or code.endswith("invalid_reporter_email")
    }
    missing = sorted(code for code in (codes - known_generic) if f'"{code}"' not in source)
    assert not missing, f"documented error codes not raised in source: {missing}"


def test_prune_dry_run_then_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "retention.db"
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(db_path))
    monkeypatch.setenv("PHISHGUARD_ENV", "development")
    _seed_maintenance_db(db_path)

    assert cli.main(["prune", "--days", "30"]) == 0
    dry = capsys.readouterr().out
    assert "dry run: 1 verdicts and 1 reports" in dry

    assert cli.main(["prune", "--days", "30", "--apply"]) == 0
    assert "deleted 1 verdicts and 1 reports" in capsys.readouterr().out

    with sqlite3.connect(db_path) as connection:
        rows = connection.execute("SELECT domain FROM verdicts").fetchall()
        reports = connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        audit = connection.execute(
            "SELECT action FROM audit_log WHERE action = 'retention.prune'"
        ).fetchall()
    assert rows == [("new.example",)]
    assert reports == 0
    assert audit == [("retention.prune",)]
