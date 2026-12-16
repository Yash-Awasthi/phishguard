"""Tests for the training pipeline helpers and a small offline retrain round trip."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

from phishguard import training
from phishguard.app import create_app
from phishguard.config import PROJECT_ROOT
from phishguard.db import Database, ListEntry, Report, Verdict, utcnow
from phishguard.ml import register_model_version
from tests.conftest import ADMIN_KEY, EXTENSION_KEY, build_settings


def test_group_split_keeps_domains_separate() -> None:
    groups = [f"site{i % 40}.example" for i in range(400)]
    labels = np.asarray([i % 2 for i in range(400)], dtype=np.int64)
    train, val, test = training._group_split(groups, labels, seed=7)
    combined = np.concatenate([train, val, test])
    assert sorted(combined.tolist()) == list(range(400))
    sets = [set(groups[i] for i in part) for part in (train, val, test)]
    assert sets[0].isdisjoint(sets[1])
    assert sets[0].isdisjoint(sets[2])
    assert sets[1].isdisjoint(sets[2])


def test_select_thresholds_returns_ordered_values() -> None:
    rng = np.random.default_rng(0)
    benign = rng.normal(0.15, 0.08, 600).clip(0.001, 0.999)
    phishing = rng.normal(0.85, 0.08, 600).clip(0.001, 0.999)
    y = np.concatenate([np.zeros(600, dtype=np.int64), np.ones(600, dtype=np.int64)])
    probs = np.concatenate([benign, phishing])
    suspicious, phishing_threshold = training.select_thresholds(y, probs)
    assert 0.0 < suspicious < phishing_threshold <= 1.0
    assert 0.4 <= phishing_threshold <= 0.95
    assert suspicious <= phishing_threshold - 0.15


def test_select_thresholds_rejects_unusable_probabilities() -> None:
    y = np.asarray([0, 1, 0, 1], dtype=np.int64)
    probs = np.asarray([0.01, 0.02, 0.03, 0.04])
    with pytest.raises(ValueError):
        training.select_thresholds(y, probs)


def test_root_page_mask_and_subset_counts() -> None:
    urls = ["https://example.com/", "https://example.com/login", "https://example.com/?q=1"]
    mask = training._root_page_mask(urls)
    assert mask.tolist() == [True, False, False]
    y = np.asarray([0, 0, 1, 1])
    probs = np.asarray([0.1, 0.8, 0.9, 0.2])
    flags = np.asarray([True, False, False, True])
    counts = training._subset_counts(y, probs, flags, threshold_phishing=0.55)
    assert counts == {
        "rows": 2,
        "benign": 1,
        "phishing": 1,
        "flagged_benign": 0,
        "false_positive_rate": 0.0,
        "missed_phishing": 1,
        "false_negative_rate": 1.0,
    }


def test_parse_phishing_database_skips_roots_and_respects_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "phishing.txt"
    lines = [f"https://bad{i}.example/login" for i in range(20)]
    lines += ["https://root.example/", "not a url"]
    source.write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(training, "TARGET_PHISHING_DATABASE", 5)
    rows: list[dict] = []
    seen: set[str] = set()
    domains: set[str] = set()
    added = training._parse_phishing_database(source, rows, seen, domains=domains)
    assert added == 5
    assert len(rows) == 5
    assert all(not row["url"].endswith(".example/") for row in rows)
    assert "root.example" in domains


def test_parse_jpcert_respects_cap_and_records_domains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "jpcert"
    directory.mkdir()
    lines = ["date,URL,description"]
    lines += [f"2026/09/01 07:00:00,https://phish{i}.example/login,Amazon" for i in range(12)]
    lines += ["2026/09/01 08:00:00,https://phish0.example/,"]
    (directory / "2026-202609.csv").write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(training, "TARGET_JPCERT", 4)
    rows: list[dict] = []
    seen: set[str] = set()
    domains: set[str] = set()
    added = training._parse_jpcert(directory, rows, seen, domains=domains)
    assert added == 4
    assert all(row["source"] == "jpcert" and row["label"] == 1 for row in rows)
    assert all(not row["url"].endswith(".example/") for row in rows)
    assert "phish0.example" in domains


def test_parse_phiusiil_uses_only_phishing_label_and_skips_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "phiusiil.csv"
    lines = ["URL,label"]
    lines += [f"https://phish{i}.example/login,0" for i in range(10)]
    lines += ["https://www.uni-mainz.de,1", "https://legit.example/home,1", "https://root.example/,0"]
    source.write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(training, "TARGET_PHIUSIIL", 4)
    rows: list[dict] = []
    seen: set[str] = set()
    domains: set[str] = set()
    added = training._parse_phiusiil(source, rows, seen, domains=domains)
    assert added == 4
    assert all(row["source"] == "phiusiil" and row["label"] == 1 for row in rows)
    assert all(not row["url"].endswith(".example/") for row in rows)
    assert "phish0.example" in domains


def test_parse_phreshphish_keeps_both_classes_and_drops_bare_domains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "phreshphish_test.csv"
    lines = ["url,label,date,target,lang,split"]
    lines += [f"https://benign{i}.example/some/deep/path,benign,2025-10-01,,en,test" for i in range(8)]
    lines += [f"https://phish{i}.example/login/verify,phish,2025-10-01,,en,test" for i in range(8)]
    lines += ["https://bare-phish.example/,phish,2025-10-01,,en,test"]
    lines += ["not a url,benign,2025-10-01,,en,test"]
    source.write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(training, "TARGET_PHRESH_BENIGN", 5)
    monkeypatch.setattr(training, "TARGET_PHRESH_PHISHING", 4)
    monkeypatch.setattr(training, "MAX_PHRESH_PER_DOMAIN", 2)
    rows: list[dict] = []
    seen: set[str] = set()
    domains: set[str] = set()
    added = training._parse_phreshphish(source, rows, seen, domains=domains)
    benign = [row for row in rows if row["label"] == 0]
    phishing = [row for row in rows if row["label"] == 1]
    assert added == 9
    assert len(benign) == 5 and len(phishing) == 4
    assert all(row["source"] == "phreshphish" for row in benign)
    assert all(row["source"] == "phreshphish_phish" for row in phishing)
    # Bare-domain phishing rows are excluded, and benign domains are not treated as phishing domains.
    assert all(not row["url"].endswith("bare-phish.example/") for row in rows)
    assert "bare-phish.example" not in domains
    assert all(domain.startswith("phish") for domain in domains)


def test_training_caps_apply_to_loaded_snapshot_metadata() -> None:
    meta_path = Path(__file__).resolve().parents[1] / "data" / "dataset" / "phishguard_urls.meta.json"
    if not meta_path.is_file():
        pytest.skip("bundled snapshot metadata is not present in this checkout")
    import json

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    keys = {source["key"] for source in meta["sources"]}
    assert "phreshphish" in keys
    assert "faizann_benign" not in keys


def test_feedback_keeps_newest_entries_when_the_cap_is_reached(tmp_path: Path) -> None:
    from datetime import datetime, timedelta

    db = Database.from_path(tmp_path / "feedback-cap.db")
    try:
        db.create_schema()
        base = datetime(2026, 12, 1, 9, 0, 0)
        with db.session() as session:
            for index in range(5):
                session.add(
                    ListEntry(
                        kind="allow",
                        domain=f"partner{index}.example",
                        note="",
                        created_by="test",
                        created_at=base + timedelta(days=index),
                    )
                )
            session.flush()
        with db.session() as session:
            rows, reviewed = training.feedback_rows_from_db(session, max_rows=3)
        urls = sorted(row["url"] for row in rows)
        assert urls == [
            "https://partner2.example/",
            "https://partner3.example/",
            "https://partner4.example/",
        ]
        assert reviewed == 0
    finally:
        db.dispose()


def test_feedback_keeps_newest_reviewed_reports_under_the_cap(tmp_path: Path) -> None:
    from datetime import datetime, timedelta

    db = Database.from_path(tmp_path / "feedback-reports-cap.db")
    try:
        db.create_schema()
        base = datetime(2026, 12, 1, 9, 0, 0)
        with db.session() as session:
            for index in range(3):
                verdict = Verdict(
                    checked_at=base + timedelta(days=index),
                    url=f"https://docs{index}.vendor.example/file",
                    normalized_url=f"https://docs{index}.vendor.example/file",
                    hostname=f"docs{index}.vendor.example",
                    domain=f"docs{index}.vendor.example",
                    user="staff",
                    api_client="extension",
                    verdict="suspicious",
                    action="warn",
                    score=0.4,
                    source="model",
                    model_version="v1",
                )
                session.add(verdict)
                session.flush()
                session.add(
                    Report(
                        verdict_id=verdict.id,
                        note="internal document",
                        status="reviewed",
                        reviewed_by="admin",
                        created_at=base + timedelta(days=index),
                    )
                )
                session.flush()
        with db.session() as session:
            rows, reviewed = training.feedback_rows_from_db(session, max_rows=2)
        urls = sorted(row["url"] for row in rows)
        assert urls == [
            "https://docs1.vendor.example/file",
            "https://docs2.vendor.example/file",
        ]
        assert reviewed == 2
    finally:
        db.dispose()


def test_feedback_rows_use_lists_and_reviewed_reports(tmp_path: Path) -> None:
    db = Database.from_path(tmp_path / "feedback.db")
    try:
        db.create_schema()
        with db.session() as session:
            session.add(ListEntry(kind="allow", domain="supplier.example", note="partner"))
            session.add(ListEntry(kind="block", domain="known-phish.example", note="campaign"))
            verdict = Verdict(
                checked_at=utcnow(),
                url="https://docs.vendor.example/file",
                normalized_url="https://docs.vendor.example/file",
                hostname="docs.vendor.example",
                domain="vendor.example",
                user="staff",
                api_client="extension",
                verdict="suspicious",
                action="warn",
                score=0.4,
                source="model",
                model_version="v1",
            )
            session.add(verdict)
            session.flush()
            session.add(
                Report(
                    verdict_id=verdict.id,
                    reporter_email="staff@client.example",
                    note="internal document",
                    status="reviewed",
                    reviewed_by="admin",
                )
            )
            session.flush()
        with db.session() as session:
            rows, reviewed = training.feedback_rows_from_db(session)
        by_source = {row["source"]: row for row in rows}
        assert reviewed == 1
        assert by_source["console:allowlist"] == {
            "url": "https://supplier.example/",
            "label": 0,
            "source": "console:allowlist",
        }
        assert by_source["console:blocklist"]["label"] == 1
        assert by_source["console:reviewed_false_positive"] == {
            "url": "https://docs.vendor.example/file",
            "label": 0,
            "source": "console:reviewed_false_positive",
        }
    finally:
        db.dispose()


def test_offline_retrain_candidate_registers_and_activates(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "offline-retrain")
    rows, sources = training.load_snapshot(Path(PROJECT_ROOT) / "data" / "dataset" / "phishguard_urls.csv.gz")
    rows = rows[::50]
    assert len({row["label"] for row in rows}) == 2

    candidate_dir = settings.model_dir / "candidates"
    candidate_dir.mkdir(parents=True, exist_ok=True)
    artifact = candidate_dir / "v2-offline.joblib"
    result = training.train_candidate(
        rows,
        [],
        version="v2-offline",
        artifact_path=artifact,
        version_meta_path=candidate_dir / "v2-offline.meta.json",
        created_by="test",
    )
    assert artifact.exists()
    assert result.metadata["version"] == "v2-offline"
    assert result.metadata["metrics"]["test"]["f1"] >= 0.5

    with TestClient(create_app(settings)) as client:
        with client.app.state.db.session() as session:
            register_model_version(
                session,
                settings,
                version="v2-offline",
                artifact_path=artifact,
                metadata=result.metadata,
                status="candidate",
                notes="offline test candidate",
                created_by="test",
            )

        admin = {"X-API-Key": ADMIN_KEY}
        listed = client.get("/api/v1/admin/models", headers=admin).json()
        assert any(item["version"] == "v2-offline" for item in listed["versions"])

        activated = client.post("/api/v1/admin/models/v2-offline/activate", headers=admin)
        assert activated.status_code == 200, activated.text

        checked = client.post(
            "/api/v1/check",
            headers={"X-API-Key": EXTENSION_KEY},
            json={"url": "https://www.example.com/"},
        )
        assert checked.status_code == 200
        assert checked.json()["model_version"] == "v2-offline"

        versions = {item["version"]: item["status"] for item in client.get(
            "/api/v1/admin/models", headers=admin
        ).json()["versions"]}
        assert versions["v2-offline"] == "active"
        assert versions["v1"] == "archived"
