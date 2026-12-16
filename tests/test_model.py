from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from phishguard.features import FEATURE_NAMES, extract_url
from phishguard.ml import load_artifact


def _bundled_meta(settings) -> dict:
    return json.loads((settings.model_dir / "phishguard-v1.meta.json").read_text(encoding="utf-8"))


def test_bundled_model_metadata_meets_quality_gate(settings) -> None:
    meta = _bundled_meta(settings)
    assert meta["version"] == "v1"
    assert meta["algorithm"].startswith("HistGradientBoostingClassifier")
    assert "character n-gram" in meta["algorithm"]
    assert meta["model_params"]["blend_weight"] == 0.4
    assert meta["feature_names"] == list(FEATURE_NAMES)
    test = meta["metrics"]["test"]
    assert test["f1"] >= 0.92
    assert test["roc_auc"] >= 0.9
    for key in ("precision", "recall", "accuracy", "false_positive_rate", "false_negative_rate"):
        assert 0.0 <= test[key] <= 1.0

    cm = test["confusion_matrix"]
    assert len(cm) == 2 and len(cm[0]) == 2 and len(cm[1]) == 2
    tn, fp = cm[0]
    fn, tp = cm[1]
    total = tn + fp + fn + tp
    assert total == sum(test["support"].values())
    assert abs(test["precision"] - tp / (tp + fp)) < 1e-6
    assert abs(test["recall"] - tp / (tp + fn)) < 1e-6
    assert abs(test["accuracy"] - (tp + tn) / total) < 1e-6

    assert meta["dataset"]["counts"]["split"]["test"] == total
    assert meta["dataset"]["sources"], "dataset sources must be recorded"
    assert meta["feature_importance"]
    assert meta["known_weaknesses"]


def test_bundled_model_prediction_quality_on_demo_urls(client: TestClient) -> None:
    service = client.app.state.service
    model = service.model
    risky = extract_url("http://paypal-secure-login.example/verify/account")
    safe = extract_url("https://www.example.com/")
    risky_p, risky_verdict, risky_action, _ = model.predict_features(risky)
    safe_p, safe_verdict, safe_action, _ = model.predict_features(safe)
    assert risky_p >= model.threshold_phishing
    assert risky_verdict == "phishing" and risky_action == "block"
    assert safe_p < model.threshold_suspicious
    assert safe_verdict == "safe" and safe_action == "allow"
    assert risky_p > safe_p


def test_load_artifact_rejects_missing_or_mismatched_files(settings) -> None:
    import pytest

    from phishguard.ml import ModelLoadError

    with pytest.raises(ModelLoadError):
        load_artifact(settings.model_dir / "does-not-exist.joblib", expected_version="v1")
    with pytest.raises(ModelLoadError):
        load_artifact(settings.model_dir / "phishguard-v1.joblib", expected_version="v2", settings=settings)


def test_invalid_threshold_override_is_rejected(settings) -> None:
    import dataclasses

    import pytest

    from phishguard.ml import ModelLoadError

    bad = dataclasses.replace(settings, suspicious_threshold=0.8, phishing_threshold=0.2)
    with pytest.raises(ModelLoadError):
        load_artifact(settings.model_dir / "phishguard-v1.joblib", expected_version="v1", settings=bad)


def test_bootstrap_refreshes_thresholds_after_in_place_retrain(settings) -> None:
    from sqlalchemy import select

    from phishguard.db import AuditLog, Database, ModelVersion
    from phishguard.ml import bootstrap_model

    meta = _bundled_meta(settings)
    expected = (meta["threshold_suspicious"], meta["threshold_phishing"])
    db = Database.from_path(settings.db_path)
    db.create_schema()
    try:
        first = bootstrap_model(db, settings)
        assert (first.threshold_suspicious, first.threshold_phishing) == expected

        # Simulate an older install whose row kept the thresholds from the
        # artifact it registered before the bundled file was retrained.
        with db.session() as session:
            row = session.scalars(select(ModelVersion)).one()
            row.threshold_suspicious = 0.2
            row.threshold_phishing = 0.62
            row.metrics_json = "{}"

        refreshed = bootstrap_model(db, settings)
        assert (refreshed.threshold_suspicious, refreshed.threshold_phishing) == expected
        with db.session() as session:
            audits = session.scalars(
                select(AuditLog).where(AuditLog.action == "model.refresh")
            ).all()
            assert len(audits) == 1
            detail = json.loads(audits[0].detail_json)
            assert detail["previous"] == {"threshold_suspicious": 0.2, "threshold_phishing": 0.62}

        # A second start with an aligned row writes no further audit entries.
        bootstrap_model(db, settings)
        with db.session() as session:
            count = len(
                session.scalars(select(AuditLog).where(AuditLog.action == "model.refresh")).all()
            )
            assert count == 1
    finally:
        db.dispose()


def test_model_metadata_paths_do_not_escape_model_dir(client: TestClient, settings) -> None:
    from sqlalchemy import select

    from phishguard.db import ModelVersion
    from phishguard.ml import ModelLoadError, load_row_model

    with client.app.state.db.session() as session:
        row = session.scalars(select(ModelVersion).where(ModelVersion.version == "v1")).one()
        row.artifact_path = "../outside.joblib"
        session.flush()
        import pytest

        with pytest.raises(ModelLoadError):
            load_row_model(session, settings, row)


def test_model_card_exists_and_matches_metadata(settings) -> None:
    meta = _bundled_meta(settings)
    project_root = Path(__file__).resolve().parents[1]
    card = (project_root / "docs" / "MODEL_CARD.md").read_text(encoding="utf-8")
    test = meta["metrics"]["test"]
    assert f"{test['f1']:.4f}" in card
    assert f"{test['precision']:.4f}" in card
    assert f"{test['recall']:.4f}" in card
    for key in ("accuracy", "roc_auc", "false_positive_rate", "false_negative_rate"):
        assert f"{test[key]:.4f}" in card or f"{test[key] * 100:.2f}%" in card, key
    assert f"{meta['threshold_suspicious']:.2f}" in card
    assert f"{meta['threshold_phishing']:.2f}" in card
    cm = test["confusion_matrix"]
    flat = f"{cm[0][0]},{cm[0][1]},{cm[1][0]},{cm[1][1]}"
    assert any(f"{cm[0][0]}" in line and f"{cm[0][1]}" in line and f"{cm[1][0]}" in line and f"{cm[1][1]}" in line for line in card.splitlines()), flat
    assert "HistGradientBoostingClassifier" in card


def test_model_audit_doc_records_the_bundled_model(settings) -> None:
    meta = _bundled_meta(settings)
    project_root = Path(__file__).resolve().parents[1]
    audit = (project_root / "docs" / "MODEL_AUDIT.md").read_text(encoding="utf-8")
    test = meta["metrics"]["test"]
    # The audit records the honest metrics and the removed shortcut features.
    assert f"{test['f1']:.4f}" in audit
    assert "uses_https" in audit and "is_www" in audit
    assert f"{meta['threshold_suspicious']:.2f}" in audit
    assert f"{meta['threshold_phishing']:.2f}" in audit
    assert "uses_https" not in meta["feature_names"]
    assert "is_www" not in meta["feature_names"]


def test_load_row_model_tolerates_non_dict_metadata(tmp_path) -> None:
    from sqlalchemy import select

    from phishguard.db import Database, ModelVersion
    from phishguard.ml import bootstrap_model, load_row_model
    from tests.conftest import build_settings

    settings = build_settings(tmp_path, model_dir=(tmp_path / "models"))
    # Copy bundled model files into the temporary model directory.
    import shutil
    from pathlib import Path

    project_root = Path(__file__).resolve().parents[1]
    settings.model_dir.mkdir(parents=True, exist_ok=True)
    for name in ("phishguard-v1.joblib", "phishguard-v1.meta.json"):
        target = settings.model_dir / name
        if not target.exists():
            shutil.copy2(project_root / "models" / name, target)
    db = Database.from_path(settings.db_path)
    db.create_schema()
    try:
        bootstrap_model(db, settings)
        with db.session() as session:
            row = session.scalars(select(ModelVersion).where(ModelVersion.version == "v1")).one()
            row.metadata_json = "[]"
            session.flush()
            loaded = load_row_model(session, settings, row)
            assert loaded.version == "v1"
    finally:
        db.dispose()


def test_version_literals_are_in_sync() -> None:
    import re
    import tomllib

    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "extension" / "manifest.json").read_text(encoding="utf-8"))
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    config_text = (root / "src" / "phishguard" / "config.py").read_text(encoding="utf-8")
    compose_text = (root / "docker-compose.yml").read_text(encoding="utf-8")
    config_version = re.search(r'APP_VERSION = "([^"]+)"', config_text)
    compose_version = re.search(r"image: phishguard:([0-9.]+)", compose_text)
    assert config_version and compose_version
    versions = {
        manifest["version"],
        project["project"]["version"],
        config_version.group(1),
        compose_version.group(1),
    }
    assert len(versions) == 1, versions

