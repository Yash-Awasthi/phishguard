"""Model artifact loading, prediction, local contributions and version activation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .db import AuditLog, Database, ModelVersion, iso_utc, utcnow
from .features import FEATURE_NAMES, FeatureSet

VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
BUNDLED_VERSION = "v1"
BUNDLED_ARTIFACT = "phishguard-v1.joblib"
BUNDLED_META = "phishguard-v1.meta.json"


class ModelLoadError(RuntimeError):
    """Raised when a model artifact is missing, malformed or fails its smoke test."""


def _logit(probabilities: np.ndarray) -> np.ndarray:
    clipped = np.clip(np.asarray(probabilities, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(clipped / (1 - clipped))


def blend_probabilities(numeric: np.ndarray, text: np.ndarray, weight: float) -> np.ndarray:
    """Blend numeric-feature and character n-gram probabilities in logit space.

    `weight` is the share given to the numeric model; the n-gram model gets the
    rest. Inference and training must use the same function.
    """

    combined = weight * _logit(numeric) + (1.0 - weight) * _logit(text)
    return 1.0 / (1.0 + np.exp(-combined))


@dataclass
class LoadedModel:
    version: str
    model: Any
    feature_names: tuple[str, ...]
    reference_benign: np.ndarray
    threshold_suspicious: float
    threshold_phishing: float
    metadata: dict[str, Any]
    artifact_path: Path
    text_vectorizer: Any = None
    text_classifier: Any = None
    blend_weight: float = 1.0

    @property
    def uses_text_model(self) -> bool:
        return self.text_vectorizer is not None and self.text_classifier is not None

    def predict_proba_matrix(self, matrix: np.ndarray) -> np.ndarray:
        probs = self.model.predict_proba(matrix)
        return np.asarray(probs, dtype=np.float64)[:, 1]

    def predict_proba_text(self, normalized_urls: list[str]) -> np.ndarray:
        if not self.uses_text_model:
            raise ModelLoadError("This model version has no character n-gram component")
        matrix = self.text_vectorizer.transform(normalized_urls)
        probs = self.text_classifier.predict_proba(matrix)
        return np.asarray(probs, dtype=np.float64)[:, 1]

    def combine(self, numeric: np.ndarray, text: np.ndarray | None) -> np.ndarray:
        if text is None or not self.uses_text_model:
            return np.asarray(numeric, dtype=np.float64)
        return blend_probabilities(numeric, text, self.blend_weight)

    def verdict_for_probability(self, probability: float) -> tuple[str, str]:
        return probability_to_verdict(probability, self.threshold_suspicious, self.threshold_phishing)

    def predict_features(self, features: FeatureSet) -> tuple[float, str, str, dict[str, float]]:
        """Return (probability, verdict, action, contributions) for one feature set.

        Contributions measure how much each numeric feature moves the final
        probability away from the benign reference profile while the text
        component stays fixed.
        """

        vector = np.asarray(features.vector(), dtype=np.float64)
        matrix = np.tile(vector, (len(self.feature_names) + 1, 1))
        for i in range(len(self.feature_names)):
            matrix[i + 1, i] = self.reference_benign[i]
        numeric = self.predict_proba_matrix(matrix)
        if self.uses_text_model:
            text = self.predict_proba_text([features.text()])
            blended = self.combine(numeric, np.repeat(text, len(numeric)))
        else:
            blended = numeric
        probability = float(blended[0])
        contributions = {name: float(probability - blended[i + 1]) for i, name in enumerate(self.feature_names)}
        verdict, action = self.verdict_for_probability(probability)
        return probability, verdict, action, contributions

    def summary(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "artifact_path": str(self.artifact_path),
            "threshold_suspicious": self.threshold_suspicious,
            "threshold_phishing": self.threshold_phishing,
            "algorithm": self.metadata.get("algorithm", "HistGradientBoostingClassifier"),
            "created_at": self.metadata.get("created_at"),
        }


def probability_to_verdict(probability: float, suspicious: float, phishing: float) -> tuple[str, str]:
    if probability >= phishing:
        return "phishing", "block"
    if probability >= suspicious:
        return "suspicious", "warn"
    return "safe", "allow"


def _resolve_inside(model_dir: Path, relative: str) -> Path:
    root = model_dir.resolve()
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ModelLoadError("Model artifact path escapes the model directory") from exc
    return candidate


def _meta_path_for(artifact_path: Path) -> Path:
    return artifact_path.with_suffix(".meta.json")


def load_artifact(
    artifact_path: Path,
    *,
    expected_version: str,
    metadata: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> LoadedModel:
    """Load and validate a joblib model bundle. Raises ModelLoadError on any problem."""

    if not artifact_path.exists():
        raise ModelLoadError(f"Model artifact not found: {artifact_path.name}")
    try:
        bundle = joblib.load(artifact_path)
    except Exception as exc:
        raise ModelLoadError(f"Model artifact could not be loaded: {exc}") from exc
    if not isinstance(bundle, dict):
        raise ModelLoadError("Model artifact has an unexpected format")
    required = {
        "model",
        "feature_names",
        "reference_benign",
        "threshold_suspicious",
        "threshold_phishing",
        "version",
    }
    missing = required - set(bundle)
    if missing:
        raise ModelLoadError(f"Model artifact is missing fields: {sorted(missing)}")
    feature_names = tuple(str(name) for name in bundle["feature_names"])
    if feature_names != FEATURE_NAMES:
        raise ModelLoadError("Model artifact feature list does not match this version of PhishGuard")
    if str(bundle.get("version", "")) != expected_version:
        raise ModelLoadError(
            f"Model artifact version '{bundle.get('version')}' does not match expected version '{expected_version}'"
        )
    try:
        reference = np.asarray(
            [float(bundle["reference_benign"][name]) for name in feature_names], dtype=np.float64
        )
        bundle_suspicious = float(bundle["threshold_suspicious"])
        bundle_phishing = float(bundle["threshold_phishing"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ModelLoadError("Model artifact has invalid reference values or thresholds") from exc
    if not np.all(np.isfinite(reference)):
        raise ModelLoadError("Model artifact reference profile contains non-finite values")

    suspicious = (
        settings.suspicious_threshold
        if settings and settings.suspicious_threshold is not None
        else bundle_suspicious
    )
    phishing = (
        settings.phishing_threshold
        if settings and settings.phishing_threshold is not None
        else bundle_phishing
    )
    if not (0.0 <= suspicious < phishing <= 1.0):
        raise ModelLoadError(
            f"Invalid model thresholds: suspicious={suspicious}, phishing={phishing}. "
            "Suspicious must be lower than phishing and both must be within 0..1."
        )

    model = bundle["model"]
    try:
        smoke = model.predict_proba(np.zeros((1, len(feature_names)), dtype=np.float64))
        smoke_probs = np.asarray(smoke, dtype=np.float64)
        if smoke_probs.shape != (1, 2) or not np.all(np.isfinite(smoke_probs)):
            raise ValueError("unexpected prediction shape or values")
    except Exception as exc:
        raise ModelLoadError(f"Model artifact failed its smoke prediction: {exc}") from exc

    text_vectorizer: Any = None
    text_classifier: Any = None
    blend_weight = 1.0
    if "text_model" in bundle:
        text_bundle = bundle["text_model"]
        if not isinstance(text_bundle, dict) or "vectorizer" not in text_bundle or "classifier" not in text_bundle:
            raise ModelLoadError("Model artifact has a malformed character n-gram component")
        try:
            blend_weight = float(bundle.get("blend_weight", 0.5))
        except (TypeError, ValueError) as exc:
            raise ModelLoadError("Model artifact has an invalid blend weight") from exc
        if not 0.0 < blend_weight < 1.0:
            raise ModelLoadError(f"Model blend weight {blend_weight} is outside (0, 1)")
        text_vectorizer = text_bundle["vectorizer"]
        text_classifier = text_bundle["classifier"]
        try:
            probe = text_vectorizer.transform(["https://www.example.com/"])
            text_smoke = np.asarray(text_classifier.predict_proba(probe), dtype=np.float64)
            if text_smoke.shape != (1, 2) or not np.all(np.isfinite(text_smoke)):
                raise ValueError("unexpected prediction shape or values")
        except Exception as exc:
            raise ModelLoadError(f"Model artifact failed its n-gram smoke prediction: {exc}") from exc

    meta: dict[str, Any] = {}
    if metadata is None:
        meta_path = _meta_path_for(artifact_path)
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ModelLoadError(f"Model metadata could not be read: {exc}") from exc
        else:
            meta = {
                "version": expected_version,
                "algorithm": "HistGradientBoostingClassifier",
                "threshold_suspicious": suspicious,
                "threshold_phishing": phishing,
            }
            if text_classifier is not None:
                meta["algorithm"] = (
                    "HistGradientBoostingClassifier + character n-gram logistic regression ensemble"
                )
    else:
        meta = dict(metadata)

    return LoadedModel(
        version=expected_version,
        model=model,
        feature_names=feature_names,
        reference_benign=reference,
        threshold_suspicious=suspicious,
        threshold_phishing=phishing,
        metadata=meta,
        artifact_path=artifact_path,
        text_vectorizer=text_vectorizer,
        text_classifier=text_classifier,
        blend_weight=blend_weight,
    )


def load_row_model(session: Session, settings: Settings, row: ModelVersion) -> LoadedModel:
    artifact_path = _resolve_inside(settings.model_dir, row.artifact_path)
    metadata: dict[str, Any] = {}
    try:
        metadata = json.loads(row.metadata_json) if row.metadata_json else {}
    except json.JSONDecodeError:
        metadata = {}
    if not isinstance(metadata, dict):
        metadata = {}
    if not metadata:
        meta_path = _meta_path_for(artifact_path)
        if meta_path.exists():
            try:
                metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                metadata = {}
            if not isinstance(metadata, dict):
                metadata = {}
    loaded = load_artifact(artifact_path, expected_version=row.version, metadata=metadata, settings=settings)
    loaded.threshold_suspicious = (
        float(row.threshold_suspicious)
        if settings.suspicious_threshold is None
        else (settings.suspicious_threshold)
    )
    loaded.threshold_phishing = (
        float(row.threshold_phishing)
        if settings.phishing_threshold is None
        else (settings.phishing_threshold)
    )
    loaded.metadata.setdefault("threshold_suspicious", loaded.threshold_suspicious)
    loaded.metadata.setdefault("threshold_phishing", loaded.threshold_phishing)
    if not (0.0 <= loaded.threshold_suspicious < loaded.threshold_phishing <= 1.0):
        raise ModelLoadError("Active model thresholds are invalid after applying stored values")
    return loaded


def active_row(session: Session) -> ModelVersion | None:
    return session.scalars(select(ModelVersion).where(ModelVersion.status == "active")).first()


def _refresh_bundled_row(session: Session, settings: Settings, row: ModelVersion) -> bool:
    """Align an active bundled row with the artifact on disk after an in-place retrain.

    A retrained artifact keeps its version name, so without this the thresholds
    stored at first registration would keep overriding the new artifact and the
    served model would silently differ from its metadata and model card.
    """

    if row.artifact_path != BUNDLED_ARTIFACT:
        return False
    bundled_artifact = settings.model_dir / BUNDLED_ARTIFACT
    bundled_meta = settings.model_dir / BUNDLED_META
    if not bundled_artifact.exists() or not bundled_meta.exists():
        return False
    try:
        metadata = json.loads(bundled_meta.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if str(metadata.get("version") or "") != row.version:
        return False
    try:
        suspicious = float(metadata.get("threshold_suspicious", row.threshold_suspicious))
        phishing = float(metadata.get("threshold_phishing", row.threshold_phishing))
    except (TypeError, ValueError):
        return False
    if not 0.0 <= suspicious < phishing <= 1.0:
        return False
    try:
        metrics_json = json.dumps(metadata.get("metrics", {}))
    except (TypeError, ValueError):
        return False
    if (
        abs(row.threshold_suspicious - suspicious) < 1e-9
        and abs(row.threshold_phishing - phishing) < 1e-9
        and row.metrics_json == metrics_json
    ):
        return False
    previous = {
        "threshold_suspicious": row.threshold_suspicious,
        "threshold_phishing": row.threshold_phishing,
    }
    row.threshold_suspicious = suspicious
    row.threshold_phishing = phishing
    row.metrics_json = metrics_json
    row.metadata_json = json.dumps(metadata)
    row.activated_at = utcnow()
    session.add(
        AuditLog(
            actor="bootstrap",
            action="model.refresh",
            target=row.version,
            detail_json=json.dumps(
                {
                    "reason": "bundled artifact differs from the stored row",
                    "previous": previous,
                    "threshold_suspicious": suspicious,
                    "threshold_phishing": phishing,
                }
            ),
        )
    )
    session.flush()
    return True


def bootstrap_model(db: Database, settings: Settings) -> LoadedModel:
    """Ensure one active model exists. Registers the bundled v1 artifact on a fresh DB."""

    bundled_artifact = settings.model_dir / BUNDLED_ARTIFACT
    bundled_meta = settings.model_dir / BUNDLED_META
    with db.session() as session:
        row = active_row(session)
        if row is not None:
            _refresh_bundled_row(session, settings, row)
            return load_row_model(session, settings, row)
        if not bundled_artifact.exists() or not bundled_meta.exists():
            raise ModelLoadError(
                f"Bundled model is missing from {settings.model_dir}. "
                f"Expected {BUNDLED_ARTIFACT} and {BUNDLED_META}."
            )
        try:
            metadata = json.loads(bundled_meta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ModelLoadError(f"Bundled model metadata is unreadable: {exc}") from exc
        version = str(metadata.get("version") or BUNDLED_VERSION)
        load_artifact(bundled_artifact, expected_version=version, metadata=metadata, settings=settings)
        existing = session.scalars(select(ModelVersion).where(ModelVersion.version == version)).first()
        if existing is not None:
            # A row with the bundled version but no active row: repair to active.
            for other in session.scalars(select(ModelVersion).where(ModelVersion.status == "active")).all():
                other.status = "archived"
            existing.status = "active"
            existing.activated_at = utcnow()
            existing.artifact_path = BUNDLED_ARTIFACT
            session.add(
                AuditLog(
                    actor="bootstrap",
                    action="model.repair",
                    target=version,
                    detail_json=json.dumps({"reason": "no active model row"}),
                )
            )
            session.flush()
            return load_row_model(session, settings, existing)
        row = ModelVersion(
            version=version,
            status="active",
            artifact_path=BUNDLED_ARTIFACT,
            threshold_suspicious=float(metadata.get("threshold_suspicious", 0.35)),
            threshold_phishing=float(metadata.get("threshold_phishing", 0.70)),
            metrics_json=json.dumps(metadata.get("metrics", {})),
            metadata_json=json.dumps(metadata),
            notes="Bundled model registered on first start.",
            created_by=str(metadata.get("created_by") or "bootstrap"),
            activated_at=utcnow(),
        )
        session.add(row)
        session.add(
            AuditLog(
                actor="bootstrap",
                action="model.bootstrap",
                target=version,
                detail_json=json.dumps({"artifact": BUNDLED_ARTIFACT}),
            )
        )
        session.flush()
        return load_row_model(session, settings, row)


def get_version_model(db: Database, settings: Settings, version: str) -> LoadedModel:
    if not VERSION_PATTERN.match(version):
        raise ModelLoadError("Invalid model version name")
    with db.session() as session:
        row = session.scalars(select(ModelVersion).where(ModelVersion.version == version)).first()
        if row is None:
            raise ModelLoadError(f"Model version '{version}' was not found")
        return load_row_model(session, settings, row)


def register_model_version(
    session: Session,
    settings: Settings,
    *,
    version: str,
    artifact_path: Path,
    metadata: dict[str, Any],
    status: str,
    notes: str,
    created_by: str,
) -> ModelVersion:
    if not VERSION_PATTERN.match(version):
        raise ValueError(
            "Version names may contain letters, digits, dot, dash and underscore (max 64 characters)"
        )
    if session.scalars(select(ModelVersion).where(ModelVersion.version == version)).first() is not None:
        raise ValueError(f"Model version '{version}' already exists")
    resolved_artifact = artifact_path.resolve()
    try:
        relative = resolved_artifact.relative_to(settings.model_dir.resolve()).as_posix()
    except ValueError as exc:
        raise ValueError("Artifact must live inside the model directory") from exc
    row = ModelVersion(
        version=version,
        status=status,
        artifact_path=relative,
        threshold_suspicious=float(metadata.get("threshold_suspicious", 0.35)),
        threshold_phishing=float(metadata.get("threshold_phishing", 0.70)),
        metrics_json=json.dumps(metadata.get("metrics", {})),
        metadata_json=json.dumps(metadata),
        notes=notes,
        created_by=created_by,
        activated_at=utcnow() if status == "active" else None,
    )
    session.add(row)
    session.flush()
    return row


def activate_model(db: Database, settings: Settings, version: str, *, actor: str = "admin") -> LoadedModel:
    """Validate and activate a candidate or archived version. The old active model is archived.

    Archived versions are accepted so an admin can roll back. The artifact is
    loaded before any DB change, so a broken candidate cannot take down the
    active model.
    """

    if not VERSION_PATTERN.match(version):
        raise ModelLoadError("Invalid model version name")
    with db.session() as session:
        row = session.scalars(select(ModelVersion).where(ModelVersion.version == version)).first()
        if row is None:
            raise LookupError(f"Model version '{version}' was not found")
        if row.status == "active":
            return load_row_model(session, settings, row)
        if row.status not in {"candidate", "archived"}:
            raise ValueError(
                f"Only candidate or archived models can be activated; '{version}' is {row.status}"
            )
        new_model = load_row_model(session, settings, row)
        previous_version = ""
        for other in session.scalars(select(ModelVersion).where(ModelVersion.status == "active")).all():
            other.status = "archived"
            previous_version = other.version
        row.status = "active"
        row.activated_at = utcnow()
        session.add(
            AuditLog(
                actor=actor,
                action="model.activate",
                target=version,
                detail_json=json.dumps(
                    {
                        "previous_version": previous_version,
                        "threshold_suspicious": new_model.threshold_suspicious,
                        "threshold_phishing": new_model.threshold_phishing,
                    }
                ),
            )
        )
        session.flush()
        return new_model


def reject_model(db: Database, settings: Settings, version: str, *, actor: str = "admin") -> ModelVersion:
    with db.session() as session:
        row = session.scalars(select(ModelVersion).where(ModelVersion.version == version)).first()
        if row is None:
            raise LookupError(f"Model version '{version}' was not found")
        if row.status != "candidate":
            raise ValueError(f"Only candidate models can be rejected; '{version}' is {row.status}")
        row.status = "rejected"
        session.add(AuditLog(actor=actor, action="model.reject", target=version, detail_json="{}"))
        session.flush()
        return row


def model_row_to_dict(row: ModelVersion) -> dict[str, Any]:
    try:
        metrics = json.loads(row.metrics_json) if row.metrics_json else {}
    except json.JSONDecodeError:
        metrics = {}
    try:
        metadata = json.loads(row.metadata_json) if row.metadata_json else {}
    except json.JSONDecodeError:
        metadata = {}
    if not isinstance(metrics, dict):
        metrics = {}
    if not isinstance(metadata, dict):
        metadata = {}
    return {
        "version": row.version,
        "status": row.status,
        "artifact_path": row.artifact_path,
        "threshold_suspicious": row.threshold_suspicious,
        "threshold_phishing": row.threshold_phishing,
        "metrics": metrics,
        "metadata": metadata,
        "notes": row.notes,
        "created_at": iso_utc(row.created_at),
        "activated_at": iso_utc(row.activated_at),
        "created_by": row.created_by,
    }
