"""A/B evaluation of blend weights and decision thresholds on the held-out split.

Reads the bundled snapshot and model artifact, rebuilds the same grouped split,
and reports precision, recall, F1, false-positive and false-negative rates for
each numeric/text blend weight. Also scores a probe set of ordinary benign
account and login pages so weight changes are judged on realistic traffic, not
only the test average.

Usage:
    uv run python scripts/evaluate_variants.py
    uv run python scripts/evaluate_variants.py --weights 0.3 0.5 0.7
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from phishguard.features import extract_url  # noqa: E402
from phishguard.ml import blend_probabilities  # noqa: E402
from phishguard.training import (  # noqa: E402
    _feature_matrix,
    _group_split,
    load_snapshot,
    select_thresholds,
)

PROBES = [
    ("benign", "https://github.com/login"),
    ("benign", "https://accounts.google.com/signin"),
    ("benign", "https://login.microsoftonline.com/"),
    ("benign", "https://mail.google.com/mail/u/0/"),
    ("benign", "https://outlook.office.com/mail/"),
    ("benign", "https://docs.python.org/3/library/index.html"),
    ("benign", "https://stackoverflow.com/questions/123456/how-to-test"),
    ("benign", "https://www.linkedin.com/login"),
    ("benign", "https://www.facebook.com/login"),
    ("benign", "https://x.com/i/flow/login"),
    ("phishing", "http://paypal-secure-login.example/verify/account"),
    ("phishing", "https://faceb00k.com/login"),
    ("phishing", "http://paypa1.com/account/verify"),
    ("phishing", "http://192.168.1.10/login"),
    ("phishing", "http://bit.ly/3xYzAbC"),
]


def _load_artifact(project_root: Path) -> dict:
    import joblib

    path = project_root / "models" / "phishguard-v1.joblib"
    if not path.is_file():
        raise FileNotFoundError(
            f"Model artifact not found: {path}. Run `uv run phishguard train --version v1` first."
        )
    return joblib.load(path)


def _rates(y: np.ndarray, probs: np.ndarray, threshold: float) -> dict[str, float]:
    predicted = probs >= threshold
    tp = int(((y == 1) & predicted).sum())
    fp = int(((y == 0) & predicted).sum())
    tn = int(((y == 0) & ~predicted).sum())
    fn = int(((y == 1) & ~predicted).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "fnr": fn / (fn + tp) if fn + tp else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", default=str(PROJECT_ROOT / "data" / "dataset" / "phishguard_urls.csv.gz"))
    parser.add_argument("--weights", nargs="+", type=float, default=[0.2, 0.3, 0.4, 0.5, 0.6, 0.7])
    parser.add_argument(
        "--sweep-thresholds",
        action="store_true",
        help="At the artifact blend weight, sweep phishing and suspicious thresholds.",
    )
    args = parser.parse_args()

    rows, _sources = load_snapshot(Path(args.snapshot))
    x, y, groups, texts = _feature_matrix(rows)
    train_idx, val_idx, test_idx = _group_split(groups, y)
    print(f"rows={len(y)} train={len(train_idx)} validation={len(val_idx)} test={len(test_idx)}")

    bundle = _load_artifact(PROJECT_ROOT)
    if "text_model" not in bundle or not bundle.get("text_model"):
        raise SystemExit("error: the bundled model has no character n-gram component; cannot sweep blend weights")
    numeric_model = bundle["model"]
    vectorizer = bundle["text_model"]["vectorizer"]
    text_classifier = bundle["text_model"]["classifier"]

    numeric_val = numeric_model.predict_proba(x[val_idx])[:, 1]
    numeric_test = numeric_model.predict_proba(x[test_idx])[:, 1]
    text_val = text_classifier.predict_proba(vectorizer.transform([texts[i] for i in val_idx]))[:, 1]
    text_test = text_classifier.predict_proba(vectorizer.transform([texts[i] for i in test_idx]))[:, 1]

    probe_vectors = [extract_url(url) for _label, url in PROBES]
    probe_matrix = np.asarray([item.vector() for item in probe_vectors], dtype=np.float64)
    probe_text = text_classifier.predict_proba(
        vectorizer.transform([item.parsed.normalized for item in probe_vectors])
    )[:, 1]
    probe_numeric = numeric_model.predict_proba(probe_matrix)[:, 1]

    header = f"{'weight':<7}{'susp':<7}{'phish':<7}{'val F1':<8}{'test F1':<9}{'prec':<7}{'rec':<7}{'FPR':<7}{'FNR':<7}{'probe FP':<9}{'probe TP':<8}"
    print(header)
    print("-" * len(header))
    y_val, y_test = y[val_idx], y[test_idx]
    best_rows = []
    for weight in args.weights:
        probs_val = blend_probabilities(numeric_val, text_val, weight)
        probs_test = blend_probabilities(numeric_test, text_test, weight)
        suspicious, phishing = select_thresholds(y_val, probs_val)
        val = _rates(y_val, probs_val, phishing)
        test = _rates(y_test, probs_test, phishing)
        probes = blend_probabilities(probe_numeric, probe_text, weight)
        probe_fp = sum(1 for i, (label, _url) in enumerate(PROBES) if label == "benign" and probes[i] >= phishing)
        probe_tp = sum(1 for i, (label, _url) in enumerate(PROBES) if label == "phishing" and probes[i] >= phishing)
        print(
            f"{weight:<7.2f}{suspicious:<7.2f}{phishing:<7.2f}{val['f1']:<8.4f}{test['f1']:<9.4f}"
            f"{test['precision']:<7.4f}{test['recall']:<7.4f}{test['fpr']:<7.4f}{test['fnr']:<7.4f}"
            f"{probe_fp:<9}{probe_tp:<8}"
        )
        best_rows.append((weight, test["f1"], probe_fp))

    for weight, test_f1, probe_fp in best_rows:
        suspect = "  <-- current" if abs(weight - float(bundle.get("blend_weight", 1.0))) < 1e-9 else ""
        print(f"weight {weight:.2f}: test F1 {test_f1:.4f}, benign probe false positives {probe_fp}{suspect}")

    if args.sweep_thresholds:
        weight = float(bundle.get("blend_weight", 1.0))
        probs_test = blend_probabilities(numeric_test, text_test, weight)
        print("")
        print("Phishing threshold sweep")
        print(f"{'threshold':<10}{'precision':<10}{'recall':<8}{'F1':<8}{'FPR':<8}{'benign flagged':<15}{'phishing caught':<15}")
        for threshold in (0.45, 0.5, 0.55, 0.6, 0.65):
            rates = _rates(y_test, probs_test, threshold)
            flagged = int(((y_test == 0) & (probs_test >= threshold)).sum())
            caught = int(((y_test == 1) & (probs_test >= threshold)).sum())
            print(
                f"{threshold:<10.2f}{rates['precision']:<10.4f}{rates['recall']:<8.4f}{rates['f1']:<8.4f}"
                f"{rates['fpr']:<8.4f}{flagged:<15}{caught:<15}"
            )
        phishing = select_thresholds(y[val_idx], blend_probabilities(numeric_val, text_val, weight))[1]
        print("")
        print(f"Risky band sweep at phishing threshold {phishing:.2f}")
        print(f"{'suspicious':<12}{'phishing caught':<18}{'phishing missed':<18}{'benign warned':<14}{'benign risky %':<14}")
        for suspicious in (0.18, 0.22, 0.26, 0.3, 0.35):
            risky = probs_test >= suspicious
            phish_caught = int(((y_test == 1) & risky).sum())
            phish_missed = int(((y_test == 1) & ~risky).sum())
            benign_warned = int(((y_test == 0) & risky).sum())
            benign_total = int((y_test == 0).sum())
            benign_pct = benign_warned / benign_total * 100 if benign_total else 0.0
            print(
                f"{suspicious:<12.2f}{phish_caught:<18}{phish_missed:<18}{benign_warned:<14}"
                f"{benign_pct:<14.2f}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
