# Day 1 — data, baseline and skeleton

## What I did

- Wrote the project baseline documents: requirements, architecture, data model, API contract, security notes, testing plan and the five-day plan.
- Scaffolded the repository, the environment example, the Docker setup and the Python project.
- Built the data collection and training pipeline. The dataset was then rebuilt on 17 December 2026 after the model-integrity audit: 414,931 rows (211,085 benign, 203,846 phishing), replacing the older Faizann historical benign source with real PhreshPhish page URLs. Sources are OpenPhish (88 rows), Phishing.Database active full URLs (90,000), JPCERT/CC monthly phishing reports (50,000), PhiUSIIL labelled research dataset (13,758), PhreshPhish (210,000: 160,000 benign and 50,000 phishing page URLs), linked pages from Tranco sites (11,085) and Tranco root URLs (40,000). Bare phishing domains and root-only page rows were excluded after error analysis, and rows were capped per site.
- Implemented URL validation, normalization and the feature extractor with 61 URL-only features, with unit tests.
- Trained the baseline classifier, then the final ensemble of HistGradientBoostingClassifier over 61 numeric features and a character n-gram logistic regression model, and recorded held-out metrics. The split is by registrable domain at 70/15/15, giving 289,520 training, 62,807 validation and 62,604 test rows.
- Stood up the first version of the FastAPI service with key authentication, a health endpoint and a check endpoint backed by the model and SQLite.

## What I learned or what blocked me

- PhishTank's public online-valid CSV returned HTTP 403 without an API key, so PhishTank is optional and key-gated rather than part of the dataset. The dataset uses OpenPhish, Phishing.Database and Tranco instead.
- Draft v1 had two data problems. Keeping bare phishing domains taught the model that root URLs are usually benign, and root-only benign data left real paths underrepresented. Excluding bare phishing rows, adding capped homepage links, filtered deep benign URLs and additional public phishing sources raised held-out test F1 from 0.903 to 0.9834, with test precision 0.9854 and recall 0.9815. A later audit (17 December) found the scheme and `www.` prefix were feed-format artefacts and removed them from both model components; the cleaned retrain on the old snapshot scored test F1 0.9752, precision 0.9793 and recall 0.9711, and the final bundled model after the real-data rework scores test F1 0.9659 (see `docs/MODEL_AUDIT.md`).
- The final model uses a suspicious threshold of 0.22 and a phishing threshold of 0.47. Test ROC AUC is 0.9948, the confusion matrix is [[30677,1134],[970,29823]], false positive rate is 3.56 percent and false negative rate is 3.15 percent. Validation F1 is 0.9677.
- Remaining false positives are concentrated on deep benign paths: 0 of 8,817 benign root pages were flagged, while 1,134 of 22,994 benign URLs with a path were (4.93%). The honest rate on real 2024-2025 pages replaced the earlier invented-scheme rows. Deep reference pages such as docs.python.org/3/library/index.html remain a documented limitation; the allow list is the mitigation.

## Next day

- Finalise the model card, features and thresholds, and freeze the bundled v1 artifact.
- Build local plain-English explanations with at least two reasons for risky verdicts.
- Add allow and block list overrides, caching, rate limiting, verdict history and staff reports, with tests.
