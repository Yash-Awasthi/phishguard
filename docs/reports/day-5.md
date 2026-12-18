# Day 5 final report

## Final summary

PhishGuard is a phishing-link checker built as a FastAPI service with SQLite, a server-rendered admin console and a Chromium MV3 extension, running as one Docker Compose service.

The model is an ensemble of a HistGradientBoostingClassifier over 61 URL-only features and a character n-gram logistic regression model, blended in logit space with weight 0.4 on the numeric component. The URL scheme and `www.` prefix are excluded from both components after the audit in `docs/MODEL_AUDIT.md`. The dataset has 414,931 rows captured on 17 December 2026: 211,085 benign and 203,846 phishing, from OpenPhish (88), Phishing.Database active full URLs (90,000), JPCERT/CC monthly phishing reports (50,000), the PhiUSIIL labelled research dataset (13,758), the PhreshPhish real-world dataset (210,000: 160,000 benign and 50,000 phishing page URLs), linked pages from Tranco sites (11,085) and Tranco root URLs (40,000). The split is by registrable domain at 70/15/15, giving 289,520 training, 62,807 validation and 62,604 test rows. Thresholds are 0.22 for suspicious and 0.47 for phishing. On the test split, precision is 0.9634, recall 0.9685, F1 0.9659 and ROC AUC 0.9948, with a confusion matrix of [[30677,1134],[970,29823]], a false positive rate of 3.56 percent and a false negative rate of 3.15 percent. Validation F1 is 0.9677. Benign root pages had 0 false positives (0 of 8,817); benign pages with a path had 1,134 of 22,994 flagged (4.93 percent). The risky band (suspicious or worse) flags 2,843 of 31,811 benign test URLs and 30,468 of 30,793 phishing test URLs.

A post-processing guard downgrades block-level scores on the 10,000 most visited domains to a warning unless a hard signal fired (IP host, punycode, brand lookalike or a known shortener). On the final test split it cuts blocked benign pages from 1,134 to 817, or 3.56 percent to 2.57 percent, and from 29,823 to 29,430 blocked phishing pages, moving 393 of them to a warning. The guard is enabled by default and can be switched off with `PHISHGUARD_POPULAR_DOMAIN_GUARD=0`.

Verdicts are explained by local feature perturbation against a benign reference, with feature-specific plain-English templates and a rule fallback that guarantees at least two reasons for risky verdicts.

The API uses key authentication with admin and extension roles, per-key and failed-auth rate limiting, a TTL cache keyed by model version and normalized URL, allow and block lists checked before the cache with allow winning, single and bulk checks (up to 50 URLs, charged per URL), verdict history and staff reports, and JSON errors. `GET /metrics` exposes Prometheus counters to the admin key. The admin console uses a signed HttpOnly session cookie with CSRF protection and covers the dashboard, verdicts with reasons, period filtering and CSV export, flagged domains, lists, reports, model versions with candidate metrics and activation, the audit log and the extension zip. Retraining runs from public feeds or a cached snapshot plus console feedback from allow entries, block entries and reviewed false positives, writes candidates under models/candidates, shows metrics before activation, clears the cache on activation, never auto-activates and allows an archived version to be reactivated for rollback; it was verified locally with an offline v2 candidate. The CLI also provides `gen-keys`, `import-blocklist`, `prune`, `backup` and `models`. Production mode refuses the published demo keys and session secret, hides `/docs` and `/openapi.json`, and the container runs read-only with all capabilities dropped and `no-new-privileges`.

## What I did

- Verified the Docker image and container locally: it starts healthy on 127.0.0.1:8000 with SQLite and model volumes, and the demo seed of 2 list entries, 9 checks and 3 reports is idempotent on a second run.
- Ran API smoke checks for safe, suspicious and phishing samples, the allow override, the report flow, the extension zip and admin login with the console pages.
- Completed the security pass, the retraining and activation path, and the test, lint, typecheck and build runs.
- Built the release zip and the extension zip. The release zip contains the code, trained model and metadata, the dataset snapshot, docs, tests, extension, Docker files and pinned requirements, and excludes local state and candidate artifacts.
- Verified a clean install from the release zip in a separate Compose project: the container built, started healthy on a different port, answered the health check, seeded the demo data and served the admin login. With a warm Docker build cache the build and start took 13 seconds, and 56 seconds from `docker build --no-cache`.
- Completed an independent audit of the API, console, extension, model explanations, security and packaging. Fixed the confirmed findings: console cache headers, query strings in access logs, stale threshold examples, missing security script, retraining test claim, list actions on flagged domains, model-page test rows, audit detail rendering, reviewed-report dismissal, extension console-origin exemption, false brand accusations in explanations and duplicate reasons.
- Added deterministic safeguards for canonical impersonations that the model alone scored as safe: digit-substituted brand lookalikes, punycode brand imitations, brand names outside their domain on a high-risk TLD, and raw IP hosts. Known URL shorteners are capped at a warning so users can continue after reading the reasons.
- Final verification: 282 tests pass in `pytest -q` plus 21 extension logic tests in Node, and `ruff` and `mypy` are clean (see `docs/VERIFICATION.md`). Rebuilt the image and both zips after the final edits, then installed the final release zip in a separate Compose project, seeded demo data and signed in to the console.
- Reviewed false positives and left the limitation documented: deep benign reference and documentation paths such as docs.python.org/3/library/index.html, long Stack Overflow question paths, outlook.office.com/mail/ and mail.google.com/mail/u/0/ can be flagged, and the allow list is the mitigation.
- Summarised the product and the verified numbers in this report.

Known limitations: deep benign documentation paths can be false positives, bare phishing domains were excluded from training, and public feed labels carry noise.

## What I learned or what blocked me

- Splitting by registrable domain changed the picture compared with a random split, and excluding bare phishing domains plus adding capped homepage links, filtered deep benign URLs, additional public phishing sources and a character n-gram blend raised held-out test F1 from 0.903 to 0.9834. A later data audit showed `uses_https` and `is_www` were feed-format artefacts: the scheme and `www.` prefix were removed from both model components, which gave F1 0.9752 on the old snapshot; after the real-data rework (PhreshPhish replacing Faizann) the final bundled model scores test F1 0.9659 with fewer false positives on real https deep links (see `docs/MODEL_AUDIT.md`).
- Explainability had to be built into the verdict path rather than added on top, which is why the rule fallback exists.
- The cache key, the allow-before-cache ordering and explicit activation are small decisions that prevent wrong verdicts after a model swap or a list edit.

## Follow-up

- The known false-positive cases and the allow-list explanation are documented in `docs/MODEL_CARD.md` and `docs/MODEL_AUDIT.md`.

## Link to work so far

Repository link: https://github.com/Yash-Awasthi/phishguard
