# Five-day plan

Project window: Wednesday 16 December 2026 to Tuesday 22 December 2026 (working days 16, 17, 18, 21, 22 December).

## End-to-end checklist

Every item below is implemented and verified locally.

- [x] Docs baseline exists: requirements, architecture, data model, API, security, testing, model card, plan, reports.
- [x] Repository scaffold, environment example, Docker Compose, pinned dependencies.
- [x] Training dataset collected from public feeds and top-sites list; baseline and final model trained; held-out F1 >= 0.92 (0.9659 after the real-data rework); model card written.
- [x] Features, local explanations and plain-English reasons implemented and tested.
- [x] API with key auth, rate limits, caching, allow/block overrides, reports and verdict history implemented and tested.
- [x] Admin console pages complete: login, dashboard, verdicts, verdict detail, flagged domains, lists, reports, model/versions, audit, empty/error states.
- [x] Browser extension complete: click interception, right-click check, popup, warning page, report form, options, icons, packaged zip.
- [x] Retraining command plus candidate review and activation flow working.
- [x] Tests, lint, typecheck and Docker build pass; clean install from the release zip verified.
- [x] README, CHANGELOG, model card, demo walkthrough and daily reports finished.
- [x] Release zip and extension zip scripts produce versioned artifacts.

## Work breakdown

### Day 1 — 16 December: data, baseline and skeleton

| Block | Work | Exit criteria |
| --- | --- | --- |
| AM | Finalise requirements and architecture; scaffold repository, env handling, DB models, health endpoint. | `docker compose up` serves `/health`; docs baseline committed. |
| AM | Data collection script for OpenPhish, Phishing.Database (full URLs, bare domains excluded) and Tranco top sites plus bounded homepage links, with cached snapshot fallback. | Snapshot file with source counts and checksums; no live phishing pages visited. |
| PM | Feature extractor and unit tests; baseline classifier with group split; first held-out metrics. | Feature tests pass; baseline F1 recorded honestly. |
| PM | Minimal `/api/v1/check` with key auth, model prediction and verdict persistence. | Curl check returns verdict with score and at least one reason; record in DB. |

### Day 2 — 17 December: final model, explanations, overrides, cache

| Block | Work | Exit criteria |
| --- | --- | --- |
| AM | Tune features/model; select validation thresholds; freeze bundled v1 artifact and metadata. | Held-out F1 >= 0.92; precision, recall, confusion matrix captured. |
| AM | Local contribution explainer with plain-English templates and rule fallbacks. | Risky verdicts always carry at least two reasons; tests for each template. |
| PM | Allow/block list service, precedence, conflict handling; TTL cache and history rows. | Override and cache tests pass; allow-listed domain can never be blocked. |
| PM | Reports API and rate limiting; error envelope. | API tests for auth, limits, reports, validation pass. |

### Day 3 — 18 December: extension and admin console

| Block | Work | Exit criteria |
| --- | --- | --- |
| AM | Extension manifest, background worker, content script click interception, warning page. | Risky sample URL opens warning page with two reasons; safe URL navigates. |
| AM | Popup, options page, right-click check, icons, error page, report form. | Manual smoke test on Chromium passes; zip builds. |
| PM | Admin console: login, dashboard, verdict history and detail, top domains. | All pages render with real data; empty states exist. |
| PM | List management, report queue actions, model page, extension download, audit. | Report submitted from warning page appears in console; activation UI works. |

### Day 4 — 21 December: packaging, security, tests, retraining

| Block | Work | Exit criteria |
| --- | --- | --- |
| AM | Dockerfile, Compose, volumes, healthcheck, sample data seed, release scripts. | Clean `docker compose up --build` works from fresh clone. |
| AM | Security pass: CSRF, headers, key handling, logs, input validation, extension permissions. | Security checklist reviewed; no secrets in repo. |
| PM | Retrain CLI using public feeds + cached snapshot + console feedback; candidate list and activation; optional sandboxed fetch if core is green. | Retrain test creates candidate, metrics visible, active unchanged until activated. |
| PM | Full test suite, lint, typecheck; fix defects. | All checks pass. |

### Day 5 — 22 December: polish, docs, clean install and release

| Block | Work | Exit criteria |
| --- | --- | --- |
| AM | False-positive review, threshold polish, warning copy polish. | Documented decisions in model card. |
| AM | README (install, configure, use, troubleshoot, uninstall), CHANGELOG, model card, final docs. | A person unfamiliar with the repo can follow README only. |
| PM | Clean-machine install test from README, release zip, demo walkthrough. | Timed install under 15 minutes; release zip contents verified. |

## Parallel workstreams

- **Product and docs**: README, docs, changelog, reports, demo walkthrough.
- **ML**: dataset snapshot → baseline → final model → explainer → retrain/activate.
- **Backend**: config/DB → features/services → API → admin console → tests.
- **Frontend**: extension → warning page → popup/options → admin CSS/pages → browser smoke tests.
- **Release**: Docker → packaging scripts → seed-demo → clean install → release zip.

## Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| PhishTank blocks anonymous CSV download | Weaker source diversity | Use OpenPhish and Phishing.Database (which aggregates several public feeds) as phishing sources; document the 403 honestly; keep the fetcher ready if PhishTank credentials are supplied. |
| Model learns source artefacts (root pages vs paths, TLD or path length) | Poor real-world usefulness | Group split by domain, exclude bare phishing domains, add capped benign homepage links, spot-check realistic benign URLs, document weaknesses in the model card. |
| Clean install fails on a fresh machine | Major scoring loss | Test from a fresh clone with only Docker and browser; avoid host Python/Node dependencies in quick start; pin dependencies. |
| Extension click interception breaks normal browsing | Bad UX | Only intercept left clicks and middle-clicks on http(s) links and keep new-tab intent; skip Shift/Alt-clicks, downloads and non-http links; show error page instead of silent failure; provide option toggle. |
| Time spent on optional sandboxed fetch delays core | Unfinished core | Core acceptance first; optional fetch only after tests, Docker install and console are green. |

## Model integrity rework (17 December 2026)

Data audit found the 0.9834 test F1 is partly a collection artefact, not phishing skill. Decisions recorded here so the reasoning is not lost; full evidence and numbers in `docs/MODEL_AUDIT.md`.

- Decided: treat the scheme (`uses_https`) and `www.` (`is_www`) as non-signals and remove them from the model (numeric features and text input), because they encode which feed a row came from, not phishing.
- Decided: stop inventing schemes in dataset construction (`_parse_faizann_benign` prepends `http://`; `_tranco_url` hashes a 25% http mix). Benign rows must carry the scheme the source actually recorded, or be dropped.
- Decided: evaluate honestly on the full test split, the https-only slice, the real crawled deep-link slice (`tranco_links`) and at realistic base rates; F1 at 50/50 prevalence is not the metric an admin experiences.
- Decided: pick the algorithm by measurement on the de-artefacted data (logistic regression, HistGradientBoosting, ExtraTrees, calibrated variant), not by default.
- Decided: benign deep links are the priority gap. Real Tranco homepage-crawl links are flagged at 15.68% (272 of 1,735) versus 0.34% for invented-`http://` Faizann rows. Fix the data before tuning the model.
- Resolved: Faizann was dropped and replaced by PhreshPhish (`phreshphish/phreshphish`, 160,000 benign and 50,000 phishing page URLs, capped at 10 per domain, bare-domain phishing rows excluded). Snapshot rebuilt to 414,931 rows and v1 retrained: test F1 0.9659, precision 0.9634, recall 0.9685, thresholds 0.22/0.47. Final sweep: blend weight 0.4 is best (test F1 0.9659); popular-domain guard cuts blocked benign 1,134 to 817 and keeps 29,430 of 29,823 blocked phishing pages; red-team 32 of 32.
- Open data items: Common Crawl index API still returns 502/504 from this network; PhreshPhish is now included, so no further dataset is needed for this round.

### Decision log

| Date | Decision | Evidence |
| --- | --- | --- |
| 17 Dec | Remove `uses_https` and `is_www` from the numeric vector and strip scheme and `www.` from the text input. | Cleaned run on the same split: test F1 0.9832 to 0.9751, real `tranco_links` benign flags 15.62% to 10.66%, https-only benign flags 4.33% to 2.97%. Still above the 0.92 gate. |
| 17 Dec | Stop inventing schemes in dataset construction; store `https://` for scheme-less source rows, document that the scheme is not a model input. | Faizann rows were forced `http://`, Tranco roots hashed 25% `http`; combined with `uses_https` as the #2 feature this created a 0.65 probability swing on the scheme alone. |
| 17 Dec | Pick the algorithm by measurement on the cleaned features. | Baseline and cleaned HistGradientBoosting results recorded; logistic regression and ExtraTrees queued. |
| 17 Dec | Carry out the real-data rework rather than stopping at cleaned features. | Cleaned features fixed the scheme and `www.` artefacts, but crawled deep links were still flagged at 10.66%; PhreshPhish adds real benign pages and replaces the invented-scheme source. |

### Blocked downloads and data gaps

- Common Crawl index API (`index.commoncrawl.org`) returns 502/504 from this network. Useful for real deep benign URLs across popular domains.
- Hugging Face `phreshphish/phreshphish` Parquet files (55-480 MB each) exceed the datasets-server row scan limit (300 MB). A direct file download or a smaller benign deep-link list would unlock realistic base-rate evaluation and more real https negatives.
