# Changelog

This project follows the format of Keep a Changelog, and its versions follow semantic versioning.

## [1.0.0] - 2026-12-16

### Added

- Output-based page signals via the optional sandboxed page fetch (`sandbox/`, off by default, so a standard install stays URL-only): a separate unprivileged Chromium container with JavaScript disabled, a strict timeout, private/loopback/link-local target refusal and derived-signals-only responses. A password form posting off-site raises a verdict; hidden iframes, page titles and failed statuses add plain-English reasons. HTML is never returned, stored or logged. Signals are kept in `verdicts.page_signals_json` (added to existing databases on startup) and shown on the verdict detail page. Configure with `PHISHGUARD_PAGE_FETCH_URL`, `PHISHGUARD_PAGE_FETCH_TIMEOUT_SECONDS`, `PHISHGUARD_PAGE_FETCH_TOKEN` and `PHISHGUARD_SANDBOX_TOKEN`.
- `phishguard --version` prints the release, and the console dashboard shows the running version and process uptime.
- FastAPI REST API serving the classifier and the console, with key authentication for two roles: admin and extension.
- Per-key, per-key-fingerprint rate limits, failed-auth throttling, a TTL decision cache, and verdict history retrieval.
- Allow and block list overrides, where an allow entry wins over a block entry and over the model verdict.
- Staff false-positive reports accepted over the API and reviewed in the console.
- A single JSON error envelope for all API failures, plus request logging and `X-Request-ID` correlation.
- Explainable ensemble classifier combining HistGradientBoostingClassifier over 61 numeric features with a character n-gram TF-IDF logistic regression model, blended in logit space. The URL scheme and `www.` prefix are excluded from features and text input after the data audit in `docs/MODEL_AUDIT.md` showed them to be feed-format artefacts, not phishing signals.
- Training snapshot of 414,931 rows: 211,085 benign and 203,846 phishing, drawn from OpenPhish, Phishing.Database full URLs, JPCERT/CC monthly phishing reports, the PhiUSIIL research dataset, the PhreshPhish real-world dataset (160,000 benign and 50,000 phishing page URLs, replacing the Faizann historical source), Tranco top sites and bounded homepage links.
- Grouped 70/15/15 split by registrable domain, so no domain appears in more than one split.
- Held-out test results: F1 0.9659, precision 0.9634, recall 0.9685, accuracy 0.9664, ROC AUC 0.9948, false positive rate 3.56%, false negative rate 3.15% (after removing the scheme and `www.` artefacts and replacing invented-scheme benign rows with real PhreshPhish pages; see `docs/MODEL_AUDIT.md`).
- Decision thresholds of 0.22 for suspicious and 0.47 for phishing, with a risky-band rule requiring validation precision and recall of at least 0.95.
- Popular-domain guard: a block-level score on a Tranco top-10,000 domain is downgraded to a warning unless a hard signal (IP host, punycode, brand lookalike, shortener) fired. On the final test split it cuts blocked benign pages from 1,134 to 817 (3.56% to 2.57%) and keeps 29,430 of 29,823 blocked phishing pages blocked. Disable with `PHISHGUARD_POPULAR_DOMAIN_GUARD=0`.
- `scripts/evaluate_variants.py` A/B evaluation of blend weights and thresholds, with results in `docs/reports/ab-evaluation.md`.
- `tests/test_adversarial.py` covering malformed and hostile URLs, negation and boundary samples, allow-list precedence, CSV formula injection, stored XSS, auth and path traversal, login lockout, HSTS, production docs gating and the popular-domain guard.
- `POST /api/v1/check/bulk` for up to 50 URLs per request with per-URL results, error entries and per-URL rate-limit cost.
- `GET /metrics` Prometheus text endpoint restricted to the admin key.
- Console verdict history period filter and CSV export at `/admin/verdicts.csv`.
- CLI commands `gen-keys`, `import-blocklist`, `prune`, `backup` and `models` alongside `build-data`, `train`, `retrain`, `activate` and `seed-demo`.
- `docs/OPERATIONS.md` covering credentials, backups, retention, monitoring, list imports, model operations, upgrades and uninstall.
- MIT `LICENSE` and GitHub Actions CI workflow running tests, lint and typecheck.
- Security headers including HSTS on HTTPS, production hiding of `/docs` and `/openapi.json`, and refusal to start with published demo credentials when `PHISHGUARD_ENV=production`.
- Deterministic safeguards that raise the verdict for raw IP hosts, digit-substituted brand lookalikes, punycode brand imitations and brand names outside their domain on high-risk TLDs, and cap known URL shorteners at a warning.
- Local explanations computed by feature perturbation against a benign reference.
- Feature-specific plain-English reason templates, plus a rule fallback so every risky verdict includes at least two reasons.
- Server-rendered admin console with login on a signed HttpOnly session cookie and CSRF protection.
- Console pages for the dashboard, verdict list and detail views, flagged domains, allow and block lists, and reports with an allow action.
- Console model management: versions, candidate metrics, activation, rejection and rollback of archived versions, and an audit log.
- Extension zip download from the console, with empty and error states on every page.
- Chromium MV3 extension with content-script click interception behind an enable toggle.
- Extension right-click link check, popup for manual URL checks, and an options page.
- Extension warning page that offers continue for suspicious verdicts and no continue for phishing, plus a safe-open badge and a packaged zip.
- False-positive report form in the extension.
- Retraining from public feeds or the cached snapshot, plus console feedback built from allowed domains and reviewed false positives.
- Candidate artifacts under models/candidates, with metrics displayed before activation and never auto-activated.
- Activation from the CLI, console or API, each clearing the decision cache and writing an audit entry.
- Dockerfile with a non-root user, pinned requirements.lock and a healthcheck; Compose runs read-only with a tmpfs `/tmp`, all capabilities dropped and `no-new-privileges`.
- Compose stack with SQLite and model named volumes bound to 127.0.0.1.
- Demo seed data and local demo keys in `.env.example`, refused outside development and test mode.
- Tests for features, explanations, lists, cache, the API, the admin console, the training pipeline and maintenance CLI, including a model quality gate at held-out F1 of at least 0.92.
- Console accessibility: skip link, labelled form fields, table headers with `scope="col"`, `aria-current` on the active section, live regions for status messages, visible focus rings and empty states with a next action.
- Metrics for request latency by route group, decision-cache hits and misses, cache size and rate-limit rejections.
- `phishguard_model_threshold{band}` exposes the live suspicious and phishing cutoffs so a stale stored threshold or an environment override is visible in one scrape.
- `phishguard_app_info{version}` lets a dashboard show which release each instance runs, so a partial rollout is visible next to the model version.
- `scripts/red_team_probe.py` replays 32 hostile and benign vectors against a running instance and fails on any status, verdict or reason mismatch; results are in `docs/reports/red-team.md`.
- `scripts/load_test.py` for a repeatable HTTP load baseline against a running instance.
- Lint and typecheck configuration.
- Documentation for requirements, architecture, data model, API, security, testing, model card, five-day plan, demo walkthrough and daily reports.

### Changed

- Training data excludes bare phishing domains, because they overlap lexically with benign home pages and teach the wrong signal.
- Benign homepage links are capped per site and deep benign URLs are added from a filtered historical dataset to reduce path false positives.
- Conflicting labels across sources are dropped instead of being resolved by source order.
- Threshold selection uses validation F1 plus risky-band precision and recall instead of a single global score.
- Console login attempts count failures only and a successful sign-in clears the client bucket.
- Extension options and defaults use `127.0.0.1`; the options page warns about demo keys and confirms destructive resets.

### Fixed

- Training contamination from bare phishing domains, benign homepage links, sparse deep benign paths and conflicting source labels, which had inflated scores on page-like URLs or made ordinary deep links look risky.
- Score-only threshold picking, replaced with validation-driven selection so the suspicious and phishing bands keep usable precision and recall.
- Tautological test assertions, duplicate report email error codes, dead helper functions and oversized numeric path parameters that could raise server errors instead of returning not found.
- Single-URL checks took about 680 ms because each request paid the OpenMP thread pool start-up for one row of inference. The serving process now defaults the numeric libraries to one thread: p50 check latency is about 23 ms and a 50-URL bulk request about 0.7 s on the same machine.
- Thresholds stored by an older install overrode a retrained bundled artifact, so the served bands could disagree with the model card. Startup now refreshes the active row from the artifact metadata and records a `model.refresh` audit entry.
- Retraining feedback took the oldest 2,000 list entries and reviewed reports, so an install with a long history would ignore its most recent corrections. The cap now keeps the newest entries.
- False-positive reports could be filed against `safe` verdicts, which filled the review queue with links that needed no correction. The API now returns `422 report_not_applicable` and the extension only offers the form on warn and block pages. Reports already stored against a safe verdict show a dismiss-only card.
- The flagged-domains page offered allow and block buttons for IP hosts, which the list validator always rejects. Those rows now say the host cannot be listed, and removing a list entry records the domain rather than a row number in the audit log.
- The warning page repeated the host on every link, so the userinfo warning (`https://paypal.com@evil.example/`) lost its emphasis. The host line now appears only when the written URL hides the site a browser opens.
- The model page read a dataset field that the metadata never stores, so Training rows showed a dash. It now shows the actual train and validation split sizes, and the dashboard shows the service version and uptime next to the cache counters, with every summary card linking to the matching filtered view.
- A one-URL bulk check was charged twice because the limiter clamps an extra cost of zero to one; single-URL batches now cost one unit like a plain check.
- `retrain --version` now validates the version name before building the candidate path, so a name containing path separators is rejected instead of writing outside `models/candidates`.
- Allowing the domain of a report filed against a safe verdict is refused with `422 report_not_applicable`, matching the console's dismiss-only card.
- The extension's connection test now rejects the admin key and explains a degraded `503` health response, and the options page requests host access directly from the click so the browser prompt is not dropped.
- Console `next` redirects reject duplicate slashes, backslashes and `..` segments, closing an open-redirect bypass through browser path normalization.
- The verdict CSV export defaults to all time like the verdict page instead of last 30 days, and the reports page counts every report rather than the latest 200.
- List-domain validation rejects numeric shorthand hosts (`127.1`), zero-width characters and C1 controls; domain matching ignores empty entries; e-mail validation rejects control characters and consecutive dots.
- The body-limit `413` response now shares one request ID with the request log, and failed key guesses on `/metrics` count toward the failed-auth throttle.
- `seed-demo` writes its sample verdicts and reports in one transaction, so a failure halfway cannot leave a database that skips the remaining rows on retry.
- `scripts/make_release.py` includes `LICENSE`, fails when a required file or directory is missing, and writes entries with fixed timestamps; `scripts/red_team_probe.py` reports an unreachable service instead of a traceback; the red-team vectors run in the pytest suite.
- Fixed a stray brace in the console stylesheet and hardened model and verdict templates against partial stored metadata.
- Console POST handlers run their database and model-activation work in the threadpool so one slow request cannot stall the event loop.
- Added a Node test harness for extension logic (`tests/extension/test_extension.cjs`, 21 tests) and wired it into CI.
- CLI hardening: `train` validates the version name and names the artifact after it; `gen-keys --write` no longer leaves blank lines between appended keys; `prune` requires `--days` of at least 1 and refuses a missing database; `import-blocklist` rejects a negative `--limit`.
- Retraining feedback ignores list kinds other than allow and block and keeps one row per domain when both lists mention it; snapshot loading skips rows with a missing label cell instead of raising `TypeError`.
- Packaging writes cross-platform deterministic extension zips and the extension packaging script reports a missing manifest cleanly; the load script validates its flags.
- CI now verifies `requirements.lock` matches `uv.lock`, builds and checks the release zip contents, and smoke-tests the built container's `/health`.
- Removed duplicate console XSS and login-lockout tests; added a `/health` model-version assertion after activation, CLI `models`/`activate` tests, and a `--repeat-urls` mode plus bulk `X-Cache-Hits` reading in `scripts/load_test.py`.
- A rejected bulk check now refunds the unit already charged by the auth dependency, so a throttled batch does not consume budget; list-report allow is serialized with the list lock; `_safe_next` rejects control characters; malformed non-dict model metadata no longer crashes the model page; fixed the block-list remove aria-label and `evaluate_variants.py` text-model guard.
- `/metrics` applies the admin API rate limit to valid admin keys; email validation rejects leading/trailing dots and hyphen-edged domain labels; console error responses always render HTML regardless of `Accept`; added a malformed-metadata model page test.
- `scripts/red_team_probe.py` checks `/health` reports `ok` with an active model before replaying the vectors and accepts a `--timeout` flag.
- Added tests that documented CLI commands in `docs/OPERATIONS.md` parse with the CLI parser and that `/admin/verdicts` search treats `%` and `_` literally.
- Documented restore steps now remove stale WAL sidecar files before copying a backup over the live database.
- README troubleshooting now covers read-only container maintenance commands, the admin-key prefix guard and the extension/smoke test commands.
- JSON log fields can no longer overwrite the core `ts`/`level`/`message`/`logger` keys.
- Added tests that the console extension zip byte-matches every file in `extension/` and that the options connection test sends nothing for an admin key.
- Added tests that audit detail values are HTML-escaped and that documented API error codes exist in the source.
- Dashboard shows an explicit explanation when no active model is loaded, and the Open reports card links to the open filter; release packing sets a fixed `create_system` and tests its required-path guard.
- Candidate cards tolerate partial or missing test metric keys instead of rendering blank cells or failing the delta line.
- Daily report and verification counts updated to the current 282 pytest and 21 extension tests.
- The warning page opening-host hint no longer appears spuriously for URLs with an explicit default port such as `http://example.com:80/`.
- Extension options reject any admin-role key (`pg_admin_` prefix), not only the demo key, and apply the same stricter staff-email check as the server. The connection test refuses an admin key before sending it.
- Added `scripts/smoke_local.py` for a quick in-process end-to-end check (seed, health, one phishing verdict, console login) and wired it into CI.
- Added a version-literal sync test across `extension/manifest.json`, `pyproject.toml`, `config.py` and `docker-compose.yml`.
- Audit list tolerates non-dict `detail_json` rows; report and list notes reject control characters at validation.
- Report action forms preserve the current status filter in their `next` redirect.
- `load_row_model` tolerates non-dict stored metadata instead of failing on `dict()`.
- Added tests for console focus/placeholder CSS rules and HTML error rendering for `/admin` paths when the client sends `Accept: application/json`.

### Security

- The admin key is never exposed to the browser; console access uses a signed HttpOnly session cookie.
- CSRF tokens are required on every console mutation.
- The content security policy excludes inline script and style.
- Per-key rate limits apply to API traffic, failed API key guesses are throttled per client address, and failed console sign-ins are limited per client address.
- Request bodies larger than `PHISHGUARD_MAX_REQUEST_BYTES` (1 MiB by default) are rejected with `413` before parsing. The check streams the body, so a chunked upload without `Content-Length` is capped rather than buffered whole.
- Links carrying a userinfo section, such as `https://supplier.example@evil.example/`, and punycode labels written entirely in confusable letters, such as `xn--80ak6aa92e.com`, were scored safe. Both now raise a deterministic floor and appear in the reason list, because a browser opens the host after the `@` and a fully substituted label still spells a brand.
- URLs with raw invisible formatting characters, such as the bidirectional override `U+202E` that makes a link render as a different address, are rejected as `invalid_url`. Browsers percent-encode these characters, so the form a user actually sends is still checked normally.
- Production mode refuses published demo keys and the demo session secret, hides the API explorer, and sends HSTS on HTTPS requests.
- Every privileged change is written to the audit log.
- Services bind to 127.0.0.1 by default, and warnings are shown when demo keys or the demo session secret are in use.

### Known limitations

- Classification uses URL text only by default: the model never fetches, renders or inspects a page and uses no DNS, WHOIS or certificate signal. The optional sandboxed page fetch (off by default) runs in a separate container and adds derived page signals such as an off-site password form or hidden iframe; HTML is never returned or stored.
- Deep reference pages can be false positives, including docs.python.org/3/library/index.html, long Stack Overflow paths, outlook.office.com/mail/ and mail.google.com/mail/u/0/. The allow list is the mitigation.
- Public feed label noise and snapshot freshness remain open problems.
- Bare phishing domains are judged mainly by domain and TLD cues.
- Per-domain sampling caps campaign recall.


