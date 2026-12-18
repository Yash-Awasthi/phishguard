# Requirements

Project: **PhishGuard** — phishing link checker service with browser extension and admin console.

Version: 1.0.0. Status: baseline for the five-day build (16–22 December 2026).

## 1. Problem

Staff at small firms click links in email and chat all day. Most phishing that reaches them is a lookalike login page. A client's IT admin needs one installable product that:

- checks a link before a staff member opens it;
- explains the verdict in plain English, not just a score;
- lets the admin see every check, correct mistakes through allow and block lists, receive staff false-positive reports, and inspect which model is active;
- retrains from new labelled data and public feeds, showing the new model's metrics before anyone activates it.

A notebook model is not a deliverable. The product must install on a clean machine from the README and work end to end.

## 2. Users and jobs

| User | Job to be done | Success signal |
| --- | --- | --- |
| Staff member (browser extension) | "Check this link before I open it. If it is risky, tell me why and let me report a mistake." | A risky link opens a warning page with at least two plain-English reasons. A safe link opens normally. |
| IT admin (admin console) | "Show me what was checked, what was blocked and why; let me allow or block domains, handle false-positive reports, and manage models." | Every verdict has timestamp, user and reasons. Lists and reports take effect immediately. |
| Reviewer / evaluator | "Install from the README, run sample and new data, verify the model quality claim." | Clean install in under 15 minutes; held-out test F1 >= 0.92; model card reports precision, recall and confusion matrix. |

## 3. Scope

### In scope (version 1.0.0)

- URL validation and feature extraction from the URL alone: length, entropy, suspicious tokens, brand lookalikes by edit distance, TLD signals, IP hosts, punycode, ports, encoding and symbol counts.
- Trained scikit-learn classifier with a held-out test set, versioned model artifacts and a model card.
- Per-URL explanations: local feature contributions converted to plain-English sentences.
- REST API with API-key authentication, per-key rate limiting, response caching and list overrides.
- Allow list and block list management by domain; allow list takes precedence over block list and over the model.
- Chromium Manifest V3 extension: link-click checks, right-click link checks, popup URL check, warning page with reasons, false-positive report submission, options page.
- Server-rendered admin console: dashboard, verdict history and detail, top flagged domains, list management, report queue, model version and metrics page, candidate activation.
- Retraining command that combines cached public feed data, bundled snapshot data and console feedback, stores a candidate model, and requires explicit activation.
- SQLite persistence inside a single FastAPI service, Docker image and Docker Compose stack.
- Automated tests, health endpoint, structured logs, sample data and a clean-install checklist.
- Documentation: README, model card, architecture, API, data model, security, testing, demo walkthrough, daily reports and CHANGELOG.

### Optional stretch (only if time permits after core acceptance)

- [x] Optional stretch implemented: safe page fetch in a separate sandboxed headless-browser service (`sandbox/`), disabled by default. Enable it with the `page-fetch` Compose profile and `PHISHGUARD_PAGE_FETCH_URL` (see `docs/OPERATIONS.md`, section 10). The product is fully usable without it and the default install stays URL-only.

### Out of scope

- Email gateway integration.
- Fetching pages without a sandbox, or any page fetch on the default check path (the sandboxed fetch is opt-in and off by default).
- Taking down sites.
- Multi-tenant accounts, SSO, fine-grained RBAC beyond admin key versus extension key.
- Chrome Web Store publication (unpacked extension and packaged zip are included).

## 4. Functional requirements

### 4.1 Link checks

| ID | Requirement | Acceptance |
| --- | --- | --- |
| FR-01 | Accept an absolute `http` or `https` URL, up to 4096 characters. Reject other schemes, malformed URLs, control characters and empty input with a clear 400/422 error. | API tests cover valid, invalid, overlong and non-http inputs. |
| FR-02 | Normalize URLs deterministically: lowercase scheme and host, strip default ports and fragments, keep path and query. | Unit tests. |
| FR-03 | Extract the documented feature vector from the URL alone, without network access. | Feature tests for IP host, punycode, lookalike brand, suspicious tokens, entropy, TLD. |
| FR-04 | Return exactly one of `safe`, `suspicious`, `phishing` and an action of `allow`, `warn` or `block`. A block-level score on a Tranco top-10,000 domain is downgraded to a warning unless a hard signal fired (IP host, punycode, brand lookalike, shortener); the guard can be disabled with `PHISHGUARD_POPULAR_DOMAIN_GUARD=0`. | API tests; guard tests cover the downgrade, the hard-signal exemption and the disable flag; thresholds are configurable through environment variables. |
| FR-05 | Allow-list and block-list entries match the domain and all of its subdomains. Precedence is allow list, then block list, then model. | Override tests, including a domain on both lists. |
| FR-06 | Every verdict returns plain-English reasons. `phishing` and `suspicious` model verdicts always return at least two reasons. | Tests assert minimum two reasons for risky verdicts. |
| FR-07 | Cache model decisions by normalized URL and model version. Allow and block list checks happen before the cache so list changes take effect immediately. | Cache tests: second check hits cache; list change overrides cached verdict. |
| FR-08 | Log every check in verdict history with timestamp, user, URL, domain, verdict, action, source, score, reasons, model version and latency, including cache hits. | API and console tests. |

### 4.2 Authentication, rate limiting and validation

| ID | Requirement | Acceptance |
| --- | --- | --- |
| FR-09 | `/api/v1/*` endpoints require `X-API-Key`. Two roles exist: `admin` and `extension`. Admin key may call every endpoint; extension key may call check, report and self endpoints only. | 401 without key, 403 for wrong role; timing-safe comparison. |
| FR-10 | Checks and reports are rate limited per API key; login attempts are rate limited per client IP. Exceeded limits return 429 with `Retry-After`. | Rate limit test with a low configured limit. |
| FR-11 | Request bodies are validated with Pydantic models and capped at `PHISHGUARD_MAX_REQUEST_BYTES` (1 MiB) by a streaming check that also covers chunked uploads. Error responses use one JSON shape: `{"error": {"code", "message", "details"}}`. | Invalid body test, declared-length and chunked 413 tests. |
| FR-12 | The admin console uses a signed, HttpOnly, SameSite=Lax session cookie and CSRF tokens on state-changing forms. Admin API keys are never placed in console HTML or browser storage. | Console auth tests. |

### 4.3 Browser extension

| ID | Requirement | Acceptance |
| --- | --- | --- |
| FR-13 | Content script intercepts left clicks and middle-clicks on `http(s)` links and asks the service worker to check the URL before navigation, preserving new-tab intent for Ctrl/Cmd-click, middle-click and `target="_blank"`. Shift/Alt-clicks, non-http links, downloads and same-page anchors are left alone. | Extension logic review and browser smoke test. |
| FR-14 | Safe links navigate normally. `suspicious` and `phishing` links open the extension warning page, which shows target URL, verdict, score and at least two reasons. | Manual smoke test with sample URLs. |
| FR-15 | Warning page can submit a false-positive report tied to the verdict ID and shows success or a clear error. | API report test and smoke test. |
| FR-16 | Popup checks a typed URL or the current tab URL and shows verdict, score and top reasons. | Smoke test. |
| FR-17 | Right-click on a link offers "Check link with PhishGuard"; risky links open the warning page and safe links show a notification. | Smoke test. |
| FR-18 | Options page stores API base URL, extension API key, staff email and enabled state in `chrome.storage.local`; "Test connection" reports success or a specific failure. | Smoke test. |
| FR-19 | API failure during a click check shows the extension error page with the target URL instead of silently failing open. | Smoke test or code review. |

### 4.4 Admin console

| ID | Requirement | Acceptance |
| --- | --- | --- |
| FR-20 | Admin signs in at `/admin/login` with the admin key and can sign out. | Console tests. |
| FR-21 | Dashboard shows total checks, checks in the last 24 hours, count of suspicious/phishing verdicts, open reports, active model version, recent verdicts and top flagged domains. | Console tests. |
| FR-22 | Verdict history is filterable by verdict, domain/URL/user text and supports pagination; detail view shows all reasons and the feature snapshot. | Console tests. |
| FR-23 | List management adds and removes allow and block domains, validates input, rejects an entry that conflicts with the other list, and records who made the change. A block-list add for an allow-listed domain gives a clear conflict message. | Service and console tests. |
| FR-24 | Report queue lists staff false-positive reports with verdict context, allows status changes `open` → `reviewed` / `dismissed` and a one-click "Allow domain and mark reviewed" action. | Report tests. |
| FR-25 | Top flagged domains page lists domains with suspicious or phishing verdicts, counts and last-seen time, with actions to block or allow. | Console tests. |
| FR-26 | Model page shows active version, thresholds, test metrics, confusion matrix, dataset sources, feature importances and the candidate list with metrics and an Activate button. | Console tests. |
| FR-27 | Activating a candidate validates its artifact, switches the active model, archives the previous one, invalidates the model cache and writes an audit log entry. | Retrain/activation test. |
| FR-28 | Admin can download the packaged extension zip from the console. | Console route test. |

### 4.5 Model and retraining

| ID | Requirement | Acceptance |
| --- | --- | --- |
| FR-29 | Train a scikit-learn classifier on public phishing feeds (OpenPhish, Phishing.Database), a public top-sites list (Tranco) and optional key-gated PhishTank data; split by registrable domain to avoid train/test leakage. | Training script and model card. |
| FR-30 | Held-out test set reaches at least 0.92 F1. Model card reports precision, recall, F1, confusion matrix, dataset sources, split sizes, threshold and known weaknesses. | Evaluation test asserts F1 and metric fields. |
| FR-31 | Explanations use per-URL local feature contributions against a benign reference profile; top positive contributions become sentences, with rule-based factual fallbacks so risky verdicts always have two reasons. | Explanation tests. |
| FR-32 | `python -m phishguard.cli retrain` builds a new candidate from public feeds (live or cached) plus console feedback (allow list, block list, reviewed reports), stores metrics and artifact, and does not activate it automatically. | Manual checklist run with `retrain --offline`; active version unchanged until activation is covered by tests. |
| FR-33 | `python -m phishguard.cli activate <version>` exists for headless activation and uses the same activation path as the console. | CLI/API test. |

### 4.6 Operations and packaging

| ID | Requirement | Acceptance |
| --- | --- | --- |
| FR-34 | Docker Compose starts the service, persists SQLite and models in named volumes and exposes `http://localhost:8000`. | Clean install test. |
| FR-35 | `/health` returns status, database connectivity, active model version and uptime without authentication; logs are structured single lines with request method, path, status and latency. | Health and logging tests. |
| FR-36 | Sample data and a seed command load representative verdicts, reports and list entries into an empty database for evaluation. | Seed test. |
| FR-37 | Packaged extension zip is reproducible by a script and downloadable from the console. | Packaging test. |

## 5. Non-functional requirements

| ID | Requirement |
| --- | --- |
| NFR-01 | Clean install on a machine with Docker and Chromium from the README in under 15 minutes. |
| NFR-02 | Check latency under 100 ms at p95 for cache hits and under 250 ms at p95 for model misses on a typical laptop (single process, CPU). |
| NFR-03 | The service must start with no network access; training and retraining are the only features that need outbound network. |
| NFR-04 | No real secrets, API keys, personal data or live phishing pages are committed. Example keys are local-only and clearly marked. |
| NFR-05 | Logs must not contain API keys. Reporter emails are stored only when the staff member supplies one. |
| NFR-06 | The UI must have consistent labels, helpful empty states, visible errors and no placeholder or unfinished text. |
| NFR-07 | Python 3.12 runtime; Chromium MV3 extension; SQLite; no native build steps required by the reviewer. |
| NFR-08 | Code is organised by responsibility, typed where it matters, and every non-obvious choice is documented. |

## 6. Data and safety constraints

- Training data comes from public feeds and public URL datasets. No page is visited during data collection or training, and no page is visited during a check unless the optional sandboxed page fetch is explicitly enabled.
- The API app process never fetches the submitted URL. The optional sandboxed page fetch is implemented and disabled by default; when `PHISHGUARD_PAGE_FETCH_URL` is set, the separate unprivileged sandbox container opens the URL with a strict timeout and returns only derived signals, never HTML (see `docs/OPERATIONS.md`, section 10).
- Phishing URLs in docs, sample data and tests use either real public-feed entries marked as such (never opened) or reserved `.example` / `.test` names. No live phishing page is opened by the build or test suite.
- Reporter email addresses and admin notes are the only potentially personal data stored. They are visible only in the authenticated admin console.

## 7. Acceptance mapping

| Brief check | Where satisfied |
| --- | --- |
| Reviewer installs using only the README in under 15 minutes | README quick start, Docker Compose, extension zip, seed command, `docs/TESTING.md` clean-install checklist |
| Runs on included sample data and new data | `data/sample/`, `python -m phishguard.cli seed-demo`, live check API and UI |
| Held-out F1 >= 0.92 and model card has precision, recall, confusion matrix | `models/phishguard-v1.meta.json`, `docs/MODEL_CARD.md`, `tests/test_model.py` |
| Clicking known phishing URL warns with at least two plain-English reasons | Extension content/background/warning flow; explanation tests |
| Allow-listed domain is never blocked | Precedence in `services.check_url`; override tests |
| Admin console shows every verdict with timestamp, user and reasons | Verdicts list and detail pages; API tests |
| Staff false-positive report appears in console | Report form on warning page; reports page and tests |
| Complete, working, no placeholders | End-to-end tests and clean-install run |

## 8. Assumptions and open questions

- Single organisation per deployment. The admin key and extension key belong to that organisation.
- Staff identity comes from the optional `X-User-Email` header set in extension options; otherwise the recorded user is `extension` or `admin`.
- The API runs as one process. In-memory cache and rate-limit state are per process; running multiple workers would need a shared store, which is documented as a limitation.
