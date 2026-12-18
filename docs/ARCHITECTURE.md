# Architecture

## 1. Overview

PhishGuard is one installable service plus a Chromium extension:

- **PhishGuard app** — FastAPI process containing the REST API, the check pipeline, the server-rendered admin console and static assets.
- **SQLite database** — verdict history, allow/block lists, staff reports, model versions, audit log.
- **Model artifacts** — a bundled active model and candidate models stored as joblib files with JSON metadata.
- **Chromium extension** — Manifest V3 service worker, content script, popup, warning page and options page.

A single process keeps the clean install simple: one port, one volume pair, no message broker, no separate frontend build. The admin console talks to the same application and database directly, so it does not need to embed an admin API key in the browser.

```mermaid
flowchart LR
    subgraph Browser["Staff browser"]
        CS[content.js\nlink click check] --> BG[background.js\nservice worker]
        POP[popup] --> BG
        OPT[options] --> BG
        BG -->|redirect on warn/block| WARN[warning.html]
        WARN -->|report false positive| API
    end

    subgraph Server["PhishGuard app (FastAPI, one container)"]
        API[REST API /api/v1] --> AUTH[Key auth + rate limit]
        AUTH --> SVC[Check service]
        SVC --> LISTS[(Lists)]
        SVC --> CACHE[TTL cache]
        SVC --> FEAT[Feature extractor]
        FEAT --> MODEL[Active model + local explanations]
        SVC --> DB[(SQLite)]
        ADMIN[Admin console /admin] --> SVC
        ADMIN --> DB
    end

    BG -->|POST /api/v1/check| API
    MODEL --> ART[(models/*.joblib + metadata)]
    ADMIN --> ART
```

## 2. Check pipeline

`services.check_url` is the single path used by the API, the extension and the console's sample/testing tools.

1. Validate and normalize the URL (`http`/`https`, length limit, strip fragment, lowercase host, drop default port).
2. Derive hostname, registrable domain and subdomain using the bundled public-suffix list (no network).
3. Check the **allow list**. A match on the hostname or a parent domain returns `safe` / `allow`, source `allowlist`. This happens before anything else.
4. Check the **block list**. A match returns `phishing` / `block`, source `blocklist`.
5. Look up the **model cache** keyed by `(model_version, normalized_url)`. On a hit, reuse the cached score, verdict, reasons and feature snapshot.
6. On a miss, extract features, run the active model, choose a verdict from the two thresholds, compute local explanations. If `PHISHGUARD_PAGE_FETCH_URL` is set, also request derived page signals from the optional sandbox container and apply them (off-site password form raises the verdict; page reasons are appended). Then cache the result.
7. Insert one row into `verdicts` with a fresh ID, timestamp, user and latency. Cached checks still create their own history row.
8. Return the verdict payload.

Precedence is deliberately **allow list > block list > model**. If a domain somehow exists on both lists, allow wins, which guarantees "an allow-listed domain is never blocked". The admin service prevents creating that conflict in the first place.

### Verdict mapping

| Model probability `p` | Verdict | Action |
| --- | --- | --- |
| `p < suspicious_threshold` | `safe` | `allow` |
| `suspicious_threshold <= p < phishing_threshold` | `suspicious` | `warn` |
| `p >= phishing_threshold` | `phishing` | `block` |

Threat score shown to users is `round(probability * 100)`. The active model's tuned thresholds are stored in the artifact and metadata (bundled v1: 0.22 and 0.47) and can be overridden through environment variables.

After threshold mapping, three post-processing rules adjust a model verdict. A shortener domain is never `phishing` and is capped at `suspicious`. A block-level score on a domain in the bundled Tranco top 10,000 list (`src/phishguard/reputation.py`, data file `src/phishguard/data/popular_domains.txt`) is downgraded to `suspicious` with a `popular_domain` reason, unless a hard signal fired: raw IP host, punycode, brand lookalike or shortener. Deterministic safeguards raise a score through `_hard_signal_floor` and are never lowered: raw IP hosts and URLs with a userinfo section before an `@` are at least `suspicious`, brand lookalikes are at least `suspicious`, and punycode labels that decode to a brand, including labels that swap every letter for a confusable character, are `phishing`. The popular-domain guard is controlled by `PHISHGUARD_POPULAR_DOMAIN_GUARD` and can be disabled for a deployment that prefers hard blocks.

### Optional page sandbox

A separate container (`sandbox/`, Compose profile `page-fetch`, disabled by default) opens one URL in headless Chromium with JavaScript disabled and returns derived signals only: status, final host, title, password-field and form counts, whether a form posts to another registrable domain, iframe and hidden-iframe counts, and external script hosts. It refuses private, loopback and link-local targets, applies the timeout (`PHISHGUARD_PAGE_FETCH_TIMEOUT_SECONDS`) and an HTML size cap, and never returns HTML. The app calls it over the internal network with `PHISHGUARD_PAGE_FETCH_TOKEN`; a fetch failure or timeout degrades to no page signals and never fails a check. Signals are stored in `verdicts.page_signals_json` and shown on the verdict detail page. See `docs/OPERATIONS.md` section 10.

### Caching

The cache is a thread-safe in-memory TTL map (`PHISHGUARD_CACHE_TTL_SECONDS`, default 300, max entries 5000). It stores only model results. List checks always run first, list mutations do not need cache invalidation, model activation clears the cache. The response header `X-Cache` is `HIT`, `MISS` or `BYPASS` (for list overrides). Cached verdicts contain newly generated verdict IDs and timestamps, so every check appears in history.

## 3. Model and explanations

### Features

Features are computed from URL text only. The model uses numeric counts, ratios, flags and distances:

- structure: URL/host/path/query lengths, path depth, query parameter count, subdomain count, dot/hyphen/digit counts in host, port, HTTPS, `www`;
- character composition: digit/letter ratio, entropy of URL/host/path, symbol counts (`@`, `%`, `=`, `&`, `_`, `~`, `+`, `!`, `$`), percent-encoding count, non-ASCII;
- host type: IP literal host, punycode, non-standard port, shortener domain, TLD risk tier;
- abuse language: count and presence of suspicious tokens such as login, verify, secure, account, update, password, wallet, billing, support;
- brand signals: minimum Levenshtein distance between the registrable domain label and a list of commonly impersonated brands, brand appearing in subdomain or path while absent from the registrable label, exact brand match;
- file/extension signals: risky download extension in path, double-slash redirect pattern, `@` in URL;
- label, path and query shape: site-label length, digits, hyphens, entropy, vowel ratio and consonant runs; host and path word counts and longest words; path digits, hyphens, underscores, dots and script-page extensions; query digit ratio, redirect-style parameters and longest value; TLD length and legacy TLD flag.

The extractor produces 61 numeric features in a fixed order. The URL scheme and `www.` prefix are excluded from every feature and from the text model input, because a data audit found them to be feed-format artefacts rather than phishing signals (`docs/MODEL_AUDIT.md`). Every feature has a stable name and a plain-English explanation template. See `src/phishguard/features.py`.

### Classifier

An ensemble of two scikit-learn components over the URL text:

- `HistGradientBoostingClassifier` over the 61 numeric features (non-linear interactions, `max_iter=700`, `learning_rate=0.05`, `max_leaf_nodes=63`, `min_samples_leaf=20`, `l2_regularization=1.0`, early stopping on a 10% internal validation split).
- A character n-gram model: `TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), max_features=200000, min_df=3, sublinear_tf=True)` feeding `LogisticRegression(alpha=0.25, max_iter=1000, solver="lbfgs")`.

The two probabilities are blended in logit space with weight 0.4 on the numeric component, chosen on validation ROC AUC from 0.1 to 0.7. The positive class is phishing. The text model adds lexical signal that numeric counts miss, while the numeric model keeps the decision grounded in explainable features.

Training performs a stratified group split by registrable domain (70/15/15 train/validation/test). Thresholds are chosen on the validation split; test metrics are reported once in the model card. The test F1 gate is 0.92.

### Local explanations

Global feature importance is not an explanation for one URL. For each request the model scores the real feature vector and a set of perturbed vectors. For feature `i`, the perturbation replaces only feature `i` with the benign reference value (median over the benign training rows). The local contribution is:

```
contribution_i = p(real URL) - p(feature_i replaced with benign reference)
```

A positive contribution means that feature raised the risk for this URL. All perturbations are scored in one batch. The top positive contributors with a non-trivial contribution become plain-English sentences, for example: "The link uses the risky top-level domain .xyz." or "The domain is 1 character away from the brand name paypal.".

If fewer than two positive contributions clear the threshold, the explainer adds factual rule-based reasons drawn from risky signals present in the same feature vector (for example IP host, punycode, suspicious words, `@` symbol, many subdomains). For source `allowlist` or `blocklist`, the list membership is the explanation.

### Versioning and activation

- Bundled v1 artifact: `models/phishguard-v1.joblib` with `models/phishguard-v1.meta.json`.
- First startup registers the bundled model in `model_versions` as `active`.
- A bundled artifact can be retrained in place under the same version. On startup, if the active row points at the bundled artifact and its stored thresholds or metrics no longer match the artifact metadata, the row is refreshed from the metadata and an audit entry `model.refresh` records the previous values. Without this, the row registered by an older install would keep overriding the new thresholds.
- `retrain` writes `models/candidates/<version>.joblib` and metadata and inserts a `candidate` row. It never changes the active model.
- Activating an archived version rolls back to it; the previously active version becomes archived.
- Console `/admin/model` and `POST /api/v1/admin/models/{version}/activate` call `CheckService.activate(version)` (which calls `ml.activate_model`): load and sanity-check the artifact, switch in memory, archive the old version, update DB and clear cache.
- Model metadata includes metrics, thresholds, dataset sources, split sizes and feature list so the console and model card do not depend on training-time globals.

## 4. Retraining

```mermaid
flowchart LR
    FEEDS[Public feeds\nOpenPhish, Phishing.Database,\nJPCERT, PhiUSIIL, PhreshPhish,\nTranco top sites + homepage links] --> BUILD[build dataset]
    SNAP[Bundled/candidate snapshot] --> BUILD
    CONS[(Console feedback\nallow/block lists,\nreviewed reports)] --> BUILD
    BUILD --> SPLIT[group split by domain]
    SPLIT --> TRAIN[train candidate]
    TRAIN --> EVAL[validation thresholds + test metrics]
    EVAL --> CAND[models/candidates + DB candidate row]
    CAND --> REVIEW[Admin reviews metrics]
    REVIEW -->|Activate| ACTIVE[active model switched]
    REVIEW -->|Ignore| KEEP[old model stays active]
```

The retrain command runs offline from the app's point of view. It fetches public sources when network is available, falling back to a cached snapshot when not. Console feedback is read from the database and appended to the dataset submitted to training:

- allow-list domains become benign rows (`https://<domain>/`);
- block-list domains become phishing rows (`http://<domain>/`);
- verdicts whose report is `reviewed` (not dismissed) become benign rows using the checked URL.

Feedback rows are capped as a share of the training set so a small number of list entries cannot swamp the public data, and duplicates are resolved with list labels taking priority. The dataset sources and counts used for each candidate are stored in its metadata.

## 5. Extension design

| File | Role |
| --- | --- |
| `manifest.json` | MV3 manifest, permissions, content script matches, options and popup pages. |
| `background.js` | Service worker. Owns API calls, configuration, context menu, same-tab navigation, badge feedback and warning handoff. |
| `content.js` | Captures left clicks and middle-clicks on `http(s)` anchors (Ctrl/Cmd-click and `target="_blank"` open a new tab after the check), asks the worker to check-and-open, shows an inline toast while the check runs. Shift/Alt-clicks, downloads and non-http links are left alone. |
| `popup.html`, `popup.js` | Quick check of current tab or a typed URL, inline verdict with reasons. |
| `warning.html`, `warning.js` | Warning/error page showing target, the opening host when the URL text hides it, verdict, score, reasons and the false-positive report form. |
| `options.html`, `options.js` | API base URL, extension API key, staff email, enabled toggle, connection test. |
| `icons/` | Locally generated shield icons. |

Click flow:

1. `content.js` intercepts a left click or middle-click on an `http(s)` link. It sends `{type: "pg:check-and-open", url, newTab}` to the worker and prevents default while the check runs; `newTab` is true for Ctrl/Cmd-click, middle-click and `target="_blank"`.
2. `background.js` calls `POST /api/v1/check` with the configured key and optional staff email. Links that point at the configured API origin are opened without a check, so console navigation is not intercepted.
3. If action is `allow`, the worker updates the current tab to the URL and briefly flashes `OK` on the badge.
4. If action is `warn` or `block`, the worker stores the check result under a random ID in `chrome.storage.session` and opens `warning.html?id=<id>` in a new tab. The warning page renders the result from session storage and offers the report form. Suspicious verdicts show a continue button; phishing verdicts do not.
5. If the API is unreachable or returns an error, the worker opens `warning.html?error=<id>` with the URL and a plain error message; it does not silently navigate.

The API key lives in `chrome.storage.local`, is never logged and is sent only to the configured API base URL. The content script never sees the key.

## 6. Admin console

Server-rendered Jinja2 templates rendered by the FastAPI app, styled with one local CSS file. No frontend framework, build step or CDN dependency, so the console works offline and starts instantly.

- Auth: `GET/POST /admin/login` compares the submitted key to the admin key, sets a signed session cookie (`HttpOnly`, `SameSite=Lax`, `Secure` when `PHISHGUARD_COOKIE_SECURE=1`). State-changing forms include a session CSRF token.
- `GET /admin` dashboard, `GET /admin/verdicts`, `GET /admin/verdicts.csv`, `GET /admin/verdicts/{id}`, `GET /admin/domains`, `GET /admin/lists`, `POST /admin/lists`, `POST /admin/lists/{id}/delete`, `GET /admin/reports`, `POST /admin/reports/{id}/status`, `POST /admin/reports/{id}/allow`, `GET /admin/model`, `POST /admin/model/{version}/activate`, `POST /admin/model/{version}/reject`, `GET /admin/audit`, `GET /admin/extension.zip`, `POST /admin/logout`.
- Flash messages are stored in the session cookie and rendered once. State-changing console routes offload their database and model work to the threadpool so one slow request cannot stall other requests.
- All database access goes through the same service functions as the API.

## 7. Authentication

Two static API keys configured through environment variables:

| Key | Role | Allowed API endpoints |
| --- | --- | --- |
| `PHISHGUARD_ADMIN_KEY` | `admin` | everything |
| `PHISHGUARD_EXTENSION_KEY` | `extension` | `/api/v1/me`, `/api/v1/check`, `/api/v1/check/bulk`, `/api/v1/reports` |

Keys are compared with `hmac.compare_digest`. They are sent in `X-API-Key` and never in URLs. The admin console uses the admin key only on the server side during login.

## 8. Storage and persistence

SQLite file at `PHISHGUARD_DB_PATH` (default `data/phishguard.db`). WAL mode and foreign keys enabled. Schema is created on startup from SQLAlchemy metadata. No migration tool is needed for v1 because the DB is created fresh; upgrading an existing DB across incompatible schema versions is a documented limitation.

Compose uses two named volumes:

- `pg_state` → `/app/state` (SQLite database)
- `pg_candidates` → `/app/models/candidates` (candidate artifacts created by retraining; the bundled model stays in the image)

The bundled snapshot, sample data and extension are copied into the image, so the service can start without any host bind mounts. Compose runs the container with a read-only root filesystem, so only `retrain --offline` (which writes to the `pg_candidates` volume) runs inside the container; `train` and `build-data` write to `models/` and `data/raw` and run on the host. A live `retrain` inside the container falls back to the bundled snapshot when the read-only filesystem rejects the download.

## 9. Observability

- `GET /health` returns `{"status":"ok","database":"ok","model_version":"...","uptime_seconds":...}`; status becomes `degraded` and HTTP 503 if the DB probe or active model fails.
- Each API request logs one JSON line: timestamp, level, event `request`, method, path, status, duration_ms, client role, request ID. No API keys, request bodies or URL query strings are logged.
- Admin actions are stored in `audit_log`.
- Cache hit/miss counts are exposed on the overview page through the service.

## 10. Technology choices

| Choice | Reason |
| --- | --- |
| Python 3.12 + FastAPI + Uvicorn | Brief suggestion; typed request validation, easy local explanations, one process for API and console. |
| scikit-learn HistGradientBoosting | Strong tabular baseline, fast CPU training, no GPU, small artifact. |
| SQLite + SQLAlchemy | Zero external service; named Docker volume gives persistence; simple clean install. |
| Jinja2 server-rendered console | No Node build, no CDN, works offline, one deployable artifact. |
| Vanilla JS MV3 extension | No bundler needed; files can be loaded unpacked or zipped directly. |
| Docker Compose | Single command start; named volumes; healthcheck. |

## 11. Known limitations

- In-memory cache and rate limits are per process, so multi-worker deployments would not share them.
- Static API keys have no per-user accounts or key rotation UI; rotation is an environment change and restart.
- The model uses URL text only; it cannot see page content, certificates, DNS history or who owns a domain. A legitimate-looking URL on a compromised host can pass, and a harmless URL with phishing-like words can be flagged.
- Training data is a snapshot of public feeds; newer phishing campaigns and new TLDs may be missed until retraining.
- Extension checks rely on the service being reachable; when it is down, staff see an error page rather than a verdict.
- Firefox and Safari are not packaged; only Chromium MV3 is supported.
