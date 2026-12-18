# PhishGuard 1.0.0

An explainable phishing link checker that combines a URL-text model with operator-maintained allow and block lists, exposed through a REST API, a Chromium MV3 extension and a server-rendered admin console.

## What it does

PhishGuard accepts a URL and returns a verdict of `safe`, `suspicious` or `phishing`, together with an action (`allow`, `warn` or `block`), a score, the source that produced the decision and a list of plain-English reasons. Every check is stored in verdict history, so an operator can review what was decided, why, and which model version or list entry was responsible.

The service runs as a single FastAPI process backed by SQLite through SQLAlchemy. The Docker Compose service is named `app`.

Three pieces share the same backend:

- **REST API** for programmatic checks and reports.
- **Chromium extension** (Manifest V3) that intercepts link clicks, adds a right-click check, offers a popup for pasted URLs and shows a warning page before risky destinations.
- **Admin console** rendered on the server, with dashboards, verdict history, flagged domains, list management, staff reports, model versions and an audit log.

The model works on URL text only by default: no page is fetched, rendered or inspected during a check, so a decision is fast and does not leak the destination's content to the checker. When the optional sandboxed page fetch is enabled (off by default), a separate unprivileged container adds derived page signals only and never returns or stores page HTML; see [Limitations](#limitations) and `docs/OPERATIONS.md`.

## Quick start (Docker)

The commands below are written for PowerShell 5.1.

Copy the example environment file and build the service:

```powershell
Copy-Item .env.example .env
docker compose up -d --build
docker compose ps
```

Confirm the service is healthy:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

Load the demonstration data (sample verdicts, lists and staff reports):

```powershell
docker compose exec -T app python -m phishguard.cli seed-demo
```

Follow the logs, and stop the service when finished:

```powershell
docker compose logs -f app
docker compose down
```

Compose binds the service to `127.0.0.1:8000` by default, so it is reachable only from the local machine. State persists in two named volumes: `pg_state` holds the SQLite database and `pg_candidates` holds model candidates. `docker compose down -v` removes both volumes and resets the installation to an empty state.

The keys in `.env.example` are local demonstration values and `.env.example` sets `PHISHGUARD_ENV=development` so a local evaluation starts without extra setup. With `PHISHGUARD_ENV=production` the service refuses those demo values; generate real keys with `docker compose run --rm app python -m phishguard.cli gen-keys` (see [Security notes](#security-notes) and `docs/OPERATIONS.md`).

## Use it

### API

Every request carries an `X-API-Key` header. The extension key can call `GET /api/v1/me`, `POST /api/v1/check`, `POST /api/v1/check/bulk` and `POST /api/v1/reports`. The admin key can call all of those plus the routes under `/api/v1/admin/*` and `GET /metrics`. Interactive docs at `/docs` and `/openapi.json` are served outside production only.

Example check:

```powershell
$body = '{"url":"https://www.wikipedia.org/","user_email":"asha@client.example"}'
curl.exe -s -X POST http://127.0.0.1:8000/api/v1/check -H "Content-Type: application/json" -H "X-API-Key: pg_ext_local_demo_key" -d $body
```

The response contains `verdict_id`, `verdict`, `action`, `score`, `source` (`model`, `allowlist` or `blocklist`), `reasons`, `thresholds` and `model_version`. `POST /api/v1/check/bulk` checks up to 50 URLs per request and returns per-URL results and error entries with summary counts. The full contract, including error shapes and report payloads, is in `docs/API.md`.

### Extension

Load the extension unpacked:

1. Open `chrome://extensions`.
2. Enable Developer mode.
3. Choose "Load unpacked" and select the `extension/` folder.
4. Open the extension options and set the base URL to `http://127.0.0.1:8000` and the API key to the extension key.

The extension intercepts link clicks, offers a "Check link with PhishGuard" right-click entry, checks pasted URLs from the popup, and shows a warning page for `warn` and `block` verdicts. The warning page includes a false-positive report form. The options page has an enable/disable switch for click interception, and the toolbar badge briefly confirms each link that a check allowed to open.

A packaged copy of the extension can also be downloaded from the admin console at `/admin/extension.zip` after signing in.

### Admin console

Open `http://127.0.0.1:8000/admin` and sign in with the admin key. The console provides:

- a dashboard of recent activity,
- verdict history with filters, a period selector, a detail view for each check and CSV export,
- flagged domains,
- allow and block lists,
- staff reports,
- model versions, their metrics and activation,
- the audit log.

### Command line

The same maintenance tasks are available from the CLI. Inside Docker run `docker compose exec -T app python -m phishguard.cli <command>`, or with `uv run phishguard <command>` outside Docker. The container root filesystem is read-only, so `retrain --offline` works inside Docker but `train` and `build-data` must run on the host with `uv run`: they write the bundled model and raw feed cache.

- `gen-keys [--write ENV_FILE]` generates real admin and extension keys and a session secret.
- `build-data`, `train`, `retrain`, `activate` refresh the snapshot, train, build a candidate or activate a version.
- `models` lists model versions with status and test F1.
- `import-blocklist FILE [--kind block|allow] [--apply]` imports a plain domain list; dry run by default.
- `prune --days N [--apply]` deletes verdict history and attached reports older than N days; dry run by default.
- `backup --output FILE` writes a consistent SQLite backup using SQLite's backup API.
- `seed-demo` loads the sample scenario.
- `--version` prints the release; `--help` lists every command.

`docs/OPERATIONS.md` covers credentials, backups, retention, monitoring, list imports, model changes, upgrades and removal.

## How a decision is made

Checks are evaluated in a fixed order:

1. **Allow list** — if the host matches an allow-list entry, the result is `safe` with action `allow` and source `allowlist`. No model is consulted.
2. **Block list** — if the host matches a block-list entry, the result is `phishing` with action `block` and source `blocklist`.
3. **Model** — otherwise the URL text is scored. Scores below the suspicious threshold are `safe`, scores at or above the suspicious threshold are `suspicious`, and scores at or above the phishing threshold are `phishing`. A block-level score on one of the Tranco top 10,000 domains is downgraded to `suspicious` unless a hard signal also fired (raw IP host, punycode, brand lookalike or shortener); the response includes a `popular_domain` reason. `PHISHGUARD_POPULAR_DOMAIN_GUARD=0` turns it off.

Both lists are consulted before the cache, so a newly added list entry takes effect immediately even when the same URL was checked moments earlier. The cache itself is keyed by model version and normalized URL, so activating a new model also invalidates earlier answers.

Verdict bands with the shipped model:

| Verdict | Action | Score |
| --- | --- | --- |
| `safe` | `allow` | below 0.22 |
| `suspicious` | `warn` | 0.22 to below 0.47 |
| `phishing` | `block` | 0.47 and above |

Risky verdicts always carry at least two reasons. Reasons are written in plain English and name the signals that influenced the score, so an operator can explain a decision to a user without reading model internals.

## Model and data

The classifier is an ensemble of a scikit-learn `HistGradientBoostingClassifier` over 61 numeric URL features and a character n-gram (`char_wb`, 2 to 5 characters) TF-IDF model with logistic regression. The URL scheme and `www.` prefix are excluded from both components; see `docs/MODEL_AUDIT.md` for the reason. The two probabilities are blended in logit space, with a 0.4 weight on the numeric model chosen on validation AUC. Both components read URL text only. The bundled snapshot was captured on 2026-12-17 and contains 414,931 rows: 211,085 benign and 203,846 phishing.

| Source | Rows | Notes |
| --- | --- | --- |
| Phishing.Database | 90,000 | active full URLs, capped per domain |
| JPCERT/CC phishing list | 50,000 | monthly reported full URLs, 2019 to 2026, capped per domain |
| PhiUSIIL | 13,758 | labelled research dataset, phishing URLs with a path or query, capped per domain |
| OpenPhish | 88 | additional live phishing URLs |
| Tranco root URLs | 40,000 | benign roots |
| Tranco linked pages | 11,085 | benign same-site pages under ranked domains |
| PhreshPhish | 210,000 | real 2024-2025 page URLs: 160,000 benign and 50,000 phishing, capped per domain |

The data is split by registrable domain, 70/15/15, so the same domain never appears in both training and evaluation:

| Split | Rows |
| --- | --- |
| Train | 289,520 |
| Validation | 62,807 |
| Test | 62,604 |

Thresholds were tuned on validation and evaluated once on the held-out test split:

| Metric | Value |
| --- | --- |
| Precision | 0.9634 |
| Recall | 0.9685 |
| F1 | 0.9659 |
| Accuracy | 0.9664 |
| ROC AUC | 0.9948 |
| False positive rate | 3.56% |
| False negative rate | 3.15% |
| Quality gate | F1 >= 0.92 |

The test confusion matrix is `[[30677, 1134], [970, 29823]]`: 30,677 benign URLs accepted, 1,134 benign URLs blocked, 970 phishing URLs missed and 29,823 phishing URLs caught. These are the figures after removing the URL scheme and `www.` prefix from the model inputs and replacing the older historical benign source with real PhreshPhish pages, following the audit in `docs/MODEL_AUDIT.md`; the earlier inflated figures were F1 0.9834 and a 1.27% false-positive rate.

The false positive rate is not uniform. None of the 8,817 benign root pages were flagged, while 1,134 of the 22,994 benign URLs with a path were (4.93%). That is the real-world rate on modern deep links; deep links remain the main false-positive risk, so allow-list the sites a team uses every day.

Training excludes bare phishing domains, because a bare domain looks much like a benign home page and made the labels harder to separate. A full phishing URL with a path or query is a cleaner training signal; bare domains are handled by domain-level cues and the block list. The `docs/MODEL_CARD.md` file records the full evaluation, threshold policy and limitations.

## Retraining and model versions

Retraining never activates a candidate automatically. A new version is written as a candidate, reviewed in the console or through the API, and only then activated. Activation clears the check cache.

```powershell
uv run phishguard build-data
uv run phishguard train --version v1
uv run phishguard retrain --offline --version v2
uv run phishguard activate v2
```

`build-data` refreshes the public feeds and the Tranco crawl, caching downloads in `data/raw`. `train` fits a model from the bundled snapshot. `retrain --offline` builds a candidate from the snapshot plus console feedback, meaning allow-list entries, block-list entries and reviewed false-positive reports, so operator corrections feed back into later models.

Inside Docker, replace `uv run phishguard` with:

```powershell
docker compose exec -T app python -m phishguard.cli
```

Before activating a candidate, compare its metrics with the active version under `/admin/model` or through the model endpoints in the API.

## Configuration

Settings are read from the environment and from `.env`. Copy `.env.example` to `.env` before the first run.

| Variable | Purpose |
| --- | --- |
| `PHISHGUARD_ENV` | `production` refuses demo keys and hides `/docs` and `/openapi.json`; `development` allows local demo use and the API explorer |
| `PHISHGUARD_ADMIN_KEY` | API key for admin routes, `/metrics` and console sign-in |
| `PHISHGUARD_EXTENSION_KEY` | API key issued to the browser extension |
| `PHISHGUARD_SESSION_SECRET` | Signing secret for the console session cookie |
| `PHISHGUARD_COOKIE_SECURE` | Marks the session cookie as HTTPS-only |
| `PHISHGUARD_SESSION_MAX_AGE_SECONDS` | Console session lifetime |
| `PHISHGUARD_BIND_ADDRESS` | Compose bind address, keep `127.0.0.1` locally |
| `PHISHGUARD_PORT` | Host port published by Compose |
| `PHISHGUARD_MAX_REQUEST_BYTES` | Largest accepted request body (default 1 MiB); larger bodies get `413 payload_too_large` |
| `PHISHGUARD_DB_PATH` | SQLite database file |
| `PHISHGUARD_MODEL_DIR` | Active and archived model artifacts, plus `candidates/` |
| `PHISHGUARD_EXTENSION_DIR` | Extension source files served in the downloadable zip |
| `PHISHGUARD_SAMPLE_DIR` | Sample CSV used by `seed-demo` |
| `PHISHGUARD_DATASET_SNAPSHOT` | Training snapshot used by `train` and offline `retrain` |
| `PHISHGUARD_SUSPICIOUS_THRESHOLD` | Overrides the suspicious threshold when set |
| `PHISHGUARD_PHISHING_THRESHOLD` | Overrides the phishing threshold when set |
| `PHISHGUARD_POPULAR_DOMAIN_GUARD` | `1` by default; downgrades block-level scores on Tranco top 10,000 domains to a warning unless a hard signal fired |
| `PHISHGUARD_PAGE_FETCH_URL` | Base URL of the optional page-fetch sandbox, e.g. `http://sandbox:8000`; empty (the default) disables page fetch and checks stay URL-only |
| `PHISHGUARD_PAGE_FETCH_TIMEOUT_SECONDS` | Per-page timeout used when asking the sandbox to open a page (default `6`) |
| `PHISHGUARD_PAGE_FETCH_TOKEN` | Shared token the app sends to the sandbox in `X-Sandbox-Token`; set the same value as `PHISHGUARD_SANDBOX_TOKEN` |
| `PHISHGUARD_SANDBOX_TOKEN` | Token the sandbox container requires; empty means no token check (local evaluation only) |
| `PHISHGUARD_CACHE_TTL_SECONDS` | Cache lifetime |
| `PHISHGUARD_CACHE_MAX_ENTRIES` | Cache size cap |
| `PHISHGUARD_RATE_LIMIT_PER_MINUTE` | Per-key request budget for extension routes |
| `PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS` | Shared rate-limit window |
| `PHISHGUARD_ADMIN_RATE_LIMIT_PER_MINUTE` | Per-key request budget for admin routes |
| `PHISHGUARD_LOGIN_RATE_LIMIT` | Failed console sign-in attempts allowed per window |
| `PHISHGUARD_LOGIN_RATE_LIMIT_WINDOW_SECONDS` | Sign-in rate-limit window |
| `PHISHGUARD_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |

Leaving the threshold variables blank uses the active model's tuned thresholds.

## Security notes

The shipped keys and session secret are demonstration values. `.env.example` sets `PHISHGUARD_ENV=development` for a local evaluation, but a production deployment (`PHISHGUARD_ENV=production`) refuses to start with those demo values. Generate real values with `python -m phishguard.cli gen-keys`, put them in `.env`, and keep the bind address on `127.0.0.1` unless a reverse proxy handles TLS.

The console uses a signed HttpOnly session cookie with CSRF protection, and the admin API key is never embedded in browser pages. Rate limits are applied per API key, failed sign-ins are limited per client address, the console serves a content security policy that forbids inline script and style, and administrative actions are recorded in the audit log. `GET /metrics` exposes Prometheus counters to the admin key only.

URL query strings can contain sensitive values such as tokens or email addresses, and they are stored with verdict history. Treat the database and application logs as sensitive data. Details are in `docs/SECURITY.md`.

## Tests and quality checks

```powershell
uv run pytest -q
uv run ruff check src tests scripts
uv run mypy src
```

The test suite covers feature extraction, explanation output, model loading, list precedence, caching, the API surface (including bulk checks, `/metrics` and thresholds), the admin console, the training pipeline and maintenance CLI. Tests use isolated temporary database and model directories configured in `tests/conftest.py`, so a run never touches local state. Extension logic tests run with `node tests/extension/test_extension.cjs`, and `uv run python scripts/smoke_local.py` runs an in-process end-to-end check (seed, health, one check, console login).

## Running locally without Docker

Install dependencies with `uv`, then start the app:

```powershell
uv sync --extra dev --python 3.12
uv run phishguard seed-demo
uv run uvicorn phishguard.app:create_app --factory --host 127.0.0.1 --port 8000
```

Run `seed-demo` before the server starts: it creates the database schema and loads the sample scenario. `PHISHGUARD_PORT` only changes the Compose host port; pass `--port` to uvicorn when running locally.

Copy `.env.example` to `.env` first; settings load from the environment and from that file.

## Project layout

```
src/phishguard/   api.py, admin.py, app.py, services.py, features.py,
                  explain.py, ml.py, training.py, cli.py, seed.py,
                  config.py, db.py, cache.py, ratelimit.py, reputation.py,
                  metrics.py, obs.py
tests/            feature, explanation, model, list, cache, API, admin,
                  adversarial, enterprise and training tests
extension/        Manifest V3 browser extension
models/           bundled and candidate model artifacts
data/             snapshots and cached raw downloads
docs/             requirements, architecture, data model, API, model card,
                  testing, security, demo walkthrough, plan and reports
scripts/          data build, evaluation, load test, red-team probe,
                  extension packaging and release packaging
Dockerfile, docker-compose.yml, requirements.lock
```

Packaging commands:

```powershell
uv run python scripts/package_extension.py
uv run python scripts/make_release.py
```

The first writes `dist/phishguard-extension-1.0.0.zip`, the second writes `dist/phishguard-1.0.0-release.zip`.

## Troubleshooting

**The service exits immediately or Compose complains about a missing environment file.** `.env` has not been created. Run `Copy-Item .env.example .env` in the project folder, then start Compose again.

**A maintenance command fails with a read-only filesystem or permission error inside Docker.** Compose runs the container with a read-only root filesystem. `retrain --offline` writes to the `pg_candidates` volume and works inside the container; `train` and `build-data` write the bundled model and raw feed cache, so run them on the host with `uv run`.

**Port 8000 is already in use.** Stop the process holding the port, or set a different `PHISHGUARD_PORT` in `.env` and run `docker compose up -d` again. If the port changes, update the extension's base URL to match.

**The extension cannot reach the service.** Confirm the container is healthy with `docker compose ps` and that `http://127.0.0.1:8000/health` answers. Then check that the extension options hold the base URL `http://127.0.0.1:8000` and the extension key, not the admin key. The options page rejects any key starting with `pg_admin_`.

**I want a clean installation.** `docker compose down -v` removes the `pg_state` and `pg_candidates` volumes, which clears verdict history, lists, reports and model candidates. Run the seed command afterwards to restore demonstration data. To remove the installation altogether, see [Uninstall](#uninstall).

**A documentation or deep-link URL is flagged as suspicious or phishing.** This is expected for long reference paths that are rare among benign training URLs. Add the site to the allow list from the console; the next check of that host returns `safe` immediately because lists are consulted before the cache.

## Uninstall

Uninstalling deletes the local database, so export or back up anything you need to keep first (`docs/OPERATIONS.md`, section 3).

From the project folder, stop the stack and remove its containers, named volumes and local images:

```powershell
docker compose down -v
docker image rm phishguard:1.0.0
```

If the optional sandbox container was ever started, remove it and its image as well:

```powershell
docker compose --profile page-fetch down -v
docker image rm phishguard-sandbox:1.0.0
```

`down -v` removes the `pg_state` volume (the SQLite database with verdict history, list entries, reports and audit rows) and the `pg_candidates` volume (retrained model candidates and activated copies). Omit the `docker image rm` lines to keep the images for a faster reinstall.

Then remove the files created outside Docker, if any:

- `.env` — the local environment file with keys and settings; `.env.example` is tracked and stays.
- `data/phishguard.db` and its `-wal` and `-shm` sidecars, `data/cache/` and `data/raw/` — the database and caches written by local runs and `build-data`.
- `models/candidates/` — candidates created by `retrain` on the host; the bundled `phishguard-v1` files are tracked source.
- `.venv/` — the local Python environment from `uv sync`.

Finally, remove the browser extension: open `chrome://extensions`, choose **Remove** on PhishGuard, and delete any copy downloaded from `/admin/extension.zip`. If the extension was deployed by browser policy, remove that policy entry; the packaged copy kept in the repository at `extension/` can stay or be deleted with the source folder.

`docs/OPERATIONS.md` section 8 covers upgrade and uninstall for a deployed instance.

## Limitations

- Checks use URL text only by default. With the optional sandboxed page fetch disabled (the default), no page is fetched and content on the destination page is never examined.
- An optional sandboxed page fetch can add derived page signals (status, final host, title, form and iframe counts, off-site password forms) when `PHISHGUARD_PAGE_FETCH_URL` points at the separate sandbox container; see `docs/OPERATIONS.md`. It is off by default and never returns or stores page HTML.
- Deep reference and documentation paths are rare in benign data and can score as suspicious or phishing. Known examples include `docs.python.org/3/library/index.html`, long Stack Overflow question paths, `outlook.office.com/mail/` and `mail.google.com/mail/u/0/`. Put frequently used sites on the allow list. The popular-domain guard keeps these paths out of the block band, but they still warn.
- Bare phishing domains are excluded from training, so the model judges URL structure rather than host reputation.
- Public feed labels contain noise, and the measured error rates reflect that.
- There is no DNS lookup, WHOIS lookup or certificate inspection. Page content is examined only when the optional sandbox is explicitly enabled.
- The checker is an additional signal, not a replacement for browser controls, mail filtering or user judgement.

## Documentation

- `docs/REQUIREMENTS.md` — scope and requirements
- `docs/ARCHITECTURE.md` — components and request flow
- `docs/DATA_MODEL.md` — tables and stored records
- `docs/API.md` — endpoint contract
- `docs/MODEL_CARD.md` — model, data and metrics
- `docs/TESTING.md` — test strategy
- `docs/SECURITY.md` — keys, sessions and deployment guidance
- `docs/OPERATIONS.md` — credentials, backups, retention, monitoring, upgrades and uninstall
- `docs/VERIFICATION.md` — reviewer checklist with commands and expected results
- `docs/DEMO_SCRIPT.md` — manual demo walkthrough
- `docs/PLAN.md` — build plan
- `docs/reports/` — daily engineering notes and evaluation reports
