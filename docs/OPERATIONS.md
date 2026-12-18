# Operations Guide

This guide covers running PhishGuard beyond a local evaluation: credentials, backups, retention, monitoring, list imports, model changes, upgrades and removal.

## 1. Credentials

PhishGuard ships with published demo keys so a local evaluation works without setup. Those values are refused when `PHISHGUARD_ENV=production`, so any shared or networked deployment must generate real credentials first.

Generate them with the CLI:

```powershell
docker compose run --rm app python -m phishguard.cli gen-keys
```

Copy the three printed lines into `.env`:

- `PHISHGUARD_ADMIN_KEY` signs in to the admin console and calls admin API routes.
- `PHISHGUARD_EXTENSION_KEY` is given to staff browsers through the extension options page.
- `PHISHGUARD_SESSION_SECRET` signs the console session cookie. Changing it signs every admin out.

To write the values directly into an existing env file:

Create `.env` first (`Copy-Item .env.example .env`), because every Compose command reads it:

```powershell
docker compose run --rm app python -m phishguard.cli gen-keys --write /app/state/generated.env
```

The container does not mount the host project directory, so `--write` is most useful in non-Docker installs (`uv run python -m phishguard.cli gen-keys --write .env`).

Rotate a key by editing `.env` and running `docker compose up -d`. Update the extension options page with the new extension key. There is one key per role; to give a person a distinct key, run a separate instance or place a reverse proxy in front that authenticates individual users.

## 2. Configuration reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHGUARD_ENV` | `production` | `production` refuses demo keys, hides `/docs` and `/openapi.json`; `development` allows demo keys and the API explorer. |
| `PHISHGUARD_ADMIN_KEY` | demo key in development | Admin console and admin API. |
| `PHISHGUARD_EXTENSION_KEY` | demo key in development | Staff browser extension and check routes. |
| `PHISHGUARD_SESSION_SECRET` | demo secret in development | Signs the console session cookie. |
| `PHISHGUARD_COOKIE_SECURE` | `0` | Set to `1` when the console is served over HTTPS. |
| `PHISHGUARD_SESSION_MAX_AGE_SECONDS` | `28800` | Console session lifetime (8 hours). |
| `PHISHGUARD_DB_PATH` | `data/phishguard.db` (`/app/state/phishguard.db` in Docker) | SQLite database file. |
| `PHISHGUARD_MODEL_DIR` | `models` | Active and archived model artifacts. |
| `PHISHGUARD_EXTENSION_DIR` | `extension` | Source files for the downloadable extension zip. |
| `PHISHGUARD_SAMPLE_DIR` | `data/sample` | Sample CSV used by `seed-demo`. |
| `PHISHGUARD_DATASET_SNAPSHOT` | `data/dataset/phishguard_urls.csv.gz` | Training snapshot used by `train`. |
| `PHISHGUARD_SUSPICIOUS_THRESHOLD` | empty | Overrides the model's warning threshold. Leave empty to use the tuned value. |
| `PHISHGUARD_PHISHING_THRESHOLD` | empty | Overrides the model's block threshold. Leave empty to use the tuned value. |
| `PHISHGUARD_CACHE_TTL_SECONDS` | `300` | Decision cache lifetime; `0` disables caching. |
| `PHISHGUARD_CACHE_MAX_ENTRIES` | `5000` | Decision cache size. |
| `PHISHGUARD_RATE_LIMIT_PER_MINUTE` | `120` | Extension key budget for `/api/v1` requests. |
| `PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS` | `60` | Window shared by API and console limits. |
| `PHISHGUARD_ADMIN_RATE_LIMIT_PER_MINUTE` | `240` | Admin key budget for `/api/v1` requests. |
| `PHISHGUARD_LOGIN_RATE_LIMIT` | `10` | Failed console sign-ins allowed per window. |
| `PHISHGUARD_LOGIN_RATE_LIMIT_WINDOW_SECONDS` | `300` | Console sign-in window. |
| `PHISHGUARD_POPULAR_DOMAIN_GUARD` | `1` | Downgrade block-level scores on Tranco top 10,000 domains to a warning unless a hard signal (IP host, punycode, brand lookalike, shortener) fired. Set to `0` to block on the model score alone. |
| `PHISHGUARD_MAX_REQUEST_BYTES` | `1048576` | Largest accepted request body. Larger bodies get a `413 payload_too_large` response. |
| `PHISHGUARD_PAGE_FETCH_URL` | empty (disabled) | Base URL of the optional page-fetch sandbox, e.g. `http://sandbox:8000`. Empty means no page is ever fetched. |
| `PHISHGUARD_PAGE_FETCH_TIMEOUT_SECONDS` | `6` | Per-page timeout used by the app when asking the sandbox to open a page. |
| `PHISHGUARD_PAGE_FETCH_TOKEN` | empty | Shared token the app sends to the sandbox in `X-Sandbox-Token`; set the same value as `PHISHGUARD_SANDBOX_TOKEN`. |
| `PHISHGUARD_SANDBOX_TOKEN` | empty | Token the sandbox container requires. Empty means no token check (local only). |
| `PHISHGUARD_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. |
| `PHISHGUARD_BIND_ADDRESS` / `PHISHGUARD_PORT` | `127.0.0.1` / `8000` | Published address in `docker-compose.yml`. |

## 3. Backups and restore

The SQLite database runs in WAL mode inside the `pg_state` volume, so copy it with SQLite's backup API rather than copying the file while the service writes.

```powershell
docker compose exec -T app python -m phishguard.cli backup --output /app/state/phishguard-backup.db
docker compose cp app:/app/state/phishguard-backup.db .\phishguard-backup.db
```

`backup` produces a consistent single-file copy while the service is running. Restore by stopping the service, replacing `phishguard.db` in the volume with the backup, and starting again:

```powershell
docker compose down
docker compose run --rm --entrypoint python app -c "import pathlib, shutil; state = pathlib.Path('/app/state'); [p.unlink() for p in (state / 'phishguard.db-wal', state / 'phishguard.db-shm') if p.exists()]; shutil.copy('/app/state/phishguard-backup.db', '/app/state/phishguard.db')"
docker compose up -d
```

Removing the old `-wal` and `-shm` sidecar files matters: the database runs in WAL mode, and leftover sidecars from the replaced database would be replayed against the restored file.

Model artifacts live in the image and the `pg_candidates` volume. Candidate artifacts in `pg_candidates` are disposable; the bundled model is rebuilt from the image.

## 4. Retention and database size

Every check stores a verdict row with its reasons, score and extracted features. At the default extension limit of 120 checks per minute a busy instance can record about 150,000 rows per day, roughly 1 to 1.5 GB per month including indexes.

`prune` deletes verdict history older than a window, together with the reports attached to those verdicts. It is a dry run unless `--apply` is passed.

```powershell
docker compose exec -T app python -m phishguard.cli prune --days 90
docker compose exec -T app python -m phishguard.cli prune --days 90 --apply
```

Schedule it weekly. List entries, model versions and the audit log are never pruned. After a large prune, reclaim disk space by running `VACUUM` while the service is stopped:

```powershell
docker compose run --rm --entrypoint python app -c "import sqlite3; c=sqlite3.connect('/app/state/phishguard.db'); c.execute('VACUUM'); c.close()"
```

## 5. Monitoring

- `GET /health` returns `200` with JSON when the database answers and a model is loaded, `503` otherwise. The container healthcheck uses it.
- `GET /metrics` returns Prometheus text format and requires the admin key in `X-API-Key`; it shares the admin API rate limit.

Example curl check:

```powershell
curl.exe -H "X-API-Key: <PHISHGUARD_ADMIN_KEY>" http://127.0.0.1:8000/metrics
```

Prometheus itself does not send custom headers, so scrape through a small reverse proxy that adds `X-API-Key`, or use an agent such as Vector or Telegraf that supports custom headers. The endpoint also refuses requests without the admin key. Metrics exposed: `phishguard_checks_total`, `phishguard_checks_by_verdict_total{verdict}`, `phishguard_checks_24h`, `phishguard_reports_open`, `phishguard_list_entries{kind}`, `phishguard_model_info{version}`, `phishguard_model_threshold{band}`, `phishguard_app_info{version}`, `phishguard_uptime_seconds`, `phishguard_cache_requests_total{result}`, `phishguard_cache_entries`, `phishguard_rate_limited_total{limiter}` and `phishguard_request_duration_seconds` (histogram with `route` labels `api`, `admin`, `health`, `metrics`, `static` and `other`).

`phishguard_model_threshold` reports the exact suspicious and phishing cutoffs the process is using, so an alert on an unexpected value catches a stale stored row or an accidental environment override after an upgrade.

Useful queries: `histogram_quantile(0.95, sum by (le) (rate(phishguard_request_duration_seconds_bucket{route="api"}[5m])))` for check latency, `rate(phishguard_rate_limited_total[5m])` for throttling pressure, and `sum(rate(phishguard_cache_requests_total{result="hit"}[5m])) / sum(rate(phishguard_cache_requests_total[5m]))` for the cache hit ratio.

Application logs are JSON lines with `request_id`, `method`, `path`, `status`, `duration_ms` and `role`. Send an `X-Request-ID` header from your proxy to correlate requests; every response echoes the same ID in the `X-Request-ID` header.

## 6. Importing public blocklists

A plain domain list can be imported into the block list or allow list. Existing entries and entries that would overlap the other list are skipped.

```powershell
docker compose cp .\data\raw\phishing_army_blocklist_extended.txt app:/tmp/blocklist.txt
docker compose exec -T app python -m phishguard.cli import-blocklist /tmp/blocklist.txt
docker compose exec -T app python -m phishguard.cli import-blocklist /tmp/blocklist.txt --apply
```

The first command is a dry run that prints how many entries would be added. Allow-list decisions always win over block-list entries for the same URL if an overlap is introduced outside the console.

## 7. Model operations

- The bundled model is registered on first start. `/admin/model` shows its metrics and thresholds.
- A release can ship a retrained bundled artifact under the same version. On startup the active row is refreshed from the artifact metadata when its stored thresholds or metrics differ, and an audit entry `model.refresh` records the change, so the served thresholds match the model card after an upgrade.
- `retrain` builds a candidate from the bundled snapshot or raw feeds plus console feedback (allow list, block list and reviewed false-positive reports), writes it under `models/candidates`, and registers it with status `candidate`. It never activates automatically. At most 2,000 feedback rows are used, and the most recent list entries and reviewed reports win when that cap is reached.
- Activate a candidate from `/admin/model` or with `POST /api/v1/admin/models/{version}/activate`. Activation validates the artifact, archives the previous version, clears the decision cache and records an audit entry. Roll back by activating an archived version.
- `models` lists versions with status and test F1. `train` retrains the bundled artifact from the snapshot without touching the database.

Check the test-set metrics on the model page before activating. The model card in `docs/MODEL_CARD.md` describes the evaluation protocol and known weaknesses.

## 8. Upgrade and uninstall

Upgrade:

1. Back up the database (section 3).
2. Replace the source with the new release.
3. `docker compose build` then `docker compose up -d`.
4. Check `/health` and the console. Volumes `pg_state` and `pg_candidates` are kept.

The schema is created idempotently on start. Changes that would alter existing columns are shipped as a new database-level migration step described in the release notes; no release so far requires one.

Uninstall:

```powershell
docker compose down -v
```

This removes the containers and both volumes, including verdict history and candidates. Also remove the unpacked extension from staff browsers or the managed policy entry.

## 9. Reverse proxy and TLS

The service binds `127.0.0.1` by default. If it must listen on another interface, put a TLS-terminating reverse proxy in front, set `PHISHGUARD_COOKIE_SECURE=1`, keep the API port private, and forward `X-Request-ID`. The extension refuses plain `http://` API addresses except `127.0.0.1` and `localhost`.

The app does not read `X-Forwarded-For` by default, so behind a proxy every request appears to come from the proxy address. Failed sign-ins and invalid API keys share one bucket in that setup; successful sign-ins clear the console bucket. If the proxy can sanitise client addresses, forward the real address and rate-limit at the proxy as well.

## 10. Optional sandboxed page fetch

Disabled by default: with `PHISHGUARD_PAGE_FETCH_URL` empty the check path never contacts the URL. To enable derived page signals, run the sandbox profile and point the app at it:

```powershell
# .env
PHISHGUARD_PAGE_FETCH_URL=http://sandbox:8000
PHISHGUARD_PAGE_FETCH_TOKEN=change_me_sandbox_token
PHISHGUARD_SANDBOX_TOKEN=change_me_sandbox_token
docker compose --profile page-fetch up -d --build
```

What it does: the app sends the normalised URL to the sandbox container. The sandbox opens it once in headless Chromium with JavaScript disabled, refuses private, loopback and link-local targets (including hostnames that resolve to them), applies the timeout and HTML size cap, and returns derived signals only: HTTP status, final host, page title, password-field count, form count, whether a form posts to another registrable domain, iframe and hidden-iframe counts and external script hosts. The HTML never leaves the sandbox. A password form that posts off-site raises a safe verdict to suspicious and a suspicious verdict to phishing and adds the `page_password_form_offsite` reason; a hidden iframe, page title and failed status add further plain-English reasons.

If the sandbox is unreachable, times out or returns a bad response, the check continues with no page signals. Allow and block lists still run first and are never overridden by page signals. The signals are stored in `verdicts.page_signals_json` and shown on the verdict detail page.

To disable again, remove `PHISHGUARD_PAGE_FETCH_URL` (or set it empty) and restart the app; the sandbox container is not started by default.

## 11. Troubleshooting

- **Container exits with "demo keys"**: env is `production` while the keys are the published demo values. Run `gen-keys` and set real values, or set `PHISHGUARD_ENV=development` for a throwaway local instance.
- **Extension says connection refused**: the API URL must be reachable from the browser, usually `http://127.0.0.1:8000` on the same machine. Confirm `/health` answers from a terminal.
- **Console renders without styling**: check that `/static/admin.css` loads; a proxy that strips paths under `/static` breaks it.
- **429 from the API**: the per-key sliding window is full. Wait `Retry-After` seconds. Batch checks cost one unit per URL.
- **Checks take hundreds of milliseconds on CPU**: the numeric libraries are starting a thread pool for one row of inference. The container sets `OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1` and `MKL_NUM_THREADS=1`; keep them set for a non-Docker deployment too. On the build machine this took p50 from about 680 ms to 23 ms.
- **Model page reports load failure after activation**: the previous version stays active because activation validates before writing.

