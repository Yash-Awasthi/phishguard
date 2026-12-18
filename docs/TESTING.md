# Testing and clean-install verification

## 1. Automated tests

Run with uv (recommended) or any Python 3.12 environment:

```bash
uv sync --extra dev
uv run pytest -q
uv run ruff check src tests scripts
uv run mypy src
node tests/extension/test_extension.cjs
```

Test groups:

| File | Covers |
| --- | --- |
| `tests/test_features.py` | URL validation/normalization, host/domain parsing, IP hosts, punycode and confusable-letter homographs, brand edit distance, port 0 rejection, suspicious tokens, TLD risk, risky extensions, finite feature vector |
| `tests/test_explanations.py` | Local contribution attribution, plain-English reason sentences, risky verdicts always have two reasons, list override reasons |
| `tests/test_model.py` | Bundled model loads, held-out test F1 >= 0.92 reported in metadata, ensemble metadata and model-card consistency, confusion matrix and threshold consistency, stale-row threshold refresh on startup, artifact load rejection, metadata path confinement |
| `tests/test_lists.py` | Domain validation, allow/block matching including subdomains, conflicts, precedence (allow wins), lookalike and userinfo hosts not covered by an entry, audit entries |
| `tests/test_cache.py` | Cache hit/miss behavior, list changes override cached verdict, model activation clears cache, LRU eviction and a soak run that keeps the cache at its configured ceiling |
| `tests/test_api.py` | Auth 401/403, URL validation 422/400, check payload shape, rate limit 429, reports creation/conflict/safe-verdict refusal, admin API CRUD, error envelope |
| `tests/test_admin.py` | Login/logout, session protection, CSRF rejection, dashboard counts, filters, period boundaries, list add/delete, report status and allow action (including block conflict), extension zip download and rebuild, model page, candidate activation, audit log with unknown actions, empty states, keyboard and screen-reader checks on every console page |
| `tests/test_enterprise.py` | Bulk checks (including cache-hit flags), bulk rate-limit cost and refunds, `/metrics` counters and rate-limit counts, CSV export, huge IDs, demo-key refusal, `gen-keys`, `import-blocklist` dry run and apply, backup integrity and path refusal, retention prune dry run and apply, `seed-demo` idempotency, `models`/`activate` CLI, release file list and the local smoke script |
| `tests/test_training.py` | Group split by domain, threshold selection rules, subset metrics, phishing-feed parsing, console feedback rows, feedback cap keeps the newest lists and reports, an offline retrain on a sliced snapshot that registers the candidate and activates it through the API |
| `tests/test_adversarial.py` | Malformed and hostile URLs, negation and boundary checks, popular-domain guard and its disable flag, hard-signal detection, userinfo and all-confusable homograph floors, allow-list never blocked, risky reasons >= 2, CSV formula injection, XSS, role and traversal probes, declared and chunked oversized bodies, thread-pool defaults |
| `tests/test_red_team_vectors.py` | Every vector from `scripts/red_team_probe.py` replayed through the test client, so the red-team expectations run in CI without a server |
| `tests/test_sandbox.py` | Optional sandboxed page fetch: derived signal extraction, same-site vs off-site password forms, plain-English page reasons, disabled-by-default behavior, private/loopback/link-local refusal, client success/timeout/error/bad-JSON handling, check-path verdict raising and persistence, allow-list precedence, SQLite additive migration, verdict detail rendering with escaping, and the sandbox service's target policy and HTTP surface |
| `tests/test_hard_edges.py` | Hard real-world edge cases: popular login and reference pages never blocked, deterministic impersonation classes always risky with the right reason code, documented bare-domain gaps kept visible, IP shorthand and empty-URL handling, long query strings explained |

`tests/extension/test_extension.cjs` runs in Node without a browser: it loads the extension scripts with minimal `chrome` and DOM stubs and covers the options validation rules, connection-test admin-key guard, reset-to-defaults flow, content-script click eligibility and new-tab intent, the warning page opening-host hint and buttons, the popup report gating and submission, the service-worker connection test, report error handling and context-menu flow.

Activation, rejection and rollback of candidate and archived model files are covered in `tests/test_cache.py`, `tests/test_api.py` and `tests/test_admin.py`. Training helpers are covered without writing the real artifact; a full retrain is exercised by the manual checklist and the A/B evaluation script. `tests/conftest.py` builds isolated app instances, temporary databases and temporary model directories; no test touches the real `data/` database or active models.

All tests use temporary databases and temporary model directories, never the real `data/` or `models/`.

## 2. Manual test matrix

### API

| Step | Command/action | Expected |
| --- | --- | --- |
| Health | `curl http://127.0.0.1:8000/health` | `200`, `status: ok`, `model_version: v1` |
| Missing key | `curl -X POST .../api/v1/check -d '{"url":"https://example.com"}'` | `401` JSON error envelope |
| Extension key on admin API | `curl .../api/v1/admin/verdicts -H "X-API-Key: $EXT_KEY"` | `403` |
| Safe URL | check `https://www.google.com/` | `safe`/`allow`, source `model` or allowlist; stored in history |
| Phishing sample | check one of the sample phishing URLs | `phishing`/`block`, score high, at least two reasons |
| Bulk check | `POST /api/v1/check/bulk` with 3 URLs, one invalid | `200`, per-URL results, one `error` entry, summary counts |
| Allow override | add `wikipedia.org` to allow list, check `https://en.wikipedia.org/wiki/Phishing` | `safe`/`allow`, source `allowlist` |
| Allow wins | attempt to block `wikipedia.org` while allow-listed | `409 list_conflict`; existing checks still safe |
| Block override | add `blocked.example` to block list, check `http://login.blocked.example/` | `phishing`/`block`, source `blocklist`, subdomain covered |
| Reports | submit report for a verdict, then submit again | `201`, then `409` |
| Rate limit | send more than limit requests within window (use a low limit in tests) | `429` with `Retry-After` |
| Metrics | `curl /metrics -H "X-API-Key: $ADMIN_KEY"` | `200` Prometheus text; without key `401` |

### Admin console

1. Open `/admin` unauthenticated -> redirected to login.
2. Wrong key -> friendly error, no session.
3. Correct key -> dashboard with totals, recent verdicts, top domains, active model.
4. `/admin/verdicts` filter by each verdict, period and search term; each row shows the reasons; open a detail -> all reasons and features; export CSV.
5. `/admin/lists` add allow and block entries, try conflict, delete entry -> flash messages and audit log update.
6. `/admin/reports` open a staff report -> mark dismissed; open another -> "Allow domain and mark reviewed" adds allow entry.
7. `/admin/model` shows active metrics, confusion matrix, dataset sources; run retrain, refresh -> candidate with metrics and Activate button; activate -> active version changes and cache resets.
8. `/admin/extension.zip` downloads a zip that loads in Chromium.
9. Empty database: every page shows helpful empty states, no errors.

### Extension (Chromium)

Prerequisite: service running on `http://127.0.0.1:8000`, extension key set in options.

| Step | Expected |
| --- | --- |
| First run opens options page | Clear fields: API base, API key, staff email, enable toggle |
| "Test connection" with wrong key | Specific error "API key rejected" |
| "Test connection" with right key | Success showing role `extension` and active model version |
| Click a safe link (e.g. search result to Wikipedia) | Link navigates normally; badge briefly shows OK |
| Click an allow-listed domain link | Navigates normally |
| Click a known phishing sample link in a test page | Warning page opens, target URL shown, verdict, score and at least two reasons visible |
| Warning page "Report false positive" | Sends report, shows success, duplicate blocked |
| Popup: check typed URL | Verdict, score, reasons shown inline; unsafe URL offers "Open warning page" |
| Popup: "Check this page" | Checks the active tab URL |
| Right-click a link -> Check link with PhishGuard | Risky opens warning in new tab; safe shows notification |
| Stop the API, click a link | Extension error page shows target and "Could not check"; link is not opened automatically |
| New-tab click (Ctrl/Cmd/middle, `target="_blank"`) | Intercepted; safe links open in a new tab, risky links open the warning page |
| Shift/Alt-click or download link | Not intercepted; opens normally |
| Disable link checking in options | Plain clicks no longer intercepted; popup and right-click still work |

## 3. Clean-install test from README alone

Run on a machine or fresh clone with only Docker Desktop and Chromium available. Time it.

1. Clone or unzip the release into an empty directory.
2. Copy `.env.example` to `.env`.
3. `docker compose up -d --build`.
4. `curl http://127.0.0.1:8000/health` returns `status: ok`.
5. Open `http://127.0.0.1:8000/admin`, sign in with the admin key from `.env`.
6. Run the sample-data command from README: `docker compose exec -T app python -m phishguard.cli seed-demo`; refresh dashboard.
7. Check the phishing sample and safe sample with curl; confirm verdicts and reasons.
8. Download `/admin/extension.zip` or use the repo `extension/` folder; load unpacked in `chrome://extensions`; set options with extension key.
9. Click the phishing sample link; warning page shows reasons; submit a false-positive report; see it on `/admin/reports`.
10. Allow the domain from the report; click again; link opens.
11. Run retraining command from README (`docker compose exec -T app python -m phishguard.cli retrain --offline --version v2`); refresh `/admin/model`; candidate appears; activate it; check another URL, then optionally activate v1 again.
12. Stop: `docker compose down`. State persists across `docker compose up -d`; `docker compose down -v` resets.

Record elapsed time and any README corrections in `docs/reports/day-5.md`.

## 3a. Local smoke script

`scripts/smoke_local.py` boots the app in-process on a temporary database, runs `seed-demo`, checks health, performs one phishing check and loads the console login page. It needs no Docker and never touches `data/` or `models/`:

```bash
uv run python scripts/smoke_local.py
```

Expected final line: `smoke test passed`.

## 4. Performance smoke

```bash
# average check latency on cached and uncached URLs
for i in 1 2 3; do
  curl -s -o /dev/null -w "%{time_total}\n" -X POST http://127.0.0.1:8000/api/v1/check \
    -H "X-API-Key: $EXT_KEY" -H "Content-Type: application/json" \
    -d '{"url":"https://www.google.com/"}'
done
```

Target: p95 under 250 ms on CPU for uncached checks and under 100 ms on cached checks, one request at a time on a typical laptop. The evaluation script in `scripts/evaluate_variants.py` reports classification metrics, not request latency; use the command above, the load script or the numbers in `docs/reports/day-5.md` from the build machine.

Measured on the build machine against the bundled model: p50 23 ms and p95 68 ms for uncached checks, and 0.7 s for a 50-URL bulk request. If single checks take hundreds of milliseconds, the numeric libraries are starting a thread pool per request; the serving process sets `OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1` and `MKL_NUM_THREADS=1` for that reason.

For a concurrency baseline, run:

```powershell
uv run python scripts/load_test.py --requests 120 --concurrency 6
```

On the build machine this completed all 120 uncached checks with status 200 at 21 checks per second: p50 249 ms, p95 587 ms, p99 687 ms. Throughput is bounded by the single process and SQLite writes, which is expected for the deployment size. The script also accepts `--bulk-size 50` to load the bulk endpoint and prints status and cache counts (`X-Cache` for single checks, `X-Cache-Hits` for bulk). Add `--repeat-urls` to reuse a 25-URL set so cache hits can be measured.

## 5. Red-team probe

`scripts/red_team_probe.py` first checks that `GET /health` answers `ok` with an active model, then replays 32 fixed hostile and benign vectors against a running instance and checks the status, verdict and expected reason code for each. It exits non-zero on any mismatch, so it can run after a model change or on a fresh install:

```powershell
uv run python scripts/red_team_probe.py --base-url http://127.0.0.1:8000 --key <extension-key> --timeout 30
```

The vectors cover benign pages that must stay `safe`, raw IP hosts, userinfo URLs, a punycode label written entirely in lookalike letters, digit-substituted and punycode brands, a brand on a high-risk TLD, percent-encoded paths, and invalid forms that must be rejected with `400`. The current run and its scores are recorded in `docs/reports/red-team.md`.


