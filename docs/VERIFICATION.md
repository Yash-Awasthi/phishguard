# Verification checklist

This page is for a reviewer. Each section names a requirement from the brief, gives the command that confirms it, and states what a correct result looks like. Commands are PowerShell 5.1 and run from the repository root unless a section says otherwise. The demonstration keys used below come from `.env.example`; the seed command loads the sample scenario.

## 1. Install from the README alone

| Step | Command | Expected |
| --- | --- | --- |
| Configure | `Copy-Item .env.example .env` | `.env` exists with local demo keys and `PHISHGUARD_ENV=development` |
| Build and start | `docker compose up -d --build` | Build finishes, container starts, port 8000 bound to 127.0.0.1 |
| Health | `Invoke-RestMethod http://127.0.0.1:8000/health` | `status: ok`, `database: ok`, `model_version: v1`, version `1.0.0` |
| Sample data | `docker compose exec -T app python -m phishguard.cli seed-demo` | Summary prints the seeded verdict, list and report counts; a second run changes nothing |

The same commands work from the release zip on a machine without Docker build cache. The zip is self-contained: code, pinned requirements, trained model, dataset snapshot, extension and docs.

## 2. End-to-end flows

| Flow | Command | Expected |
| --- | --- | --- |
| Safe check | `curl.exe -s -X POST http://127.0.0.1:8000/api/v1/check -H "Content-Type: application/json" -H "X-API-Key: pg_ext_local_demo_key" -d '{\"url\":\"https://www.wikipedia.org/\"}'` | `verdict: safe`, `action: allow`, `source: model`, one reason |
| Risky check | Replace the URL with `http://paypal-secure-login.example/verify/account` | `verdict: phishing`, `action: block`, at least two plain-English reasons |
| Allow list wins | Replace the URL with `https://supplier.example/invoices` (allow entry from the sample data) | `verdict: safe`, `source: allowlist`, whatever the model score is |
| Bulk check | `POST /api/v1/check/bulk` with `{"urls": [...]}`, at most 50 | Per-URL results plus summary counts; invalid entries carry an error code |
| Staff report | `POST /api/v1/reports` with `{"verdict_id": <id>, "note": "..."}` | `201`, status `open`; the report appears at `/admin/reports` |
| Report on a safe verdict | Same call with the id of a safe verdict | `422 report_not_applicable`; the queue stays clean |
| Verdict history | Open `/admin/verdicts` after signing in | Timestamp, link, user, verdict, score, source and reasons for every check; CSV export includes a `reasons` column |
| Flagged domains | Open `/admin/domains` | Hosts ranked by flagged checks with counts per verdict |
| Model page | Open `/admin/model` | Active version, thresholds, test precision, recall, F1, ROC AUC, confusion matrix, data sources and split sizes |
| Metrics | `curl.exe -s http://127.0.0.1:8000/metrics -H "X-API-Key: pg_admin_local_demo_key"` | Prometheus text with request, verdict, cache, rate-limit and model series |
| Metrics without a key | Same call without the header | `401`; an extension key gets `403` |

## 3. Explanations

Risky verdicts always carry at least two reasons. Each reason names the feature that drove it, for example a brand name outside its registered domain, phishing-style words in the path, an IP-address host, a punycode label or a young-looking hostname pattern. Safe verdicts carry one short sentence. The verdict detail page shows the stored reasons, their codes and the contribution of numerically scored features.

## 4. Lists and corrections

- An allow-listed domain is never blocked; the allow list is checked before the block list and before the model.
- Adding a block entry through the console writes an audit row and takes effect on the next check, not only after a restart.
- Reviewing a false-positive report records the reviewer, the note and the time, and moves the report out of the open queue.
- Retraining reads allow entries, block entries and reviewed reports as extra training feedback.

## 5. Retraining

| Step | Command | Expected |
| --- | --- | --- |
| Build a candidate | `docker compose exec -T app python -m phishguard.cli retrain --offline --version v2` | Progress lines, `candidate test metrics`, `candidate registered` |
| Inspect metrics | Open `/admin/model` | Candidate card with metrics and a comparison against the active model |
| Activate | Press Activate on the candidate card | Active version changes, cache clears, audit row written, `/health` reports the new version |
| Roll back | Activate the previous version from the history table | Previous version becomes active again; the replaced one is archived |

`--offline` trains from the bundled snapshot plus console feedback and needs no network. Without the flag the command downloads public feeds first.

## 6. Extension

1. Open `chrome://extensions`, enable Developer mode, choose Load unpacked and select the `extension` folder.
2. In the options page set API URL `http://127.0.0.1:8000`, the extension key and a staff email; Test connection reports the service version.
3. Click a link whose target scores `suspicious` or `phishing`. A warning page opens, shows the target, the host that will open when the written URL hides it, the verdict, the score and the reasons, and offers a report form and action buttons (continue for `suspicious`, go back only for `phishing`).
4. Repeat with a safe link: it opens directly after a short badge confirmation.

## 7. Security checks

| Check | Command | Expected |
| --- | --- | --- |
| Production refuses demo values | Start the container with `PHISHGUARD_ENV=production` and the demo keys | Startup fails with a message naming the rejected value |
| Console headers | `curl.exe -s -D - -o NUL http://127.0.0.1:8000/admin/login` | `content-security-policy`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, `cache-control: no-store` |
| Docs gating | `PHISHGUARD_ENV=production` then `GET /docs` | `404` |
| Body cap | `POST /api/v1/check` with a body over 1 MiB | `413 payload_too_large` |

## 8. Reliability

| Command | Expected |
| --- | --- |
| `uv run pytest -q` | 282 passed |
| `uv run ruff check src tests scripts` | All checks passed |
| `uv run mypy src` | Success: no issues found |
| `node tests/extension/test_extension.cjs` | 21/21 extension tests passed |

The suite covers features, overrides, API contracts, the console, the extension-facing flows, caching, retraining, adversarial input, backups and retention. `docs/TESTING.md` maps files to areas.

## Recorded results

Recorded on 17 December 2026, Windows 11, Docker Desktop with a warm image cache; the release zip was rebuilt on 18 December after documentation edits:

- Release zip: 115 files, 17.11 MB (includes the optional `sandbox/` service and the training snapshot).
- Fresh install from the zip in a separate Compose project, different port: build and start 13 seconds with a warm build cache, 56 seconds from `docker build --no-cache`; healthy with model v1.
- `seed-demo`: 9 verdicts, 2 list entries, 3 reports.
- Red-team probe (`scripts/red_team_probe.py`): 32 of 32 vectors matched the expected decision.
- Live API: phishing sample blocked with 2 reasons; bulk check returned one decision per URL; report created and visible to the admin API; `/metrics` returned 401 without a key and the expected model and app series with the admin key.

Everything on this page is reproducible from the release zip.
