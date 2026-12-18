# PhishGuard 1.0.0 demo walkthrough

A manual walkthrough of the main flows against a local stack, for reviewing the product or trying every part of it by hand. Commands are PowerShell 5.1 and run from the repository root.

## Before you start

1. Start the service and seed demo data:

```powershell
Copy-Item .env.example .env
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8000/health
docker compose exec -T app python -m phishguard.cli seed-demo
```

Health shows `status: ok`, `service: phishguard`, `version: 1.0.0`, `database: ok`, `model_version: v1`. If `.env` already exists with working keys, skip the copy.

2. Load the extension. Open `chrome://extensions`, turn on Developer mode, choose Load unpacked and select the `extension` folder. Pin PhishGuard to the toolbar. Open its options, set API URL `http://127.0.0.1:8000`, extension key `pg_ext_local_demo_key` and staff email `demo@client.example`. Save settings, then click Test connection. The status box reports a successful connection to service version 1.0.0.

3. Prepare a demo page for click testing. Save this as `demo-links.html` in the repository root:

```html
<!doctype html><meta charset="utf-8"><title>PhishGuard demo links</title>
<h1>PhishGuard demo links</h1>
<p><a href="https://www.wikipedia.org/">Safe sample</a></p>
<p><a href="http://paypal-secure-login.example/verify/account">Phishing sample</a></p>
<p><a href="https://mail.google.com/mail/u/0/">Suspicious sample</a></p>
<p><a href="https://twitter.com/home">Suspicious sample, second option</a></p>
```

Serve it with `uv run python -m http.server 8080 --bind 127.0.0.1` from the repository root, then open `http://127.0.0.1:8080/demo-links.html`. Delete the file when finished.

4. Build a candidate model so the review and activation flow has something to show. Offline retraining takes about a minute:

```powershell
docker compose exec -T app python -m phishguard.cli retrain --offline --version v2
```

Expected output includes `offline mode`, a `candidate test metrics` line and `candidate registered: v2 (status=candidate)`. Refresh `/admin/model` and confirm the candidate card. Candidate metrics vary by run. If `v2` already exists from an earlier run, reset the demo state (`docker compose down -v`, then repeat steps 1 and 4) or use a new version such as `v3`.

5. Sign in to the admin console at `http://127.0.0.1:8000/admin` with `pg_admin_local_demo_key`. Open these tabs in order: demo page, Overview, Verdicts, Reports, Lists, Model, Audit, and a PowerShell window in the repository root.

## Walkthrough steps

| Step | Actions and expected result |
| --- | --- |
| Overview | `/admin` shows total checks, safe, suspicious and phishing counts, recent verdicts, most flagged domains, active model `v1` and thresholds `0.22` and `0.47`. Every check stores the URL, user, score, source and reasons. |
| Safe and phishing clicks | Click the safe sample; `https://www.wikipedia.org/` opens normally. Open the popup and click Check this page: verdict `safe`, action `allow`, score about 0.00, source `model`, one reason. Return to the demo page and click the phishing sample. A warning tab opens with the target, verdict `phishing`, score near 1.00, action `block`, at least two plain-English reasons and no continue button. |
| False-positive report and allow | Click the `mail.google.com` sample: verdict `suspicious`, action `warn`. On the warning page open "This is a false positive - report it to the admin team", enter "Our staff use this sign-in page" and send the report. In `/admin/reports` the open report shows the verdict, domain and note. Click "Allow mail.google.com and mark reviewed". Return to the demo page and click the suspicious sample again; the Google sign-in page now loads without a warning. Checking the page in the popup shows action `allow` and source `allow list`. Allow entries beat the model and are checked before block entries. |
| API, cache and lists | Run the API check below: `verdict: phishing`, `action: block`, `source: model`, score near 1.00, `model_version: v1` and a reasons array. Run the same command again and note `cached: true`. On `/admin/lists`, the seeded `supplier.example` allow entry and `known-phish.example` block entry show that allow is checked first, then block, then the model, and list decisions never use a score. Checking `http://known-phish.example/secure/portal` returns source `blocklist` and score 1.0. The decision cache is short-lived and is cleared whenever a model is activated. |
| Retrain, review and activate | On `/admin/model`, the active version is `v1` with held-out test F1 `0.9659`, precision, recall, thresholds and feature importance. The candidate `v2` card shows its test metrics and F1 change against v1. Activate v2; the page shows active `v2`. Rerun the API command and note `"model_version":"v2"`; the cache was cleared, so this is a fresh prediction. Return to Model, find v1 under versions and click Roll back to v1; active is `v1` again. Retraining only writes a candidate; an admin compares metrics and activates, and archived versions can be reactivated. Candidate numbers vary by run. |
| Warning with continue | Click the `https://twitter.com/home` sample. It scores about 0.35 (the popular-domain guard caps it at the midpoint of the 0.22 and 0.47 thresholds). The warning shows verdict `suspicious`, action `warn` and a Continue button; clicking it loads the page. |
| Console filters, domains, audit and detail | Open `/admin/verdicts?verdict=phishing` for the filtered table with a Reasons column, then search a domain. Open `/admin/domains` for risky checks per domain and list status. Open `/admin/audit` for admin sign-in, allow-list change, model activation and report review entries with actor and time. Open a risky verdict row to see reasons with contribution values, stored model features, source, score, thresholds and report status. |
| Docs and model card | `docs/MODEL_CARD.md` covers URL-only features, the `0.22` and `0.47` bands, held-out test F1 `0.9659`, false-negative rate and out-of-scope claims. `docs/ARCHITECTURE.md`, `docs/API.md` and `docs/TESTING.md` cover the internals and checks; `README.md` has the quick start. |

API command for the API step:

```powershell
curl.exe -s -X POST http://127.0.0.1:8000/api/v1/check -H "Content-Type: application/json" -H "X-API-Key: pg_ext_local_demo_key" -d '{"url":"http://paypal-secure-login.example/verify/account","user_email":"demo@client.example"}'
```

Expected: HTTP 200 with JSON fields `verdict`, `action`, `score`, `source`, `reasons`, `model_version`, `cached`, `verdict_id`. The first call has `"cached":false`; an immediate repeat has `"cached":true` and the same score.

## More checks

- **Clean Docker start:** `docker compose down -v`, then `docker compose up -d --build`, health check and `seed-demo`. This removes old verdicts, reports, allow entries and candidates first.
- **Extension download and toggle:** click Download extension in the console to fetch `/admin/extension.zip`. In extension options, turn the enabled checkbox off (no checks run), then turn it back on and save.
- **Tests and lint:** `uv run pytest -q`, `uv run ruff check src tests scripts` and `uv run mypy src` should all pass.

## Points to keep in mind during a walkthrough

- Say "held-out test F1 0.9659" for v1 only. The model is not accurate in general, and only URL text is analysed by default; with the optional sandbox off, no page is fetched.
- The `mail.google.com/mail/u/0/` and `twitter.com/home` pages are known false positives in the warning band; the allow list is the intended fix, and the phishing sample stays blocked. This is expected for deep reference and sign-in paths that are rare among benign training URLs.
- The `.example` phishing domain is reserved and has no server. The warning is the result; if you allow it, the browser shows a DNS error, which is expected, so use the popup to show action `allow` and source `allow list`.
- If a candidate's metrics differ, the numbers vary by training run.

## Troubleshooting during a walkthrough

- Service down or health degraded: run `docker compose ps`, then `docker compose up -d`; recheck `/health`. If the database is the problem, run `docker compose down -v`, start again, run `seed-demo` and repeat step 4.
- Extension missing or not checking: reload it in `chrome://extensions`, reopen the popup and retry. If options were lost, re-enter the API URL and key. The terminal API check and console pages cover the same flows.
- Retrain fails: if the version already exists, use a new version; otherwise keep the active model and note the error. Do not invent candidate metrics.
- Report or allow fails: add the domain directly on `/admin/lists` with kind Allow list, then click the sample again.

After the walkthrough, stop the demo page server, remove any allow entry added during it, or reset with `docker compose down -v` and reseed.
