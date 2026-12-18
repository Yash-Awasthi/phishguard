# Security and privacy

PhishGuard handles potentially hostile URLs. It is designed so that checking a URL never contacts the URL and never executes page content unless the optional sandboxed page fetch is explicitly enabled. This document states the controls, deployment expectations and residual risks.

## 1. Assets

- Admin API key and extension API key.
- Admin console session and CSRF token.
- Verdict history, allow/block lists, staff reports and reporter emails.
- Model artifacts (integrity matters: a tampered model changes verdicts).

## 2. Trust boundaries

| Boundary | Data crossing | Controls |
| --- | --- | --- |
| Staff browser → extension → API | Clicked URL, optional staff email, optional report note | HTTPS recommended beyond localhost, API key in `X-API-Key`, URL validation, rate limit, no page content sent |
| Admin browser → admin console | Admin key at login, form fields | Server-side key comparison, signed HttpOnly session cookie, CSRF token on POST, security headers |
| API → model / DB | URL features, verdicts, list entries | No shell, no page fetch in the app process; parameterized ORM queries |
| API → page sandbox (optional) | Normalised URL only, one at a time | Separate container, no shared volumes, shared token, private/loopback/link-local targets refused before fetch, JavaScript disabled, strict timeout, derived signals only; disabled by default |
| Retrain CLI → public feeds | Outbound HTTP GET only | Fixed public feed URLs, timeout, size cap, cached snapshot fallback; candidate needs admin activation |

## 3. Controls in the product

### Credentials and sessions

- API keys are read from environment variables, not source code. `.env` is git-ignored. `.env.example` sets `PHISHGUARD_ENV=development` for local evaluation only. With `PHISHGUARD_ENV=production` the app refuses to start while the published demo keys or demo session secret are configured; `python -m phishguard.cli gen-keys` produces real values.
- Key comparison uses `hmac.compare_digest`.
- Extension role can only check URLs and submit reports. Admin endpoints require the admin key or a valid admin session.
- Admin session cookie is signed with `PHISHGUARD_SESSION_SECRET`, `HttpOnly`, `SameSite=Lax`, and `Secure` when `PHISHGUARD_COOKIE_SECURE=1`. Set the secure flag when serving over HTTPS.
- Login is rate limited per client IP. Session lifetime is bounded by `PHISHGUARD_SESSION_MAX_AGE_SECONDS` (default 8 hours).
- CSRF tokens are required for every state-changing console form.
- Logout clears the session.

### Input handling

- URL checks accept only `http`/`https`, reject control characters and invisible Unicode formatting characters such as bidirectional overrides and zero-width joiners, cap length at 4096 characters, and the app process never fetches the URL. When the optional sandboxed page fetch is enabled (`PHISHGUARD_PAGE_FETCH_URL`), only the separate unprivileged sandbox container contacts the URL and returns derived signals, never HTML (see `docs/OPERATIONS.md`, section 10). The percent-encoded form a browser sends is accepted normally.
- List domains are validated against a hostname grammar: labels 1–63 characters, `[a-z0-9-]`, no leading/trailing hyphen, total length ≤ 253, at least one dot, no wildcard, no IP literal, no spaces. Full URLs are reduced to their hostname.
- SQL access uses SQLAlchemy expressions; no string-built SQL.
- Admin templates auto-escape all dynamic content. The one JSON block passed to JS (confirm dialogs) uses a data attribute, not inline script.
- Request bodies are Pydantic-validated; errors are returned in one envelope without stack traces.

### Abuse resistance

- Per-key sliding-window rate limit for API calls and `/metrics`, keyed by a hash of the API key; per-IP limit for login. Failed API key guesses are limited to 30 per client address per window. Defaults: 120 `/api/v1` requests per minute for the extension key, 240 for the admin key and `/metrics`, 10 failed login attempts per 5 minutes. Bulk checks cost one unit per URL; a rejected batch refunds the unit already charged.
- Request bodies are capped at `PHISHGUARD_MAX_REQUEST_BYTES` (1 MiB) by a streaming check, so a chunked upload without `Content-Length` is cut off instead of being buffered. Oversized requests get `413 payload_too_large` before JSON parsing or model work.
- Exceeded limits return 429 with `Retry-After` and rate-limit headers.
- URL length cap and model feature cost bound CPU per request; response cache reduces repeated work.
- The service returns generic errors for unexpected exceptions and logs details server-side without API keys or request bodies. Console paths (`/admin/...`) always render the HTML error page even when the client sends `Accept: application/json`.

### Extension

- The extension sends only URLs the user chooses to check (clicked links, right-clicked links, typed/current URL in popup) and the optional staff email. It does not read or transmit page contents, form data, cookies or browsing history.
- The content script is isolated from page scripts and never holds the API key. Only the service worker talks to the API.
- The warning page lives inside the extension origin (`chrome-extension://`), so a phishing page cannot forge it.
- Report notes are inserted with `textContent`, never `innerHTML`, preventing script injection from API data.
- When the API is unreachable, times out, rate-limits the client or rejects the URL, the extension shows an error page instead of silently opening the link. The page names the host that will open and shows the error code; continuing requires an explicit "Open ... anyway" action.
- The warning page shows the host a browser will open whenever the written URL hides it, for example `https://paypal.com@evil.example/login` or a backslash in the host. Ordinary links show the target once, without a duplicate host line.
- Users can disable click interception in options; right-click checks and popup checks remain available.

### Headers and transport

Responses set:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Content-Security-Policy` for console pages restricting scripts and styles to self (extension pages declare their own MV3 CSP)
- `Cache-Control: no-store` on API and admin responses
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS requests

### Secrets in logs and repo

- Logs record method, path without query string, status, latency and client role, never API keys or request bodies. Uvicorn's default access log is disabled because it prints query strings; the application's JSON request log is the supported access log.
- `.gitignore` excludes `.env`, databases, caches and virtual environments.
- No real phishing page is opened by tests or scripts.

## 4. Deployment guidance

### Local evaluation (default)

- Compose binds the app to `127.0.0.1:8000` by default. This is the safe default for a reviewer laptop.
- Generate real keys with `docker compose run --rm app python -m phishguard.cli gen-keys` (or `uv run python -m phishguard.cli gen-keys`), paste them into `.env` and set `PHISHGUARD_ENV=production` before sharing the instance with anyone else.
- The admin console has no default password other than the key in `.env`.

### Small-firm server deployment

1. Put the service behind an HTTPS reverse proxy (Caddy, nginx, Traefik) with a TLS certificate.
2. Set `PHISHGUARD_COOKIE_SECURE=1`, strong random `PHISHGUARD_ADMIN_KEY`, `PHISHGUARD_EXTENSION_KEY` and `PHISHGUARD_SESSION_SECRET` (at least 32 random bytes each).
3. Set `PHISHGUARD_BIND_ADDRESS=0.0.0.0` only when the port is reachable solely from trusted networks or the reverse proxy; better, keep the app bound to localhost and let the proxy reach it on the same host/network.
4. Restrict admin console access to the IT admin network where possible; staff only need `/api/v1/check`, `/api/v1/reports`, `/api/v1/me` and `/health`.
5. Back up the database with `python -m phishguard.cli backup` (see `docs/OPERATIONS.md`), and prune old verdict history with `prune`.
6. Rotate keys by editing `.env` and running `docker compose up -d`. Update extension options with the new extension key.

## 5. Retraining and model integrity

- Retraining only reads environment-configured public URLs and cached snapshots; redirects and response sizes are bounded.
- Candidate artifacts are written under the model directory and validated (bundle keys, feature list, finite prediction) before activation.
- Activation is an explicit admin action in the console or CLI. The previous model is archived, not deleted.
- Model files come from trusted build inputs. Joblib uses pickle, so only artifacts written by this application under `PHISHGUARD_MODEL_DIR` should be activated. The container runs as a non-root user with all Linux capabilities dropped, a read-only root filesystem and `no-new-privileges`.

## 6. Data protection

- Collected data: URLs checked (which can contain sensitive tokens in query strings), staff email if configured, optional report notes, list notes.
- Such URLs are visible to the admin and stored in SQLite. Do not put passwords in URLs; query-string secrets would be stored. The README tells staff to avoid checking links with secrets in the query string and admins to restrict database access.
- Reporter email and notes are visible only in the authenticated console.
- Retention is manual in v1. `python -m phishguard.cli prune --days N --apply` removes verdicts and attached reports older than N days; `VACUUM` reclaims disk space while the service is stopped.

## 7. Known residual risks and limitations

- Static API keys are shared per role; there is no individual staff account or audit trail of which admin key was used. A leaked extension key allows checks and spam reports, mitigated by rate limits and admin review.
- Local evaluation uses example keys; exposing it to a network without rotating them is unsafe. Production mode refuses start with those keys, but `PHISHGUARD_ENV=development` does not.
- No HTTPS termination is built in; use a reverse proxy in production.
- SQLite and in-memory rate limiting assume one app process. Multiple workers would need external state. Restarting the process also clears the windows, so a determined attacker gets a fresh budget after a restart.
- Client addresses come from the socket peer. Behind a reverse proxy, enable the proxy's forwarded headers and keep uvicorn's trusted proxy list limited to the proxy address; otherwise every client shares one login bucket. The default Compose setup binds to localhost and needs no proxy.
- The body cap buffers up to 1 MiB per in-flight request before routing. Raise `PHISHGUARD_MAX_REQUEST_BYTES` only if a trusted client needs larger batches, and size memory for concurrent uploads.
- URL-only classification cannot detect a phishing page hosted on a genuinely compromised or user-content domain with a clean-looking URL. It can also flag innocent URLs. Allow list, block list and staff reports exist to correct this.
- Extension intercepts link clicks only on pages where content scripts run; browser internal pages (`chrome://`, extension pages, PDF viewer) are not intercepted. Right-click and popup checks still work on links where the browser exposes them.
- An admin who allow-lists a malicious domain disables protection for that domain and its subdomains; the audit log records who did it.
- Model artifacts are loaded with `joblib`, which can execute code during deserialisation. Treat the model volume as privileged: only activate artifacts produced by this installation's retraining or shipped in the image, and restrict write access to the volumes.
- The container uses the mutable `python:3.12-slim` tag and installs version-pinned requirements without hashes. Pin the image digest and add hashes to `requirements.lock` for a hardened deployment.
- Optional sandboxed page fetch (disabled by default; `PHISHGUARD_PAGE_FETCH_URL` empty). When enabled, the check path asks a separate container to open the page once in headless Chromium with JavaScript disabled. The sandbox refuses `http`/`https` only, refuses private, loopback and link-local targets including DNS names that resolve to them, bounds navigation by timeout and HTML size, and returns derived signals only (status, final host, title, form and iframe counts, whether a password form posts to another registrable domain, external script hosts). The HTML is never returned, stored or logged. A fetch failure, timeout or bad response degrades to "no page signals" and never fails a check. The browser navigation is guarded against sub-resource requests to private addresses.

## 8. Reporting a vulnerability

This is a five-day evaluation project, not a production service. Report issues to the maintainer through the project repository. Do not include real API keys in reports.

