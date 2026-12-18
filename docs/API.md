# REST API

Base URL: `http://127.0.0.1:8000` (Compose publishes on IPv4 loopback only). All endpoints return JSON unless noted. Timestamps are UTC ISO-8601. Interactive OpenAPI docs are available at `/docs` and `/openapi.json` unless `PHISHGUARD_ENV=production`.

## Authentication

Send the API key in the `X-API-Key` header. Never put it in the URL.

| Role | Key setting | Allowed |
| --- | --- | --- |
| `admin` | `PHISHGUARD_ADMIN_KEY` | All `/api/v1` endpoints and `/metrics` |
| `extension` | `PHISHGUARD_EXTENSION_KEY` | `GET /api/v1/me`, `POST /api/v1/check`, `POST /api/v1/check/bulk`, `POST /api/v1/reports` |

Optional staff identity header: `X-User-Email: staff@client.example` (validated as an email, max 254 characters). Recorded as `user` on the verdict. If absent, the key role is used (`extension` or `admin`).

Errors use one shape:

```json
{
  "error": {
    "code": "invalid_url",
    "message": "URL must use http or https.",
    "details": null
  }
}
```

| Status | When |
| --- | --- |
| 400 | Invalid URL scheme or host, invalid domain, list conflict or business rule violation |
| 401 | Missing or unknown API key |
| 403 | Valid key but endpoint requires admin |
| 404 | Resource or model version not found |
| 409 | Domain already on a list, or verdict already reported |
| 413 | Request body exceeds `PHISHGUARD_MAX_REQUEST_BYTES` (default 1 MiB); code `payload_too_large`. Applies to chunked bodies without a `Content-Length` too. |
| 422 | Request body or query validation failure, including empty or overlong values |
| 429 | Rate limit exceeded; response has `Retry-After` and `X-RateLimit-*` headers |

Rate limits cover every route under `/api/v1` and `GET /metrics`, not only checks and reports. The default is 120 requests per 60 seconds for the extension key and 240 per 60 seconds for the admin key. The limiter is keyed by the hash of the API key, so separate keys on separate deployments or proxies do not share a bucket. `POST /api/v1/check/bulk` costs one request per URL in the batch, so a 50-URL batch consumes 50 units. Unknown keys are rejected before the keyed limiter, and repeated failures from one client address are throttled at 30 per window. Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`. Limits are configured with `PHISHGUARD_RATE_LIMIT_PER_MINUTE`, `PHISHGUARD_ADMIN_RATE_LIMIT_PER_MINUTE` and `PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS`.

## Public

### `GET /health`

No authentication. Returns `200` with:

```json
{
  "status": "ok",
  "service": "phishguard",
  "version": "1.0.0",
  "database": "ok",
  "model_version": "v1",
  "uptime_seconds": 42.1
}
```

Returns `503` with `"status": "degraded"` if the database probe fails or no active model is loaded.

### `GET /metrics`

No API session; requires the admin key in `X-API-Key`. Returns Prometheus text exposition format (`text/plain; version=0.0.4`). An unknown or missing key returns `401`; a valid extension key returns `403`. See `docs/OPERATIONS.md` for the metric list and a scrape setup.

## Authenticated

### `GET /api/v1/me`

Returns the role and client name for the key, useful for the extension's "Test connection" button.

```json
{"role": "extension", "client": "extension", "staff_header": "X-User-Email"}
```

### `POST /api/v1/check`

Checks one URL. Allowed for `extension` and `admin`.

Request:

```json
{
  "url": "http://paypal-secure-login.example/verify/account",
  "user_email": "asha@client.example"
}
```

`user_email` is optional; the `X-User-Email` header takes precedence. `url` must be an absolute `http` or `https` URL of at most 4096 characters.

Response (`200`):

```json
{
  "verdict_id": 42,
  "url": "http://paypal-secure-login.example/verify/account",
  "normalized_url": "http://paypal-secure-login.example/verify/account",
  "hostname": "paypal-secure-login.example",
  "domain": "paypal-secure-login.example",
  "user": "asha@client.example",
  "verdict": "phishing",
  "action": "block",
  "score": 0.973,
  "source": "model",
  "reasons": [
    {"code": "suspicious_token_count", "text": "The link contains phishing-style words such as 'login' and 'verify'.", "contribution": 0.34},
    {"code": "brand_token_in_host", "text": "The hostname uses the brand name 'paypal', but the registered domain is 'paypal-secure-login.example'.", "contribution": 0.21},
    {"code": "tld_risk", "text": "The link uses the .example top-level domain, which is less common for established login pages.", "contribution": 0.09}
  ],
  "model_version": "v1",
  "cached": false,
  "checked_at": "2026-12-15T12:00:00Z",
  "thresholds": {"suspicious": 0.22, "phishing": 0.47},
  "latency_ms": 18.4
}
```

Notes:

- `verdict`: `safe` | `suspicious` | `phishing`; `action`: `allow` | `warn` | `block`.
- `source`: `model` | `allowlist` | `blocklist`. An allow-list hit always returns `safe` / `allow` even if the domain is also on the block list.
- `reasons` always contains at least one item; risky model verdicts contain at least two.
- Deterministic safeguards can raise a model verdict for canonical impersonations: raw IP hosts, userinfo sections before an `@`, digit-substituted brand lookalikes, punycode brand imitations (including labels written entirely in confusable characters), and brand names outside their domain on a high-risk TLD. Known URL shorteners are capped at `suspicious`. The allow list still takes precedence.
- `X-Cache` response header: `HIT`, `MISS` or `BYPASS`.
- The app process never fetches the submitted URL. With the optional sandboxed page fetch enabled (`PHISHGUARD_PAGE_FETCH_URL` set), the check also returns derived `page_signals` and may add page reasons such as `page_password_form_offsite`; the HTML is never returned or stored. Without it, no URL is contacted.

Errors: `400 invalid_url`, `401`, `422` for schema validation, `429`. A URL with raw control characters, invisible Unicode formatting characters (bidirectional overrides, zero-width joiners and soft hyphens) or a space is rejected as `invalid_url`; the percent-encoded form a browser sends is accepted.

### `POST /api/v1/check/bulk`

Checks between 1 and 50 URLs in one request. Allowed for `extension` and `admin`.

Request:

```json
{
  "urls": [
    "https://www.example.com/",
    "http://paypal-secure-login.example/verify/account",
    "not-a-url"
  ],
  "user_email": "asha@client.example"
}
```

Response (`200`):

```json
{
  "count": 3,
  "summary": {"safe": 1, "suspicious": 0, "phishing": 1, "errors": 1},
  "results": [
    {"verdict_id": 43, "url": "https://www.example.com/", "verdict": "safe", "action": "allow", "score": 0.002, "...": "same fields as /check"},
    {"verdict_id": 44, "url": "http://paypal-secure-login.example/verify/account", "verdict": "phishing", "action": "block", "score": 0.98, "...": "same fields as /check"},
    {"url": "not-a-url", "error": {"code": "invalid_url", "message": "URL must use http or https."}}
  ]
}
```

Notes:

- Each URL that passes validation produces a normal verdict row and a full `/check` payload.
- A URL that fails validation produces an `error` object instead of failing the whole batch. Invalid items do not create verdict rows.
- Results keep the order of the submitted URLs.
- The batch is charged against the caller's rate limit at one unit per URL. If the budget cannot cover the whole batch, the request returns `429` before any URL is checked.
- `X-Cache-Hits` reports how many results came from the decision cache; each result also carries `cached`.

Errors: `401`, `422` (empty list, more than 50 URLs, invalid email), `429`.

### `POST /api/v1/reports`

Reports a false positive for a verdict created by `/check`. Allowed for `extension` and `admin`. Only `suspicious` and `phishing` verdicts can be reported; a `safe` verdict returns `422 report_not_applicable`, because reporting a link that was allowed is not a correction.

Request:

```json
{
  "verdict_id": 42,
  "note": "This is our supplier's portal.",
  "reporter_email": "asha@client.example"
}
```

`note` is optional (max 500 characters). Reporter email comes from the body or `X-User-Email`; if both are missing and the verdict's recorded user is a valid email address, that address is used. Otherwise the reporter is left empty.

Response (`201`):

```json
{
  "id": 7,
  "verdict_id": 42,
  "status": "open",
  "created_at": "2026-12-15T12:01:00Z"
}
```

Errors: `404 verdict_not_found`, `409 already_reported` (one report per verdict), `422` (including `report_not_applicable` when the verdict is `safe`), `429`.

## Admin API

All routes below require the admin key.

### `GET /api/v1/admin/verdicts`

Query: `verdict` (`safe|suspicious|phishing`), `q` (substring of URL, hostname, domain or user), `limit` (1–200, default 50), `offset` (default 0).

Returns:

```json
{
  "items": [
    {
      "verdict_id": 42,
      "checked_at": "...",
      "url": "...",
      "domain": "...",
      "user": "...",
      "verdict": "phishing",
      "action": "block",
      "score": 0.973,
      "source": "model",
      "cached": false,
      "reasons": [
        { "code": "brand_lookalike", "text": "...", "contribution": 0.12 }
      ],
      "reasons_count": 1
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

Each item carries the same stored `reasons` list and `reasons_count` as the verdict detail, so a history listing shows why a verdict was reached without a second request. The console verdict table has a Reasons column and the CSV export ends with a `reasons` column holding the reason texts joined by ` | `.

### `GET /api/v1/admin/verdicts/{verdict_id}`

Returns the full verdict including `reasons`, `features` (model decisions only), `page_signals` (when the optional sandboxed page fetch was enabled for that check), `normalized_url`, `hostname`, `api_client`, `latency_ms` and any report attached.

### `GET /api/v1/admin/lists`

Query: `kind=allow|block` (optional). Returns `{"items": [{"id", "kind", "domain", "note", "created_by", "created_at"}], "total": n}`.

### `POST /api/v1/admin/lists`

Request: `{"kind": "allow", "domain": "supplier.example", "note": "Invoice portal"}`.

Accepts a bare domain, a hostname with a port, or a full `http(s)` URL and reduces it to the hostname (lowercase, trailing dot removed). Rejects wildcards, spaces, IP-literal addresses, invalid labels, overlong values and entries that overlap the other list.

Response (`201`): the created entry. Errors: `400 invalid_domain`, `409 list_conflict`, `409 already_listed`.

### `DELETE /api/v1/admin/lists/{id}`

Deletes an entry. Returns `204`. `404 list_entry_not_found` if missing.

### `GET /api/v1/admin/reports`

Query: `status=open|reviewed|dismissed` (optional), `limit` (1–200, default 100). Returns reports joined with verdict URL, domain, verdict and user.

### `PATCH /api/v1/admin/reports/{id}`

Request: `{"status": "reviewed"}` or `{"status": "dismissed"}` or `{"status": "open"}`. Updates status and reviewer fields. Returns updated report. Errors: `404 report_not_found`, `422`.

### `POST /api/v1/admin/models/{version}/activate`

Validates and activates a candidate or archived model. Activating an archived version rolls back to it; the previously active version becomes archived. Returns the new active model summary. Errors: `404 model_not_found`, `400 model_not_candidate` (for rejected versions), `500 model_load_failed` (the previous active model remains active).

### `POST /api/v1/admin/models/{version}/reject`

Marks a candidate as rejected so it cannot be activated. Returns the rejected model summary. Errors: `404 model_not_found`, `400 model_not_candidate` when the version is not a candidate.

### `GET /api/v1/admin/models`

Returns the active model, all versions (with metrics), cache stats and thresholds.

### `POST /api/v1/admin/check`

Admin convenience endpoint that checks a URL and records `api_client = admin`. Same body and response as `POST /api/v1/check`; used for scripted smoke tests. Rate limited with the admin bucket.

## Admin console routes (HTML)

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Redirects to `/admin` |
| GET | `/admin/login` | Login form |
| POST | `/admin/login` | Authenticate admin key, set session, redirect to `/admin` |
| POST | `/admin/logout` | Clear session |
| GET | `/admin` | Dashboard |
| GET | `/admin/verdicts` | Verdict history with verdict, period and search filters and pagination |
| GET | `/admin/verdicts.csv` | CSV export of the same filters (first 20,000 rows) |
| GET | `/admin/verdicts/{id}` | Verdict detail with reasons and features |
| GET | `/admin/domains` | Top flagged domains |
| GET | `/admin/lists` | Allow/block list management |
| POST | `/admin/lists` | Add list entry |
| POST | `/admin/lists/{id}/delete` | Remove list entry |
| GET | `/admin/reports` | Staff false-positive reports |
| POST | `/admin/reports/{id}/status` | Set report status |
| POST | `/admin/reports/{id}/allow` | Allow domain and mark reviewed |
| GET | `/admin/model` | Model version, metrics, candidates |
| POST | `/admin/model/{version}/activate` | Activate candidate or archived version (rollback) |
| POST | `/admin/model/{version}/reject` | Mark candidate rejected |
| GET | `/admin/extension.zip` | Download packaged extension |
| GET | `/admin/audit` | Recent audit log |

All console `POST` routes require a valid session and CSRF token. Unauthenticated requests redirect to `/admin/login`.

## Example session

```bash
# Set keys from .env
KEY="pg_ext_local_demo_key"
ADMIN="pg_admin_local_demo_key"

# Health
curl http://localhost:8000/health

# Check a URL as staff
curl -s -X POST http://localhost:8000/api/v1/check \
  -H "X-API-Key: $KEY" \
  -H "X-User-Email: asha@client.example" \
  -H "Content-Type: application/json" \
  -d '{"url":"http://paypal-secure-login.example/verify/account"}'

# Report a false positive for verdict 1
curl -s -X POST http://localhost:8000/api/v1/reports \
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"verdict_id":1,"note":"Supplier portal"}'

# Add an allow-list domain as admin
curl -s -X POST http://localhost:8000/api/v1/admin/lists \
  -H "X-API-Key: $ADMIN" -H "Content-Type: application/json" \
  -d '{"kind":"allow","domain":"supplier.example","note":"Invoice portal"}'
```
