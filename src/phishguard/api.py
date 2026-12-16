"""REST API routes under /api/v1."""

from __future__ import annotations

import hashlib
import math
from typing import Any

from fastapi import APIRouter, Depends, Header, Path, Query, Request, Response

from .auth import ApiPrincipal, resolve_api_key
from .errors import ApiError
from .ml import VERSION_PATTERN, ModelLoadError
from .ratelimit import rate_limit_headers
from .schemas import BulkCheckRequest, CheckRequest, ListCreate, ReportCreate, ReportUpdate, is_valid_email
from .services import resolve_user

api_router = APIRouter(prefix="/api/v1", tags=["api"])


def _key_fingerprint(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]


def _client_host(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _limited_principal(
    request: Request,
    response: Response,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> ApiPrincipal:
    state = request.app.state
    if not x_api_key or not x_api_key.strip():
        raise ApiError(401, "missing_api_key", "Provide an API key in the X-API-Key header.")
    raw_key = x_api_key.strip()
    principal = resolve_api_key(state.settings, raw_key)
    if principal is None:
        # Count failed attempts per client so key guessing is throttled.
        failure = state.api_limiter.check(
            f"auth-fail:{_client_host(request)}", 30, state.settings.rate_limit_window_seconds
        )
        if not failure.allowed:
            retry = max(1, math.ceil(failure.retry_after_seconds))
            raise ApiError(
                429,
                "rate_limited",
                f"Too many invalid API keys. Try again in {retry} second{'s' if retry != 1 else ''}.",
                headers=rate_limit_headers(failure),
            )
        raise ApiError(401, "invalid_api_key", "The API key was not recognised.")
    limit = (
        state.settings.admin_rate_limit_requests
        if principal.role == "admin"
        else state.settings.api_rate_limit_requests
    )
    result = state.api_limiter.check(
        f"api:{principal.role}:{_key_fingerprint(raw_key)}",
        limit,
        state.settings.rate_limit_window_seconds,
    )
    headers = rate_limit_headers(result)
    if not result.allowed:
        retry = max(1, math.ceil(result.retry_after_seconds))
        raise ApiError(
            429,
            "rate_limited",
            f"Rate limit exceeded. Try again in {retry} second{'s' if retry != 1 else ''}.",
            headers=headers,
        )
    for key, value in headers.items():
        response.headers[key] = value
    request.state.principal = principal
    request.state.api_key_fingerprint = _key_fingerprint(raw_key)
    request.state.api_limit = limit
    return principal


def _admin_principal(principal: ApiPrincipal = Depends(_limited_principal)) -> ApiPrincipal:
    if principal.role != "admin":
        raise ApiError(403, "forbidden", "This endpoint requires the admin API key.")
    return principal


def _optional_email(header_value: str | None, body_value: str | None) -> str | None:
    chosen = (header_value or "").strip() or (body_value or "").strip()
    if not chosen:
        return None
    if not is_valid_email(chosen):
        raise ApiError(422, "invalid_reporter_email", "reporter_email must be a valid email address.")
    return chosen


@api_router.get("/me")
def me(principal: ApiPrincipal = Depends(_limited_principal)) -> dict[str, Any]:
    return {"role": principal.role, "client": principal.client, "staff_header": "X-User-Email"}


def _check_impl(
    request: Request,
    response: Response,
    principal: ApiPrincipal,
    payload: CheckRequest,
    *,
    client: str,
) -> dict[str, Any]:
    user = resolve_user(client, request.headers.get("X-User-Email"), payload.user_email)
    state = request.app.state
    with state.db.session() as session:
        outcome = state.service.check_url(session, url=payload.url, user=user, api_client=client)
    response.headers["X-Cache"] = outcome.cache_status
    return outcome.payload


@api_router.post("/check")
def check_url(
    payload: CheckRequest,
    request: Request,
    response: Response,
    principal: ApiPrincipal = Depends(_limited_principal),
) -> dict[str, Any]:
    return _check_impl(request, response, principal, payload, client=principal.client)


@api_router.post("/check/bulk")
def check_bulk(
    payload: BulkCheckRequest,
    request: Request,
    response: Response,
    principal: ApiPrincipal = Depends(_limited_principal),
) -> dict[str, Any]:
    """Check up to 50 URLs in one request.

    Each URL produces its own verdict; a URL that fails validation does not
    fail the batch. The whole batch is charged against the caller's rate limit
    at one unit per URL, so batching cannot bypass the budget.
    """

    state = request.app.state
    cost = len(payload.urls)
    if cost > 1:
        limit = int(request.state.api_limit)
        key = f"api:{principal.role}:{request.state.api_key_fingerprint}"
        extra = state.api_limiter.check(
            key,
            limit,
            state.settings.rate_limit_window_seconds,
            cost=cost - 1,
        )
        if not extra.allowed:
            # The dependency already charged the first URL; return it so a
            # rejected batch costs nothing.
            state.api_limiter.refund(key, 1)
            retry = max(1, math.ceil(extra.retry_after_seconds))
            raise ApiError(
                429,
                "rate_limited",
                f"Rate limit exceeded for a batch of {cost}. Try again in {retry} second{'s' if retry != 1 else ''}.",
                headers=rate_limit_headers(extra),
            )
    user = resolve_user(principal.client, request.headers.get("X-User-Email"), payload.user_email)
    results: list[dict[str, Any]] = []
    counts = {"safe": 0, "suspicious": 0, "phishing": 0, "errors": 0}
    hits = 0
    with state.db.session() as session:
        for url in payload.urls:
            try:
                outcome = state.service.check_url(session, url=url, user=user, api_client=principal.client)
            except ApiError as exc:
                counts["errors"] += 1
                results.append(
                    {
                        "url": url,
                        "error": {"code": exc.code, "message": exc.message},
                    }
                )
                continue
            counts[outcome.payload["verdict"]] += 1
            hits += 1 if outcome.cache_status == "HIT" else 0
            results.append(outcome.payload)
    response.headers["X-Cache-Hits"] = str(hits)
    return {"results": results, "count": len(results), "summary": counts}


@api_router.post("/reports", status_code=201)
def create_report(
    payload: ReportCreate,
    request: Request,
    principal: ApiPrincipal = Depends(_limited_principal),
) -> dict[str, Any]:
    reporter = _optional_email(request.headers.get("X-User-Email"), payload.reporter_email)
    state = request.app.state
    with state.db.session() as session:
        return state.service.submit_report(
            session,
            verdict_id=payload.verdict_id,
            note=payload.note,
            reporter_email=reporter,
            actor=principal.client,
        )


# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------


@api_router.get("/admin/verdicts")
def admin_list_verdicts(
    request: Request,
    verdict: str | None = Query(default=None, pattern="^(safe|suspicious|phishing)$"),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.list_verdicts(
            session, verdict=verdict, q=q, limit=limit, offset=offset
        )


@api_router.get("/admin/verdicts/{verdict_id}")
def admin_get_verdict(
    request: Request,
    verdict_id: int = Path(ge=1),
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.get_verdict(session, verdict_id)


@api_router.get("/admin/lists")
def admin_list_entries(
    request: Request,
    kind: str | None = Query(default=None, pattern="^(allow|block)$"),
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.list_entries(session, kind=kind)


@api_router.post("/admin/lists", status_code=201)
def admin_add_list_entry(
    payload: ListCreate,
    request: Request,
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.add_list_entry(
            session, kind=payload.kind, domain=payload.domain, note=payload.note, actor="admin"
        )


@api_router.delete("/admin/lists/{entry_id}", status_code=204)
def admin_delete_list_entry(
    request: Request,
    entry_id: int = Path(ge=1),
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> Response:
    with request.app.state.db.session() as session:
        request.app.state.service.delete_list_entry(session, entry_id, actor="admin")
    return Response(status_code=204)


@api_router.get("/admin/reports")
def admin_list_reports(
    request: Request,
    status: str | None = Query(default=None, pattern="^(open|reviewed|dismissed)$"),
    limit: int = Query(default=100, ge=1, le=200),
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.list_reports(session, status=status, limit=limit)


@api_router.patch("/admin/reports/{report_id}")
def admin_update_report(
    payload: ReportUpdate,
    request: Request,
    report_id: int = Path(ge=1),
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.update_report_status(
            session, report_id, payload.status, actor="admin"
        )


@api_router.get("/admin/models")
def admin_list_models(
    request: Request,
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    with request.app.state.db.session() as session:
        return request.app.state.service.list_models(session)


def _activate_or_reject(request: Request, version: str, *, activate: bool) -> dict[str, Any]:
    if not VERSION_PATTERN.match(version):
        raise ApiError(404, "model_not_found", f"Model version '{version}' was not found.")
    service = request.app.state.service
    try:
        if activate:
            loaded = service.activate(version, actor="admin")
            return {
                "version": loaded.version,
                "active": True,
                "threshold_suspicious": loaded.threshold_suspicious,
                "threshold_phishing": loaded.threshold_phishing,
                "cache_cleared": True,
            }
        row = service.reject(version, actor="admin")
        return {"version": row.version, "status": row.status}
    except LookupError as exc:
        raise ApiError(404, "model_not_found", str(exc)) from exc
    except ValueError as exc:
        raise ApiError(400, "model_not_candidate", str(exc)) from exc
    except ModelLoadError as exc:
        raise ApiError(500, "model_load_failed", f"The model could not be activated: {exc}") from exc


@api_router.post("/admin/models/{version}/activate")
def admin_activate_model(
    version: str,
    request: Request,
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    return _activate_or_reject(request, version, activate=True)


@api_router.post("/admin/models/{version}/reject")
def admin_reject_model(
    version: str,
    request: Request,
    _principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    return _activate_or_reject(request, version, activate=False)


@api_router.post("/admin/check")
def admin_check_url(
    payload: CheckRequest,
    request: Request,
    response: Response,
    principal: ApiPrincipal = Depends(_admin_principal),
) -> dict[str, Any]:
    return _check_impl(request, response, principal, payload, client="admin")
