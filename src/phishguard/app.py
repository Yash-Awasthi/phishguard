"""FastAPI application: REST API, admin console, health and middleware."""

# ruff: noqa: E402

from __future__ import annotations

import hashlib
import os
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

# Single-row inference is slower than the thread setup when the BLAS/OpenMP pools
# spin up on every request, so default the serving process to one thread per pool.
for _pool_var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_pool_var, "1")

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import admin as admin_module
from .api import api_router
from .auth import resolve_api_key
from .config import APP_NAME, APP_VERSION, Settings, load_settings
from .db import Database
from .errors import ApiError
from .metrics import RequestMetrics, render_counter
from .ml import bootstrap_model
from .obs import configure_logging, log_request
from .ratelimit import SlidingWindowLimiter, rate_limit_headers
from .services import CheckService

_STATIC_DIR = Path(__file__).resolve().parent / "static"


class _BodyLimitMiddleware:
    """Reject request bodies over a byte cap before routing, including chunked uploads.

    Content-Length alone is not trustworthy: a chunked request has no declared
    length, so the body is read here with a running cap and replayed unchanged
    when it fits. This bounds memory before validation and model work.
    """

    def __init__(self, app: ASGIApp, limit: int, logger: Any) -> None:
        self.app = app
        self.limit = max(1024, int(limit))
        self.logger = logger

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        request_id = _scope_request_id(scope)
        scope.setdefault("state", {})["request_id"] = request_id
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > self.limit:
                size = f"over {self.limit * 2}" if total > self.limit * 2 else str(total)
                self.logger.warning(
                    "request body rejected",
                    extra={
                        "fields": {
                            "event": "payload_rejected",
                            "request_id": request_id,
                            "bytes": size,
                        }
                    },
                )
                response = JSONResponse(
                    {
                        "error": {
                            "code": "payload_too_large",
                            "message": f"Request bodies are limited to {self.limit} bytes.",
                            "details": None,
                        }
                    },
                    status_code=413,
                )
                response.headers["Cache-Control"] = "no-store"
                response.headers["X-Content-Type-Options"] = "nosniff"
                response.headers["X-Request-ID"] = request_id
                await response(scope, receive, send)
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break
        payload = b"".join(chunks)
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


def _scope_request_id(scope: Scope) -> str:
    for name, value in scope.get("headers") or []:
        if name == b"x-request-id":
            try:
                candidate = value.decode("latin-1").strip()[:64]
            except UnicodeDecodeError:  # pragma: no cover - header bytes are latin-1
                candidate = ""
            if candidate:
                return candidate
    return uuid.uuid4().hex[:16]


def _wants_json(request: Request) -> bool:
    path = request.url.path
    if path.startswith("/api/") or path in {"/health", "/metrics"}:
        return True
    if path.startswith("/admin"):
        return False
    accept = request.headers.get("accept", "")
    return "application/json" in accept and "text/html" not in accept


def _error_response(
    request: Request,
    status_code: int,
    code: str,
    message: str,
    *,
    details: Any = None,
    headers: dict[str, str] | None = None,
) -> Response:
    if _wants_json(request):
        error = ApiError(status_code, code, message, details=details, headers=headers)
        return JSONResponse(error.envelope(), status_code=status_code, headers=headers)
    title = (
        "Not found"
        if status_code == 404
        else "Something went wrong"
        if status_code >= 500
        else "Request failed"
    )
    response = admin_module.render_error_page(request, status_code, title, message)
    for key, value in (headers or {}).items():
        response.headers[key] = value
    return response


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the ASGI app. Tests can pass explicit settings."""

    resolved = settings or load_settings()
    logger = configure_logging(resolved)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db = Database.from_path(resolved.db_path)
        db.create_schema()
        model = bootstrap_model(db, resolved)
        app.state.db = db
        app.state.model = model
        app.state.service = CheckService(resolved, db, model)
        logger.info(
            "PhishGuard %s started with model %s",
            APP_VERSION,
            model.version,
            extra={"fields": {"event": "startup", "model_version": model.version, "env": resolved.env}},
        )
        try:
            yield
        finally:
            db.dispose()

    docs_enabled = resolved.env != "production"
    app = FastAPI(
        title=APP_NAME,
        version=APP_VERSION,
        description=(
            "Explainable phishing link checker. The check endpoint never visits the submitted URL; "
            "decisions are based on URL text, allow/block lists and a locally trained model."
        ),
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    app.state.settings = resolved
    app.state.logger = logger
    app.state.api_limiter = SlidingWindowLimiter()
    app.state.login_limiter = SlidingWindowLimiter()
    app.state.metrics = RequestMetrics()

    app.add_middleware(
        SessionMiddleware,
        secret_key=resolved.session_secret,
        session_cookie="pg_session",
        max_age=resolved.session_max_age_seconds,
        same_site="lax",
        https_only=resolved.cookie_secure,
    )

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    app.add_middleware(_BodyLimitMiddleware, limit=resolved.max_request_bytes, logger=logger)

    @app.middleware("http")
    async def request_context(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        started = time.perf_counter()
        request_id = (
            request.scope.get("state", {}).get("request_id")
            or request.headers.get("X-Request-ID", "").strip()[:64]
            or uuid.uuid4().hex[:16]
        )
        request.state.request_id = request_id
        request.state.principal = None
        try:
            response = await call_next(request)
        except Exception:  # pragma: no cover - last resort, handler below normally catches
            logger.exception(
                "unhandled request failure",
                extra={"fields": {"event": "request_error", "request_id": request_id}},
            )
            response = JSONResponse(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "An unexpected error occurred.",
                        "details": None,
                    }
                },
                status_code=500,
            )
        duration_ms = (time.perf_counter() - started) * 1000
        request.app.state.metrics.observe(request.url.path, duration_ms / 1000.0)
        response.headers["X-Request-ID"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith(("/api/", "/admin")) or request.url.path == "/":
            response.headers.setdefault("Cache-Control", "no-store")
        if request.url.path.startswith("/admin") or request.url.path == "/":
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            )
        principal = getattr(request.state, "principal", None)
        role = getattr(principal, "role", None)
        log_request(
            logger,
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=duration_ms,
            role=role,
        )
        return response

    # ------------------------------------------------------------------ errors

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> Response:
        if _wants_json(request):
            return JSONResponse(exc.envelope(), status_code=exc.status_code, headers=exc.headers)
        return _error_response(
            request, exc.status_code, exc.code, exc.message, details=exc.details, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> Response:
        errors = []
        for item in exc.errors():
            loc = ".".join(str(part) for part in item.get("loc", ()) if part not in {"body", "query", "path"})
            errors.append({"field": loc or "request", "message": str(item.get("msg", "Invalid value"))})
        first = errors[0] if errors else {"field": "request", "message": "Invalid request"}
        message = f"{first['field']}: {first['message']}" if first["field"] != "request" else first["message"]
        if _wants_json(request):
            return JSONResponse(
                {"error": {"code": "validation_error", "message": message, "details": errors}},
                status_code=422,
            )
        return _error_response(request, 422, "validation_error", message, details=errors)

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        message = str(exc.detail) if exc.detail else "Request failed."
        if exc.status_code == 404 and not _wants_json(request) and not request.url.path.startswith("/api/"):
            message = "The page or resource you requested does not exist."
        return _error_response(request, exc.status_code, code, message, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> Response:
        logger.exception(
            "unhandled exception",
            extra={
                "fields": {
                    "event": "unhandled_exception",
                    "request_id": getattr(request.state, "request_id", None),
                }
            },
        )
        return _error_response(
            request,
            500,
            "internal_error",
            "An unexpected error occurred. Check the server logs with the request ID.",
        )

    # ------------------------------------------------------------------ routes

    @app.get("/health", tags=["health"])
    def health(request: Request) -> Response:
        state = request.app.state
        database_ok = True
        try:
            with state.db.session() as session:
                session.execute(text("SELECT 1"))
        except Exception:
            database_ok = False
        service = getattr(state, "service", None)
        model = service.model if service is not None else None
        healthy = database_ok and model is not None
        payload = {
            "status": "ok" if healthy else "degraded",
            "service": "phishguard",
            "version": APP_VERSION,
            "database": "ok" if database_ok else "error",
            "model_version": model.version if model is not None else None,
            "uptime_seconds": round(max(0.0, time.monotonic() - state.service.started_at), 1)
            if getattr(state, "service", None)
            else 0.0,
        }
        return JSONResponse(payload, status_code=200 if healthy else 503)

    @app.get("/metrics", tags=["observability"], include_in_schema=False)
    def metrics(request: Request) -> Response:
        state = request.app.state
        supplied = request.headers.get("X-API-Key") or ""
        principal = resolve_api_key(state.settings, supplied.strip())
        if principal is None:
            client_host = request.client.host if request.client else "unknown"
            failure = state.api_limiter.check(
                f"auth-fail:{client_host}", 30, state.settings.rate_limit_window_seconds
            )
            if not failure.allowed:
                retry = max(1, int(failure.retry_after_seconds + 0.999))
                raise ApiError(
                    429,
                    "rate_limited",
                    f"Too many invalid API keys. Try again in {retry} second{'s' if retry != 1 else ''}.",
                    headers=rate_limit_headers(failure),
                )
            raise ApiError(401, "invalid_api_key", "Scrape /metrics with the admin key in X-API-Key.")
        if principal.role != "admin":
            raise ApiError(403, "forbidden", "The metrics endpoint requires the admin key.")
        limited = state.api_limiter.check(
            f"api:admin:{hashlib.sha256(supplied.strip().encode('utf-8')).hexdigest()[:16]}",
            state.settings.admin_rate_limit_requests,
            state.settings.rate_limit_window_seconds,
        )
        if not limited.allowed:
            retry = max(1, int(limited.retry_after_seconds + 0.999))
            raise ApiError(
                429,
                "rate_limited",
                f"Rate limit exceeded. Try again in {retry} second{'s' if retry != 1 else ''}.",
                headers=rate_limit_headers(limited),
            )
        with state.db.session() as session:
            stats = state.service.dashboard_stats(session)
        model = state.service.model
        lines = [
            "# HELP phishguard_checks_total Number of link checks recorded",
            "# TYPE phishguard_checks_total counter",
            f"phishguard_checks_total {stats['total_checks']}",
            "# HELP phishguard_checks_by_verdict_total Checks by verdict",
            "# TYPE phishguard_checks_by_verdict_total counter",
            f'phishguard_checks_by_verdict_total{{verdict="safe"}} {stats["safe"]}',
            f'phishguard_checks_by_verdict_total{{verdict="suspicious"}} {stats["suspicious"]}',
            f'phishguard_checks_by_verdict_total{{verdict="phishing"}} {stats["phishing"]}',
            "# HELP phishguard_checks_24h Checks in the last 24 hours",
            "# TYPE phishguard_checks_24h gauge",
            f"phishguard_checks_24h {stats['checks_24h']}",
            "# HELP phishguard_reports_open Unreviewed false positive reports",
            "# TYPE phishguard_reports_open gauge",
            f"phishguard_reports_open {stats['open_reports']}",
            "# HELP phishguard_list_entries Allow and block list sizes",
            "# TYPE phishguard_list_entries gauge",
            f'phishguard_list_entries{{kind="allow"}} {stats["allow_count"]}',
            f'phishguard_list_entries{{kind="block"}} {stats["block_count"]}',
            "# HELP phishguard_model_info Active model version",
            "# TYPE phishguard_model_info gauge",
            f'phishguard_model_info{{version="{model.version}"}} 1',
            "# HELP phishguard_app_info Running application version",
            "# TYPE phishguard_app_info gauge",
            f'phishguard_app_info{{version="{APP_VERSION}"}} 1',
            "# HELP phishguard_model_threshold Decision threshold for a verdict band",
            "# TYPE phishguard_model_threshold gauge",
            f'phishguard_model_threshold{{band="suspicious"}} {model.threshold_suspicious}',
            f'phishguard_model_threshold{{band="phishing"}} {model.threshold_phishing}',
            "# HELP phishguard_uptime_seconds Process uptime",
            "# TYPE phishguard_uptime_seconds gauge",
            f"phishguard_uptime_seconds {max(0.0, time.monotonic() - state.service.started_at):.1f}",
        ]
        cache = state.service.cache.stats()
        lines += [
            "# HELP phishguard_cache_requests_total Decision cache lookups",
            "# TYPE phishguard_cache_requests_total counter",
            f'phishguard_cache_requests_total{{result="hit"}} {cache["hits"]}',
            f'phishguard_cache_requests_total{{result="miss"}} {cache["misses"]}',
            "# HELP phishguard_cache_entries Decision cache entries",
            "# TYPE phishguard_cache_entries gauge",
            f"phishguard_cache_entries {cache['size']}",
        ]
        lines += render_counter(
            "phishguard_rate_limited_total",
            "Requests rejected by a rate limiter",
            [
                ({"limiter": "api"}, state.api_limiter.rejections),
                ({"limiter": "login"}, state.login_limiter.rejections),
            ],
        )
        lines += state.metrics.render()
        return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/admin", status_code=307)

    app.include_router(api_router)
    app.include_router(admin_module.router)

    return app
