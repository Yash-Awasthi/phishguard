"""Server-rendered admin console routes under /admin."""

from __future__ import annotations

import csv
import hmac
import io
import math
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from .auth import csrf_matches, new_csrf_token
from .config import APP_NAME, APP_VERSION
from .domains import DomainError, domain_matches, normalize_list_domain
from .errors import ApiError
from .features import FEATURE_LABELS, FEATURE_NAMES
from .ml import VERSION_PATTERN, ModelLoadError
from .packaging import build_extension_zip, extension_zip_filename

router = APIRouter(prefix="/admin", tags=["console"], include_in_schema=False)
_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))
ACTION_LABELS = {
    "list.add": "Added a list entry",
    "list.delete": "Removed a list entry",
    "list.import.allow": "Imported allow list entries",
    "list.import.block": "Imported block list entries",
    "report.create": "Filed a false positive report",
    "report.status": "Changed a report decision",
    "model.activate": "Activated a model version",
    "model.reject": "Discarded a candidate model",
    "model.bootstrap": "Registered the bundled model",
    "model.repair": "Repaired the active model row",
    "model.refresh": "Refreshed stored model thresholds from the bundled artifact",
    "model.candidate": "Wrote a retraining candidate",
    "retention.prune": "Pruned old verdict history",
}
templates.env.globals.update(
    app_name=APP_NAME, app_version=APP_VERSION, action_labels=ACTION_LABELS
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pop_flashes(request: Request) -> list[dict[str, str]]:
    flashes = request.session.pop("flashes", [])
    return list(flashes) if isinstance(flashes, list) else []


def _flash(request: Request, category: str, message: str) -> None:
    flashes = list(request.session.get("flashes", []))
    flashes.append({"category": category, "message": message})
    request.session["flashes"] = flashes


def _is_admin(request: Request) -> bool:
    return request.session.get("admin") is True


def _context(request: Request, *, section: str, **extra: Any) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "request": request,
        "section": section,
        "csrf_token": request.session.get("csrf", ""),
        "flashes": _pop_flashes(request),
        "admin_signed_in": _is_admin(request),
    }
    ctx.update(extra)
    return ctx


def _login_redirect() -> RedirectResponse:
    return RedirectResponse("/admin/login", status_code=303)


def _safe_next(raw: str, default: str) -> str:
    value = (raw or "").strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return default
    if (
        value.startswith("/admin")
        and "//" not in value
        and ".." not in value
        and "\\" not in value
    ):
        return value
    return default


def _render_error(
    request: Request, status_code: int, title: str, message: str, *, signed_in: bool | None = None
) -> HTMLResponse:
    if signed_in is None:
        signed_in = _is_admin(request)
    ctx = _context(request, section="", error_title=title, error_message=message)
    ctx["admin_signed_in"] = signed_in
    return templates.TemplateResponse(request, "admin/error.html", ctx, status_code=status_code)


def render_error_page(request: Request, status_code: int, title: str, message: str) -> HTMLResponse:
    """Used by the app-level exception handler for console errors."""

    return _render_error(request, status_code, title, message)


def _csrf_failure(request: Request) -> HTMLResponse:
    return _render_error(
        request,
        403,
        "Security check failed",
        "Your form session expired or the security token was missing. Go back, refresh the page and try again.",
    )


def _safe_int(raw: str | None, default: int) -> int:
    try:
        return int(raw or default)
    except (TypeError, ValueError):
        return default


def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formulas without changing non-string cells."""
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + value
    return value


def _login_response(
    request: Request,
    *,
    error: str | None = None,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    signed_out: bool = False,
) -> HTMLResponse:
    if not request.session.get("login_csrf"):
        request.session["login_csrf"] = new_csrf_token()
    ctx = {
        "request": request,
        "csrf_token": request.session["login_csrf"],
        "error": error,
        "signed_out": signed_out,
        "flashes": _pop_flashes(request),
    }
    return templates.TemplateResponse(
        request, "admin/login.html", ctx, status_code=status_code, headers=headers
    )


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


@router.get("/login")
def login_page(request: Request) -> Response:
    if _is_admin(request):
        return RedirectResponse("/admin", status_code=303)
    return _login_response(request, signed_out=request.query_params.get("signed_out") == "1")


@router.post("/login")
async def login_submit(request: Request) -> Response:
    form = await request.form()
    token = str(form.get("csrf_token") or "")
    if not csrf_matches(request.session.get("login_csrf"), token):
        return _login_response(
            request,
            error="Your sign-in form expired. Please try again.",
            status_code=403,
        )
    state = request.app.state
    ip = request.client.host if request.client else "unknown"
    limit_key = f"login:{ip}"
    submitted = str(form.get("key") or "").strip()
    if submitted and hmac.compare_digest(submitted.encode("utf-8"), state.settings.admin_key.encode("utf-8")):
        state.login_limiter.reset(limit_key)
        request.session.clear()
        request.session["admin"] = True
        request.session["csrf"] = new_csrf_token()
        _flash(request, "success", "Signed in. Welcome to the admin console.")
        return RedirectResponse("/admin", status_code=303)
    limited = state.login_limiter.check(
        limit_key, state.settings.login_rate_limit, state.settings.login_rate_limit_window_seconds
    )
    if not limited.allowed:
        request.session["login_csrf"] = new_csrf_token()
        wait = max(1, math.ceil(limited.retry_after_seconds))
        return _login_response(
            request,
            error=f"Too many sign-in attempts. Try again in {wait} second{'s' if wait != 1 else ''}.",
            status_code=429,
            headers={"Retry-After": str(wait)},
        )
    request.session["login_csrf"] = new_csrf_token()
    return _login_response(
        request,
        error="That admin key was not recognised. Check the PHISHGUARD_ADMIN_KEY value in your .env file.",
        status_code=401,
    )


@router.post("/logout")
async def logout(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    request.session.clear()
    _flash(request, "success", "You have been signed out.")
    return RedirectResponse("/admin/login", status_code=303)


# ---------------------------------------------------------------------------
# Dashboard, verdicts, domains
# ---------------------------------------------------------------------------


def _run_add_list(state: Any, kind: str, domain: str, note: str) -> dict[str, Any]:
    with state.db.session() as session:
        return state.service.add_list_entry(session, kind=kind, domain=domain, note=note, actor="admin")


def _run_delete_list(state: Any, entry_id: int) -> None:
    with state.db.session() as session:
        state.service.delete_list_entry(session, entry_id, actor="admin")


def _run_report_status(state: Any, report_id: int, status: str) -> None:
    with state.db.session() as session:
        state.service.update_report_status(session, report_id, status, actor="admin")


def _run_allow_report(state: Any, report_id: int) -> dict[str, Any]:
    with state.db.session() as session:
        return state.service.allow_report_domain(session, report_id, actor="admin")


def _format_duration(seconds: float) -> str:
    """Human uptime label for the console; weeks and months stay in days."""
    total = int(max(0.0, seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {minutes} m"
    if minutes:
        return f"{minutes} m"
    return f"{total} s"


@router.get("")
def dashboard(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    with state.db.session() as session:
        stats = state.service.dashboard_stats(session)
    uptime = max(0.0, time.monotonic() - state.service.started_at)
    ctx = _context(
        request,
        section="dashboard",
        stats=stats,
        uptime_label=_format_duration(uptime),
        model=state.service.model,
    )
    return templates.TemplateResponse(request, "admin/dashboard.html", ctx)


@router.get("/verdicts")
def verdicts(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    verdict_filter = request.query_params.get("verdict") or ""
    if verdict_filter not in {"safe", "suspicious", "phishing"}:
        verdict_filter = ""
    q = (request.query_params.get("q") or "").strip()[:200]
    days = _safe_int(request.query_params.get("days"), 0)
    days = days if days in {7, 30, 90} else 0
    since = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=days) if days else None
    page = max(1, _safe_int(request.query_params.get("page"), 1))
    limit = 25
    with state.db.session() as session:
        data = state.service.list_verdicts(
            session,
            verdict=verdict_filter or None,
            q=q or None,
            since=since,
            limit=limit,
            offset=(page - 1) * limit,
        )
    total = data["total"]
    pages = max(1, math.ceil(total / limit))
    if page > pages:
        page = pages
        if total > 0:
            with state.db.session() as session:
                data = state.service.list_verdicts(
                    session,
                    verdict=verdict_filter or None,
                    q=q or None,
                    since=since,
                    limit=limit,
                    offset=(page - 1) * limit,
                )

    def query_params(number: int, *, with_page: bool) -> dict[str, str]:
        params: dict[str, str] = {}
        if verdict_filter:
            params["verdict"] = verdict_filter
        if q:
            params["q"] = q
        if days:
            params["days"] = str(days)
        if with_page and number > 1:
            params["page"] = str(number)
        return params

    def page_url(number: int) -> str:
        params = query_params(number, with_page=True)
        return "/admin/verdicts" + ("?" + urlencode(params) if params else "")

    export_params = query_params(page, with_page=False)
    export_url = "/admin/verdicts.csv" + ("?" + urlencode(export_params) if export_params else "")

    ctx = _context(
        request,
        section="verdicts",
        items=data["items"],
        total=total,
        page=page,
        pages=pages,
        verdict_filter=verdict_filter,
        q=q,
        days=days or "",
        export_url=export_url,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page < pages else None,
    )
    return templates.TemplateResponse(request, "admin/verdicts.html", ctx)


@router.get("/verdicts.csv")
def verdicts_export(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    verdict_filter = request.query_params.get("verdict") or ""
    if verdict_filter not in {"safe", "suspicious", "phishing"}:
        verdict_filter = ""
    q = (request.query_params.get("q") or "").strip()[:200]
    days = _safe_int(request.query_params.get("days"), 0)
    days = days if days in {7, 30, 90} else 0
    since = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=days) if days else None
    with state.db.session() as session:
        rows = state.service.export_verdicts(
            session, verdict=verdict_filter or None, q=q or None, since=since
        )
    buffer = io.StringIO()
    columns = [
        "id",
        "checked_at",
        "url",
        "hostname",
        "domain",
        "verdict",
        "action",
        "score",
        "source",
        "model_version",
        "user",
        "api_client",
        "cached",
        "latency_ms",
        "reasons",
    ]
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows({key: _csv_safe(value) for key, value in row.items()} for row in rows)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    filename = f"phishguard-verdicts-{stamp}.csv"
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Rows": str(len(rows)),
        },
    )


@router.get("/verdicts/{verdict_id}")
def verdict_detail(verdict_id: int, request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    try:
        with state.db.session() as session:
            data = state.service.get_verdict(session, verdict_id)
    except ApiError:
        return _render_error(request, 404, "Verdict not found", f"There is no verdict with ID {verdict_id}.")
    feature_rows: list[dict[str, Any]] = []
    features = data.get("features")
    if isinstance(features, dict):
        for name in FEATURE_NAMES:
            if name in features:
                raw = features[name]
                display: Any = raw
                if isinstance(raw, float):
                    display = int(raw) if raw.is_integer() else f"{raw:.3f}"
                feature_rows.append(
                    {"name": name, "label": FEATURE_LABELS.get(name, name), "display": display}
                )
    page_signals = data.get("page_signals")
    page_rows: list[dict[str, Any]] = []
    if isinstance(page_signals, dict):
        for key in (
            "status",
            "final_host",
            "title",
            "password_fields",
            "form_count",
            "form_posts_other_domain",
            "iframe_count",
            "hidden_iframe_count",
            "external_script_hosts",
        ):
            if key in page_signals:
                value = page_signals[key]
                if isinstance(value, bool):
                    display = "yes" if value else "no"
                elif isinstance(value, list):
                    display = ", ".join(str(item) for item in value) or "none"
                else:
                    display = value
                page_rows.append({"name": key, "display": display})
    ctx = _context(
        request, section="verdicts", verdict=data, feature_rows=feature_rows, page_rows=page_rows
    )
    return templates.TemplateResponse(request, "admin/verdict_detail.html", ctx)


@router.get("/domains")
def flagged_domains(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    with state.db.session() as session:
        rows = state.service.top_flagged_domains(session, limit=100)
        entries = state.service.list_entries(session)["items"]
    allow_entries = [e["domain"] for e in entries if e["kind"] == "allow"]
    block_entries = [e["domain"] for e in entries if e["kind"] == "block"]
    for row in rows:
        row["on_allow_list"] = any(domain_matches(row["domain"], entry) for entry in allow_entries)
        row["on_block_list"] = any(domain_matches(row["domain"], entry) for entry in block_entries)
        try:
            normalize_list_domain(row["domain"])
            row["listable"] = True
        except DomainError:
            row["listable"] = False
    ctx = _context(request, section="domains", domains=rows)
    return templates.TemplateResponse(request, "admin/domains.html", ctx)


# ---------------------------------------------------------------------------
# Lists
# ---------------------------------------------------------------------------


@router.get("/lists")
def lists_page(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    with state.db.session() as session:
        entries = state.service.list_entries(session)["items"]
    allow_entries = [e for e in entries if e["kind"] == "allow"]
    block_entries = [e for e in entries if e["kind"] == "block"]
    ctx = _context(
        request,
        section="lists",
        allow_entries=allow_entries,
        block_entries=block_entries,
        total_entries=len(entries),
    )
    return templates.TemplateResponse(request, "admin/lists.html", ctx)


@router.post("/lists")
async def add_list(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    kind = str(form.get("kind") or "").strip()
    domain = str(form.get("domain") or "").strip()
    note = str(form.get("note") or "").strip()[:500]
    next_url = _safe_next(str(form.get("next") or ""), "/admin/lists")
    state = request.app.state
    try:
        entry = await run_in_threadpool(
            _run_add_list, state, kind, domain, note
        )
        _flash(request, "success", f"{entry['domain']} was added to the {entry['kind']} list.")
    except ApiError as exc:
        _flash(request, "error", exc.message)
    return RedirectResponse(next_url, status_code=303)


@router.post("/lists/{entry_id}/delete")
async def delete_list(entry_id: int, request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    next_url = _safe_next(str(form.get("next") or ""), "/admin/lists")
    state = request.app.state
    try:
        await run_in_threadpool(_run_delete_list, state, entry_id)
        _flash(request, "success", "The list entry was removed.")
    except ApiError as exc:
        _flash(request, "error", exc.message)
    return RedirectResponse(next_url, status_code=303)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@router.get("/reports")
def reports_page(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    status_filter = request.query_params.get("status") or ""
    if status_filter not in {"open", "reviewed", "dismissed"}:
        status_filter = ""
    with state.db.session() as session:
        data = state.service.list_reports(session, status=status_filter or None, limit=200)
        counts = state.service.report_status_counts(session)
    ctx = _context(
        request,
        section="reports",
        reports=data["items"],
        status_filter=status_filter,
        counts=counts,
    )
    return templates.TemplateResponse(request, "admin/reports.html", ctx)


@router.post("/reports/{report_id}/status")
async def report_status(report_id: int, request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    status = str(form.get("status") or "").strip()
    next_url = _safe_next(str(form.get("next") or ""), "/admin/reports")
    if status not in {"open", "reviewed", "dismissed"}:
        _flash(request, "error", "Unknown report status.")
        return RedirectResponse(next_url, status_code=303)
    state = request.app.state
    try:
        await run_in_threadpool(_run_report_status, state, report_id, status)
        _flash(request, "success", f"Report #{report_id} was marked {status}.")
    except ApiError as exc:
        _flash(request, "error", exc.message)
    return RedirectResponse(next_url, status_code=303)


@router.post("/reports/{report_id}/allow")
async def report_allow(report_id: int, request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    next_url = _safe_next(str(form.get("next") or ""), "/admin/reports")
    state = request.app.state
    try:
        result = await run_in_threadpool(_run_allow_report, state, report_id)
        if result["already_allowed"]:
            _flash(
                request,
                "success",
                f"{result['domain']} was already allow-listed. Report #{report_id} was marked reviewed.",
            )
        else:
            _flash(
                request,
                "success",
                f"{result['domain']} was added to the allow list and report #{report_id} was marked reviewed.",
            )
    except ApiError as exc:
        _flash(request, "error", exc.message)
    return RedirectResponse(next_url, status_code=303)


# ---------------------------------------------------------------------------
# Model, audit, extension download
# ---------------------------------------------------------------------------


@router.get("/model")
def model_page(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    with state.db.session() as session:
        data = state.service.list_models(session)
    active = data["active"]
    importance_rows: list[dict[str, Any]] = []
    max_importance = 1.0
    if active:
        importance = active["metadata"].get("feature_importance") or {}
        clean = [
            (str(k), float(v))
            for k, v in importance.items()
            if isinstance(v, (int, float)) and math.isfinite(float(v))
        ]
        if clean:
            max_importance = max(v for _, v in clean) or 1.0
            importance_rows = [
                {"name": name, "label": FEATURE_LABELS.get(name, name), "value": value}
                for name, value in sorted(clean, key=lambda kv: kv[1], reverse=True)
            ]
    ctx = _context(
        request,
        section="model",
        data=data,
        active=active,
        importance_rows=importance_rows,
        max_importance=max_importance,
        candidates=[v for v in data["versions"] if v["status"] == "candidate"],
        history=[v for v in data["versions"] if v["status"] != "candidate"],
    )
    return templates.TemplateResponse(request, "admin/model.html", ctx)


@router.post("/model/{version}/activate")
async def model_activate(version: str, request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    if not VERSION_PATTERN.match(version):
        _flash(request, "error", "Unknown model version.")
        return RedirectResponse("/admin/model", status_code=303)
    state = request.app.state
    try:
        loaded = await run_in_threadpool(state.service.activate, version, actor="admin")
        _flash(
            request,
            "success",
            f"{loaded.version} is now the active model. The cache was cleared and new checks use it immediately.",
        )
    except (LookupError, ValueError, ModelLoadError) as exc:
        _flash(request, "error", f"Could not activate {version}: {exc}")
    return RedirectResponse("/admin/model", status_code=303)


@router.post("/model/{version}/reject")
async def model_reject(version: str, request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    form = await request.form()
    if not csrf_matches(request.session.get("csrf"), str(form.get("csrf_token") or "")):
        return _csrf_failure(request)
    if not VERSION_PATTERN.match(version):
        _flash(request, "error", "Unknown model version.")
        return RedirectResponse("/admin/model", status_code=303)
    state = request.app.state
    try:
        await run_in_threadpool(state.service.reject, version, actor="admin")
        _flash(request, "success", f"{version} was rejected and will not be activated.")
    except (LookupError, ValueError) as exc:
        _flash(request, "error", f"Could not reject {version}: {exc}")
    return RedirectResponse("/admin/model", status_code=303)


@router.get("/audit")
def audit_page(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    with state.db.session() as session:
        entries = state.service.list_audit(session, limit=200)
    ctx = _context(request, section="audit", entries=entries)
    return templates.TemplateResponse(request, "admin/audit.html", ctx)


@router.get("/extension.zip")
def download_extension(request: Request) -> Response:
    if not _is_admin(request):
        return _login_redirect()
    state = request.app.state
    try:
        payload = build_extension_zip(state.settings.extension_dir)
    except FileNotFoundError:
        return _render_error(
            request,
            404,
            "Extension package unavailable",
            "The extension directory is missing from this installation. Download it from the release archive instead.",
        )
    filename = extension_zip_filename()
    return Response(
        content=payload,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
