"""Business logic shared by the REST API and the admin console."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .cache import TTLCache
from .config import Settings
from .db import AuditLog, Database, ListEntry, ModelVersion, Report, Verdict, iso_utc, utcnow
from .domains import DomainError, domain_matches, domains_overlap, most_specific_match, normalize_list_domain
from .errors import ApiError
from .explain import (
    allowlist_reason,
    blocklist_context_reason,
    blocklist_reason,
    generate_reasons,
    popular_domain_reason,
)
from .features import FeatureSet, InvalidURLError, extract_features, lookalike_brand_name, normalize_url
from .ml import (
    LoadedModel,
    ModelLoadError,
    activate_model,
    active_row,
    load_row_model,
    model_row_to_dict,
    reject_model,
)
from .page_signals import credential_post_risk, page_reasons
from .reputation import is_popular_domain
from .sandbox_client import fetch_page_signals
from .schemas import is_valid_email

MAX_ROW_ID = 2**63 - 1


def _hard_signal_present(features: FeatureSet) -> bool:
    """True when a deterministic signal already justifies blocking regardless of reputation."""

    values = features.values
    return any(
        values.get(name, 0.0) >= 1
        for name in ("has_ip_host", "has_punycode", "brand_lookalike", "is_shortener")
    )


def _check_row_id(value: int, code: str, message: str) -> int:
    """Reject IDs SQLite cannot bind so callers get a 404 instead of a 500."""

    if not 0 < int(value) <= MAX_ROW_ID:
        raise ApiError(404, code, message)
    return int(value)


def _hard_signal_floor(features: FeatureSet, model: LoadedModel) -> tuple[float, tuple[str, ...]]:
    """Return a minimum score and supporting reason features for canonical signals.

    These deterministic safeguards cover patterns the learned model can miss:
    raw IP hosts, userinfo sections that browsers ignore, punycode labels that
    imitate a brand, character-substituted brand lookalikes, and a brand name
    outside its domain on a high-risk TLD. They only raise a verdict, never
    lower one, and list overrides still run first.
    """

    values = features.values
    score = 0.0
    priorities: list[str] = []

    if values.get("has_ip_host", 0.0) >= 1:
        score = max(score, model.threshold_suspicious)
        priorities.append("has_ip_host")

    if features.parsed.has_userinfo:
        score = max(score, model.threshold_suspicious)
        priorities.append("has_at_symbol")

    if lookalike_brand_name(features.parsed.sld):
        score = max(score, model.threshold_phishing)
        priorities.append("has_punycode")

    if values.get("brand_lookalike", 0.0) >= 1:
        floor = model.threshold_phishing if values.get("sld_digits", 0.0) >= 1 else model.threshold_suspicious
        score = max(score, floor)
        priorities.append("brand_lookalike")

    brand_outside_domain = (
        values.get("brand_token_in_host", 0.0) >= 1 or values.get("brand_in_path", 0.0) >= 1
    )
    if values.get("tld_risk", 0.0) >= 2 and brand_outside_domain:
        score = max(score, model.threshold_phishing)
        priorities.append(
            "brand_token_in_host" if values.get("brand_token_in_host", 0.0) >= 1 else "brand_in_path"
        )
        priorities.append("tld_risk")

    return score, tuple(dict.fromkeys(priorities))


@dataclass
class CheckOutcome:
    payload: dict[str, Any]
    cache_status: str  # HIT, MISS, BYPASS


def resolve_user(
    principal: str, user_email_header: str | None = None, user_email_body: str | None = None
) -> str:
    """Header takes precedence over body; fall back to the key role."""

    chosen = (user_email_header or "").strip() or (user_email_body or "").strip()
    if not chosen:
        return principal
    if not is_valid_email(chosen):
        raise ApiError(422, "invalid_user_email", "user_email must be a valid email address.")
    return chosen


def _reason_texts(raw: str | None) -> list[str]:
    """Plain-English reason texts stored on a verdict, tolerating malformed rows."""

    reasons = _loads(raw, [])
    if not isinstance(reasons, list):
        return []
    return [
        reason["text"]
        for reason in reasons
        if isinstance(reason, dict) and isinstance(reason.get("text"), str)
    ]


def _loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return default


def _like_pattern(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class CheckService:
    """One instance per app process; holds the active model and the TTL cache."""

    def __init__(self, settings: Settings, db: Database, model: LoadedModel) -> None:
        self.settings = settings
        self.db = db
        self.model = model
        self.cache = TTLCache(settings.cache_ttl_seconds, settings.cache_max_entries)
        self.started_at = time.monotonic()
        self._model_lock = threading.RLock()
        self._list_lock = threading.Lock()

    # ------------------------------------------------------------------ model

    def ensure_model(self, session: Session) -> LoadedModel:
        """Return the in-memory model, reloading when another process activated a new version."""

        row = active_row(session)
        if row is None:
            raise ModelLoadError("No active model is registered")
        with self._model_lock:
            if self.model is None or self.model.version != row.version:
                loaded = load_row_model(session, self.settings, row)
                self.model = loaded
                self.cache.clear()
            return self.model

    def activate(self, version: str, *, actor: str = "admin") -> LoadedModel:
        with self._model_lock:
            loaded = activate_model(self.db, self.settings, version, actor=actor)
            self.model = loaded
            self.cache.clear()
        return loaded

    def reject(self, version: str, *, actor: str = "admin") -> ModelVersion:
        return reject_model(self.db, self.settings, version, actor=actor)

    # ------------------------------------------------------------------ checks

    def check_url(
        self,
        session: Session,
        *,
        url: str,
        user: str,
        api_client: str,
    ) -> CheckOutcome:
        started = time.perf_counter()
        try:
            parsed = normalize_url(url)
        except InvalidURLError as exc:
            raise ApiError(400, "invalid_url", exc.message) from exc
        hostname = parsed.hostname
        domain = parsed.registered_domain or hostname

        entries = session.scalars(select(ListEntry)).all()
        allow_entries = [e.domain for e in entries if e.kind == "allow"]
        block_entries = [e.domain for e in entries if e.kind == "block"]
        allow_match = most_specific_match(hostname, allow_entries)
        model = None
        verdict_row: Verdict
        if allow_match is not None:
            reason = allowlist_reason(allow_match).as_dict()
            score = 0.0
            verdict_name, action, source, cached_hit = "safe", "allow", "allowlist", False
            cache_status = "BYPASS"
            reasons = [reason]
            features_json: str | None = None
            page_signals_json: str | None = None
        else:
            block_match = most_specific_match(hostname, block_entries)
            if block_match is not None:
                block_note = next(
                    (entry.note for entry in entries if entry.kind == "block" and entry.domain == block_match),
                    "",
                )
                reasons = [
                    blocklist_reason(block_match).as_dict(),
                    blocklist_context_reason(block_match, block_note).as_dict(),
                ]
                score = 1.0
                verdict_name, action, source, cached_hit = "phishing", "block", "blocklist", False
                cache_status = "BYPASS"
                features_json = None
                page_signals_json = None
            else:
                model = self.ensure_model(session)
                features = extract_features(parsed)
                cache_key = f"{model.version}:r2:{parsed.normalized}"
                cached = self.cache.get(cache_key)
                if cached is not None:
                    cached_hit = True
                    cache_status = "HIT"
                    score = float(cached["score"])
                    verdict_name = str(cached["verdict"])
                    action = str(cached["action"])
                    source = "model"
                    reasons = list(cached["reasons"])
                    features_json = json.dumps(cached["features"], sort_keys=True)
                    cached_page = cached.get("page_signals")
                    page_signals_json = (
                        json.dumps(cached_page, sort_keys=True) if isinstance(cached_page, dict) else None
                    )
                else:
                    cached_hit = False
                    cache_status = "MISS"
                    probability, verdict_name, action, contributions = model.predict_features(features)
                    floor, priorities = _hard_signal_floor(features, model)
                    if floor > probability:
                        probability = floor
                        verdict_name, action = model.verdict_for_probability(probability)
                    if features.values.get("is_shortener", 0.0) >= 1 and verdict_name != "safe":
                        priorities = (*priorities, "is_shortener")
                        if verdict_name == "phishing":
                            probability = min(
                                probability,
                                (model.threshold_suspicious + model.threshold_phishing) / 2,
                            )
                            verdict_name, action = model.verdict_for_probability(probability)
                    popular_downgrade = (
                        self.settings.popular_domain_guard
                        and verdict_name == "phishing"
                        and is_popular_domain(domain)
                        and not _hard_signal_present(features)
                    )
                    if popular_downgrade:
                        probability = min(
                            probability,
                            (model.threshold_suspicious + model.threshold_phishing) / 2,
                        )
                        verdict_name, action = model.verdict_for_probability(probability)
                    reasons = [
                        reason.as_dict()
                        for reason in generate_reasons(features, contributions, verdict_name, priorities)
                    ]
                    page_signals: dict[str, Any] | None = None
                    if self.settings.page_fetch_url:
                        page = fetch_page_signals(self.settings, parsed)
                        if page.signals is not None:
                            if credential_post_risk(page.signals):
                                if verdict_name == "safe":
                                    probability = max(probability, model.threshold_suspicious)
                                elif verdict_name == "suspicious":
                                    probability = max(probability, model.threshold_phishing)
                                verdict_name, action = model.verdict_for_probability(probability)
                                popular_downgrade = False
                            reasons.extend(
                                page_reasons(page.signals, page_domain=domain, verdict=verdict_name)
                            )
                            page_signals = page.signals.as_dict()
                    if popular_downgrade:
                        reasons.insert(0, popular_domain_reason(domain).as_dict())
                    score = probability
                    source = "model"
                    features_json = json.dumps(features.values, sort_keys=True)
                    page_signals_json = (
                        json.dumps(page_signals, sort_keys=True) if page_signals is not None else None
                    )
                    self.cache.set(
                        cache_key,
                        {
                            "score": score,
                            "verdict": verdict_name,
                            "action": action,
                            "reasons": reasons,
                            "features": features.values,
                            "model_version": model.version,
                            "page_signals": page_signals,
                        },
                    )

        checked_at = utcnow()
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        if model is not None:
            model_version = model.version
        else:
            active = active_row(session)
            model_version = active.version if active is not None else self.model.version
        reference_model = model if model is not None else self.model
        verdict_row = Verdict(
            checked_at=checked_at,
            url=parsed.raw,
            normalized_url=parsed.normalized,
            hostname=hostname,
            domain=domain,
            user=user,
            api_client=api_client,
            verdict=verdict_name,
            action=action,
            score=round(float(score), 6),
            source=source,
            model_version=model_version,
            reasons_json=json.dumps(reasons),
            features_json=features_json,
            page_signals_json=page_signals_json,
            cached=cached_hit,
            latency_ms=latency_ms,
        )
        session.add(verdict_row)
        session.flush()
        payload: dict[str, Any] = {
            "verdict_id": verdict_row.id,
            "url": parsed.raw,
            "normalized_url": parsed.normalized,
            "hostname": hostname,
            "domain": domain,
            "user": user,
            "verdict": verdict_name,
            "action": action,
            "score": round(float(score), 6),
            "source": source,
            "reasons": reasons,
            "model_version": model_version,
            "cached": cached_hit,
            "checked_at": iso_utc(checked_at),
            "thresholds": {
                "suspicious": reference_model.threshold_suspicious,
                "phishing": reference_model.threshold_phishing,
            },
            "latency_ms": latency_ms,
        }
        return CheckOutcome(payload=payload, cache_status=cache_status)

    # ------------------------------------------------------------------ reports

    def submit_report(
        self,
        session: Session,
        *,
        verdict_id: int,
        note: str,
        reporter_email: str | None,
        actor: str,
    ) -> dict[str, Any]:
        verdict = session.get(Verdict, verdict_id) if 0 < int(verdict_id) <= MAX_ROW_ID else None
        if verdict is None:
            raise ApiError(404, "verdict_not_found", f"Verdict {verdict_id} was not found.")
        existing = session.scalars(select(Report).where(Report.verdict_id == verdict_id)).first()
        if existing is not None:
            raise ApiError(409, "already_reported", "This verdict has already been reported.")
        if verdict.verdict == "safe":
            raise ApiError(
                422,
                "report_not_applicable",
                "Only suspicious or phishing verdicts can be reported as a false positive.",
            )
        reporter = (reporter_email or "").strip()
        if not reporter and verdict.user and is_valid_email(verdict.user):
            reporter = verdict.user
        if reporter and not is_valid_email(reporter):
            raise ApiError(422, "invalid_reporter_email", "reporter_email must be a valid email address.")
        clean_note = (note or "").strip()
        report = Report(verdict_id=verdict_id, reporter_email=reporter, note=clean_note, status="open")
        session.add(report)
        try:
            session.flush()
        except IntegrityError as exc:
            raise ApiError(409, "already_reported", "This verdict has already been reported.") from exc
        self._audit(
            session,
            actor=actor,
            action="report.create",
            target=str(report.id),
            detail={"verdict_id": verdict_id, "domain": verdict.domain},
        )
        return self._report_dict(report)

    def update_report_status(
        self, session: Session, report_id: int, status: str, *, actor: str = "admin"
    ) -> dict[str, Any]:
        report = session.get(Report, report_id) if 0 < int(report_id) <= MAX_ROW_ID else None
        if report is None:
            raise ApiError(404, "report_not_found", f"Report {report_id} was not found.")
        report.status = status
        if status == "open":
            report.reviewed_at = None
            report.reviewed_by = None
        else:
            report.reviewed_at = utcnow()
            report.reviewed_by = actor
        session.add(report)
        session.flush()
        self._audit(
            session,
            actor=actor,
            action="report.status",
            target=str(report_id),
            detail={"status": status, "verdict_id": report.verdict_id},
        )
        return self._report_dict(report)

    def allow_report_domain(
        self, session: Session, report_id: int, *, actor: str = "admin"
    ) -> dict[str, Any]:
        if not 0 < int(report_id) <= MAX_ROW_ID:
            raise ApiError(404, "report_not_found", f"Report {report_id} was not found.")
        row = session.execute(
            select(Report, Verdict)
            .join(Verdict, Report.verdict_id == Verdict.id)
            .where(Report.id == report_id)
        ).first()
        if row is None:
            raise ApiError(404, "report_not_found", f"Report {report_id} was not found.")
        report, verdict = row
        if verdict.verdict == "safe":
            raise ApiError(
                422,
                "report_not_applicable",
                "This verdict was allowed, so there is nothing to allow. Dismiss the report instead.",
            )
        try:
            domain = normalize_list_domain(verdict.domain)
        except DomainError as exc:
            raise ApiError(
                400,
                "invalid_domain",
                f"Cannot allow this verdict's host automatically: {exc}",
            ) from exc

        with self._list_lock:
            entries = session.scalars(select(ListEntry)).all()
            allow_entries = [e for e in entries if e.kind == "allow"]
            block_entries = [e for e in entries if e.kind == "block"]
            covered = any(domain_matches(domain, e.domain) for e in allow_entries)
            created_entry: ListEntry | None = None
            if not covered:
                conflicts = [e for e in block_entries if domains_overlap(e.domain, domain)]
                if conflicts:
                    raise ApiError(
                        409,
                        "list_conflict",
                        f"Cannot allow {domain}: the block list entry '{conflicts[0].domain}' overlaps it. "
                        "Remove that block entry first.",
                    )
                created_entry = ListEntry(
                    kind="allow",
                    domain=domain,
                    note=f"Added from false-positive report #{report_id}",
                    created_by=actor,
                )
                session.add(created_entry)
                session.flush()
                self._audit(
                    session,
                    actor=actor,
                    action="list.add",
                    target=domain,
                    detail={"kind": "allow", "note": created_entry.note, "from_report": report_id},
                )

        report.status = "reviewed"
        report.reviewed_at = utcnow()
        report.reviewed_by = actor
        session.add(report)
        session.flush()
        self._audit(
            session,
            actor=actor,
            action="report.status",
            target=str(report_id),
            detail={"status": "reviewed", "verdict_id": report.verdict_id, "allowed_domain": domain},
        )
        return {
            "report": self._report_dict(report),
            "domain": domain,
            "created_entry": self._entry_dict(created_entry) if created_entry is not None else None,
            "already_allowed": covered,
        }

    def _report_dict(self, report: Report) -> dict[str, Any]:
        return {
            "id": report.id,
            "verdict_id": report.verdict_id,
            "reporter_email": report.reporter_email,
            "note": report.note,
            "status": report.status,
            "created_at": iso_utc(report.created_at),
            "reviewed_at": iso_utc(report.reviewed_at),
            "reviewed_by": report.reviewed_by,
        }

    # ------------------------------------------------------------------ lists

    def add_list_entry(
        self,
        session: Session,
        *,
        kind: str,
        domain: str,
        note: str,
        actor: str = "admin",
    ) -> dict[str, Any]:
        if kind not in {"allow", "block"}:
            raise ApiError(422, "invalid_list_kind", "List kind must be 'allow' or 'block'.")
        try:
            normalized = normalize_list_domain(domain)
        except DomainError as exc:
            raise ApiError(400, "invalid_domain", str(exc)) from exc
        with self._list_lock:
            entries = session.scalars(select(ListEntry)).all()
            for entry in entries:
                if entry.kind == kind and entry.domain == normalized:
                    raise ApiError(409, "already_listed", f"{normalized} is already on the {kind} list.")
            other_kind = "block" if kind == "allow" else "allow"
            for entry in entries:
                if entry.kind == other_kind and domains_overlap(entry.domain, normalized):
                    raise ApiError(
                        409,
                        "list_conflict",
                        f"{normalized} overlaps the {other_kind} list entry '{entry.domain}'. Remove that entry first.",
                    )
            new_entry = ListEntry(
                kind=kind,
                domain=normalized,
                note=(note or "").strip(),
                created_by=actor,
            )
            session.add(new_entry)
            try:
                session.flush()
            except IntegrityError as exc:
                raise ApiError(409, "already_listed", f"{normalized} is already on the {kind} list.") from exc
            self._audit(
                session,
                actor=actor,
                action="list.add",
                target=normalized,
                detail={"kind": kind, "note": new_entry.note},
            )
            return self._entry_dict(new_entry)

    def delete_list_entry(self, session: Session, entry_id: int, *, actor: str = "admin") -> None:
        entry = session.get(ListEntry, entry_id) if 0 < int(entry_id) <= MAX_ROW_ID else None
        if entry is None:
            raise ApiError(404, "list_entry_not_found", f"List entry {entry_id} was not found.")
        detail = {"kind": entry.kind, "domain": entry.domain, "note": entry.note}
        session.delete(entry)
        session.flush()
        self._audit(
            session,
            actor=actor,
            action="list.delete",
            target=entry.domain,
            detail={"entry_id": entry_id, **detail},
        )

    def _entry_dict(self, entry: ListEntry) -> dict[str, Any]:
        return {
            "id": entry.id,
            "kind": entry.kind,
            "domain": entry.domain,
            "note": entry.note,
            "created_by": entry.created_by,
            "created_at": iso_utc(entry.created_at),
        }

    # ------------------------------------------------------------------ queries

    def _verdict_summary(self, verdict: Verdict, *, include_reasons: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "verdict_id": verdict.id,
            "checked_at": iso_utc(verdict.checked_at),
            "url": verdict.url,
            "normalized_url": verdict.normalized_url,
            "hostname": verdict.hostname,
            "domain": verdict.domain,
            "user": verdict.user,
            "api_client": verdict.api_client,
            "verdict": verdict.verdict,
            "action": verdict.action,
            "score": round(float(verdict.score), 6),
            "source": verdict.source,
            "model_version": verdict.model_version,
            "cached": bool(verdict.cached),
            "latency_ms": float(verdict.latency_ms),
        }
        if include_reasons:
            reasons = _loads(verdict.reasons_json, [])
            data["reasons"] = reasons
            data["reasons_count"] = len(reasons)
        return data

    def _verdict_detail(self, verdict: Verdict, report: Report | None) -> dict[str, Any]:
        data = self._verdict_summary(verdict, include_reasons=True)
        data["features"] = _loads(verdict.features_json, None)
        data["page_signals"] = _loads(verdict.page_signals_json, None)
        data["report"] = self._report_dict(report) if report is not None else None
        return data

    def list_verdicts(
        self,
        session: Session,
        *,
        verdict: str | None = None,
        q: str | None = None,
        since: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        filters = []
        if verdict:
            filters.append(Verdict.verdict == verdict)
        if since is not None:
            filters.append(Verdict.checked_at >= since)
        if q and q.strip():
            pattern = _like_pattern(q.strip())
            filters.append(
                or_(
                    Verdict.url.ilike(pattern, escape="\\"),
                    Verdict.hostname.ilike(pattern, escape="\\"),
                    Verdict.domain.ilike(pattern, escape="\\"),
                    Verdict.user.ilike(pattern, escape="\\"),
                )
            )
        total = session.scalar(select(func.count()).select_from(Verdict).where(*filters)) or 0
        rows = session.scalars(
            select(Verdict)
            .where(*filters)
            .order_by(Verdict.checked_at.desc(), Verdict.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
        return {
            "items": [self._verdict_summary(v, include_reasons=True) for v in rows],
            "total": int(total),
            "limit": limit,
            "offset": offset,
        }

    def export_verdicts(
        self,
        session: Session,
        *,
        verdict: str | None = None,
        q: str | None = None,
        since: datetime | None = None,
        limit: int = 20_000,
    ) -> list[dict[str, Any]]:
        """Return verdict rows for CSV export, newest first, hard-capped."""

        limit = max(1, min(int(limit), 50_000))
        filters = []
        if verdict:
            filters.append(Verdict.verdict == verdict)
        if since is not None:
            filters.append(Verdict.checked_at >= since)
        if q and q.strip():
            pattern = _like_pattern(q.strip())
            filters.append(
                or_(
                    Verdict.url.ilike(pattern, escape="\\"),
                    Verdict.hostname.ilike(pattern, escape="\\"),
                    Verdict.domain.ilike(pattern, escape="\\"),
                    Verdict.user.ilike(pattern, escape="\\"),
                )
            )
        rows = session.scalars(
            select(Verdict)
            .where(*filters)
            .order_by(Verdict.checked_at.desc(), Verdict.id.desc())
            .limit(limit)
        ).all()
        return [
            {
                "id": v.id,
                "checked_at": iso_utc(v.checked_at),
                "url": v.url,
                "hostname": v.hostname,
                "domain": v.domain,
                "verdict": v.verdict,
                "action": v.action,
                "score": v.score,
                "source": v.source,
                "model_version": v.model_version,
                "user": v.user,
                "api_client": v.api_client,
                "cached": bool(v.cached),
                "latency_ms": v.latency_ms,
                "reasons": " | ".join(_reason_texts(v.reasons_json)),
            }
            for v in rows
        ]

    def get_verdict(self, session: Session, verdict_id: int) -> dict[str, Any]:
        _check_row_id(verdict_id, "verdict_not_found", f"Verdict {verdict_id} was not found.")
        verdict = session.get(Verdict, verdict_id)
        if verdict is None:
            raise ApiError(404, "verdict_not_found", f"Verdict {verdict_id} was not found.")
        report = session.scalars(select(Report).where(Report.verdict_id == verdict_id)).first()
        return self._verdict_detail(verdict, report)

    def list_entries(self, session: Session, *, kind: str | None = None) -> dict[str, Any]:
        stmt = select(ListEntry)
        if kind:
            stmt = stmt.where(ListEntry.kind == kind)
        rows = session.scalars(stmt.order_by(ListEntry.kind.asc(), ListEntry.domain.asc())).all()
        return {"items": [self._entry_dict(e) for e in rows], "total": len(rows)}

    def list_reports(
        self, session: Session, *, status: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        stmt = select(Report, Verdict).join(Verdict, Report.verdict_id == Verdict.id)
        if status:
            stmt = stmt.where(Report.status == status)
        rows = session.execute(stmt.order_by(Report.created_at.desc(), Report.id.desc()).limit(limit)).all()
        items: list[dict[str, Any]] = []
        for report, verdict in rows:
            item = self._report_dict(report)
            item.update(
                {
                    "url": verdict.url,
                    "hostname": verdict.hostname,
                    "domain": verdict.domain,
                    "user": verdict.user,
                    "verdict": verdict.verdict,
                    "action": verdict.action,
                    "score": round(float(verdict.score), 6),
                    "source": verdict.source,
                    "verdict_checked_at": iso_utc(verdict.checked_at),
                    "reasons": _loads(verdict.reasons_json, []),
                }
            )
            items.append(item)
        return {"items": items, "total": len(items)}

    def report_status_counts(self, session: Session) -> dict[str, int]:
        rows = session.execute(
            select(Report.status, func.count(Report.id)).group_by(Report.status)
        ).all()
        counts = {"open": 0, "reviewed": 0, "dismissed": 0}
        for status, count in rows:
            if status in counts:
                counts[status] = int(count)
        return counts

    def top_flagged_domains(self, session: Session, *, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        blocked = func.sum(case((Verdict.action == "block", 1), else_=0))
        warned = func.sum(case((Verdict.action == "warn", 1), else_=0))
        last_seen = func.max(Verdict.checked_at)
        total = func.count(Verdict.id)
        rows = session.execute(
            select(Verdict.domain, total, blocked, warned, last_seen)
            .where(Verdict.verdict.in_(["suspicious", "phishing"]))
            .group_by(Verdict.domain)
            .order_by(total.desc(), last_seen.desc())
            .limit(limit)
        ).all()
        return [
            {
                "domain": domain,
                "count": int(cast(Any, count)),
                "blocked": int(cast(Any, blocked) or 0),
                "warned": int(cast(Any, warned) or 0),
                "last_seen": iso_utc(cast(Any, seen)),
            }
            for domain, count, blocked, warned, seen in rows
        ]

    def list_models(self, session: Session) -> dict[str, Any]:
        order = case(
            (ModelVersion.status == "active", 0),
            (ModelVersion.status == "candidate", 1),
            (ModelVersion.status == "archived", 2),
            else_=3,
        )
        rows = session.scalars(
            select(ModelVersion).order_by(order.asc(), ModelVersion.created_at.desc())
        ).all()
        models = [model_row_to_dict(row) for row in rows]
        active = next((m for m in models if m["status"] == "active"), None)
        return {
            "active": active,
            "versions": models,
            "cache": self.cache.stats(),
            "thresholds": {
                "suspicious": self.model.threshold_suspicious if self.model else None,
                "phishing": self.model.threshold_phishing if self.model else None,
            },
        }

    def list_audit(self, session: Session, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = session.scalars(
            select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit)
        ).all()
        items: list[dict[str, Any]] = []
        for row in rows:
            detail = _loads(row.detail_json, {})
            if not isinstance(detail, dict):
                detail = {}
            items.append(
                {
                    "id": row.id,
                    "created_at": iso_utc(row.created_at),
                    "actor": row.actor,
                    "action": row.action,
                    "target": row.target,
                    "detail": detail,
                }
            )
        return items

    def dashboard_stats(self, session: Session) -> dict[str, Any]:
        now = utcnow()
        since = now - timedelta(hours=24)
        total = int(session.scalar(select(func.count()).select_from(Verdict)) or 0)
        last_24h = int(
            session.scalar(select(func.count()).select_from(Verdict).where(Verdict.checked_at >= since)) or 0
        )
        safe = int(
            session.scalar(select(func.count()).select_from(Verdict).where(Verdict.verdict == "safe")) or 0
        )
        suspicious = int(
            session.scalar(select(func.count()).select_from(Verdict).where(Verdict.verdict == "suspicious"))
            or 0
        )
        phishing = int(
            session.scalar(select(func.count()).select_from(Verdict).where(Verdict.verdict == "phishing"))
            or 0
        )
        open_reports = int(
            session.scalar(select(func.count()).select_from(Report).where(Report.status == "open")) or 0
        )
        allow_count = int(
            session.scalar(select(func.count()).select_from(ListEntry).where(ListEntry.kind == "allow")) or 0
        )
        block_count = int(
            session.scalar(select(func.count()).select_from(ListEntry).where(ListEntry.kind == "block")) or 0
        )
        recent = self.list_verdicts(session, limit=8)["items"]
        top_domains = self.top_flagged_domains(session, limit=5)
        return {
            "total_checks": total,
            "checks_24h": last_24h,
            "safe": safe,
            "suspicious": suspicious,
            "phishing": phishing,
            "risky": suspicious + phishing,
            "open_reports": open_reports,
            "allow_count": allow_count,
            "block_count": block_count,
            "recent": recent,
            "top_domains": top_domains,
            "active_model": self.model.version if self.model else "unavailable",
            "cache": self.cache.stats(),
        }

    # ------------------------------------------------------------------ audit

    def _audit(
        self, session: Session, *, actor: str, action: str, target: str, detail: dict[str, Any]
    ) -> None:
        session.add(
            AuditLog(
                actor=actor[:255],
                action=action,
                target=target[:500],
                detail_json=json.dumps(detail, sort_keys=True),
            )
        )

