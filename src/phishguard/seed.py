"""Load the bundled sample scenario into a database (idempotent)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from sqlalchemy import func, select

from .config import Settings
from .db import Database, Verdict
from .errors import ApiError
from .ml import bootstrap_model
from .services import CheckService

SAMPLE_ALLOW = ("supplier.example", "Approved supplier portal")
SAMPLE_BLOCK = ("known-phish.example", "Confirmed phishing campaign used in staff training")


def _sample_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Sample file not found: {path}")
    with path.open("r", encoding="utf-8", newline="") as handle:
        rows = []
        for row in csv.DictReader(handle):
            url = (row.get("url") or "").strip()
            if not url:
                continue
            rows.append(
                {
                    "url": url,
                    "user": (row.get("user") or "demo.staff@client.example").strip(),
                    "report_note": (row.get("report_note") or "").strip(),
                }
            )
    return rows


def _ensure_entry(service: CheckService, db: Database, kind: str, domain: str, note: str) -> bool:
    with db.session() as session:
        try:
            service.add_list_entry(session, kind=kind, domain=domain, note=note, actor="seed")
            return True
        except ApiError as exc:
            if exc.code in {"already_listed", "list_conflict"}:
                return False
            raise


def seed_demo_data(settings: Settings) -> dict[str, Any]:
    """Insert sample lists, checks and reports once. Safe to call repeatedly."""

    db = Database.from_path(settings.db_path)
    try:
        db.create_schema()
        model = bootstrap_model(db, settings)
        service = CheckService(settings, db, model)
        rows = _sample_rows(settings.sample_dir / "sample_urls.csv")

        lists_added = 0
        if _ensure_entry(service, db, "allow", *SAMPLE_ALLOW):
            lists_added += 1
        if _ensure_entry(service, db, "block", *SAMPLE_BLOCK):
            lists_added += 1

        with db.session() as session:
            existing_seed = int(
                session.scalar(select(func.count()).select_from(Verdict).where(Verdict.api_client == "seed"))
                or 0
            )
        checks_created = 0
        reports_created = 0
        verdicts: dict[str, dict[str, Any]] = {}
        if existing_seed == 0:
            with db.session() as session:
                for row in rows:
                    outcome = service.check_url(
                        session, url=row["url"], user=row["user"], api_client="seed"
                    )
                    checks_created += 1
                    payload = outcome.payload
                    verdicts[row["url"]] = payload
                    if row["report_note"] and payload["verdict"] in {"suspicious", "phishing"}:
                        service.submit_report(
                            session,
                            verdict_id=int(payload["verdict_id"]),
                            note=row["report_note"],
                            reporter_email=row["user"],
                            actor="seed",
                        )
                        reports_created += 1

        with db.session() as session:
            total_verdicts = int(session.scalar(select(func.count()).select_from(Verdict)) or 0)

        return {
            "database": str(settings.db_path),
            "model_version": model.version,
            "lists_added": lists_added,
            "checks_created": checks_created,
            "reports_created": reports_created,
            "already_seeded": existing_seed > 0,
            "total_verdicts": total_verdicts,
        }
    finally:
        db.dispose()
