"""Command line tools: data build, bundled training, retraining, activation and demo seed."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT, load_settings


def _print(message: str) -> None:
    print(message, flush=True)


def _cmd_build_data(args: argparse.Namespace) -> int:
    from .training import build_snapshot

    settings = load_settings()
    raw_dir = Path(args.raw_dir).expanduser().resolve() if args.raw_dir else PROJECT_ROOT / "data" / "raw"
    snapshot = Path(args.snapshot).expanduser().resolve() if args.snapshot else settings.snapshot_path
    meta = build_snapshot(
        raw_dir,
        snapshot,
        refresh=bool(args.refresh),
        phishtank_key=os.getenv("PHISHTANK_APP_KEY") or None,
        progress=_print,
    )
    _print(f"snapshot written: {snapshot}")
    _print(
        f"rows={meta['rows']} benign={meta['benign']} phishing={meta['phishing']} sha256={meta['sha256'][:16]}..."
    )
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    from .training import load_snapshot, train_candidate

    settings = load_settings()
    from .ml import VERSION_PATTERN

    snapshot = Path(args.snapshot).expanduser().resolve() if args.snapshot else settings.snapshot_path
    rows, sources = load_snapshot(snapshot)
    version = args.version
    if not VERSION_PATTERN.match(version):
        raise ValueError(
            "Version names may contain letters, digits, dot, dash and underscore (max 64 characters)"
        )
    output = (
        Path(args.output).expanduser().resolve()
        if args.output
        else settings.model_dir / f"phishguard-{version}.joblib"
    )
    meta_path = output.with_suffix(".meta.json")
    result = train_candidate(
        rows,
        sources,
        version=version,
        artifact_path=output,
        version_meta_path=meta_path,
        created_by="training",
        seed=int(args.seed),
        progress=_print,
        extra_dataset_meta={"snapshot": str(snapshot.name), "mode": "snapshot"},
    )
    test = result.metadata["metrics"]["test"]
    _print(f"model written: {result.artifact_path}")
    _print(f"metadata: {result.metadata_path}")
    _print(
        "held-out test: "
        f"precision={test['precision']:.4f} recall={test['recall']:.4f} "
        f"f1={test['f1']:.4f} roc_auc={test['roc_auc']:.4f} "
        f"confusion_matrix={test['confusion_matrix']}"
    )
    _print(
        f"thresholds: suspicious={result.metadata['threshold_suspicious']} "
        f"phishing={result.metadata['threshold_phishing']}"
    )
    return 0


def _combine_public_and_feedback(
    public_rows: list[dict[str, Any]], feedback: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Merge rows, letting console feedback override public labels for the same normalized URL."""

    from .features import InvalidURLError, extract_url

    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in public_rows:
        try:
            norm = extract_url(str(row["url"])).parsed.normalized
        except InvalidURLError:
            continue
        if norm not in merged:
            order.append(norm)
        merged[norm] = row
    for row in feedback:
        try:
            norm = extract_url(str(row["url"])).parsed.normalized
        except InvalidURLError:
            continue
        if norm not in merged:
            order.append(norm)
        merged[norm] = row
    return [merged[norm] for norm in order]


def _cmd_retrain(args: argparse.Namespace) -> int:
    from .db import AuditLog, Database
    from .ml import VERSION_PATTERN, bootstrap_model, register_model_version
    from .training import (
        DataFetchError,
        build_dataset_from_raw,
        feedback_rows_from_db,
        fetch_public_feeds,
        load_snapshot,
        train_candidate,
    )

    settings = load_settings()
    snapshot = Path(args.snapshot).expanduser().resolve() if args.snapshot else settings.snapshot_path
    raw_dir = Path(args.raw_dir).expanduser().resolve() if args.raw_dir else PROJECT_ROOT / "data" / "raw"

    data_mode = "snapshot"
    public_rows: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    if args.offline:
        public_rows, sources = load_snapshot(snapshot)
        _print(f"offline mode: loaded {len(public_rows)} public rows from {snapshot.name}")
    else:
        try:
            fetch_public_feeds(
                raw_dir,
                refresh=bool(args.refresh),
                phishtank_key=os.getenv("PHISHTANK_APP_KEY") or None,
                progress=_print,
            )
            public_rows, sources = build_dataset_from_raw(raw_dir, progress=_print)
            data_mode = "live_feeds"
        except (DataFetchError, OSError, ValueError) as exc:
            _print(f"live feed fetch failed ({exc}); falling back to bundled snapshot")
            public_rows, sources = load_snapshot(snapshot)
            data_mode = "snapshot_fallback"

    db = Database.from_path(settings.db_path)
    try:
        db.create_schema()
        bootstrap_model(db, settings)
        # Feedback is valuable but must not swamp the public data.
        cap = min(2000, max(20, int(len(public_rows) * 0.05) or 20))
        feedback: list[dict[str, Any]] = []
        reviewed_count = 0
        if not args.no_feedback:
            with db.session() as session:
                feedback, reviewed_count = feedback_rows_from_db(session, max_rows=cap)
        rows = _combine_public_and_feedback(public_rows, feedback)
        feedback_sources = list(sources)
        if feedback:
            by_kind: dict[str, int] = {}
            for row in feedback:
                by_kind[row["source"]] = by_kind.get(row["source"], 0) + 1
            for key, count in sorted(by_kind.items()):
                feedback_sources.append(
                    {
                        "key": key,
                        "name": f"Console feedback ({key.split(':', 1)[-1]})",
                        "url": "",
                        "rows": count,
                        "captured_at": datetime.now(UTC)
                        .replace(microsecond=0)
                        .isoformat()
                        .replace("+00:00", "Z"),
                        "note": "Derived from admin lists and reviewed false-positive reports in this deployment.",
                    }
                )
        _print(
            f"public rows={len(public_rows)} feedback rows={len(feedback)} reviewed reports={reviewed_count}"
        )

        version = args.version or "v" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        if not VERSION_PATTERN.match(version):
            raise ValueError(
                "Version names may contain letters, digits, dot, dash and underscore (max 64 characters)"
            )
        artifact = settings.model_dir / "candidates" / f"{version}.joblib"
        if artifact.exists():
            raise FileExistsError(f"Candidate artifact already exists for version {version}")
        meta_path = artifact.with_suffix(".meta.json")
        result = train_candidate(
            rows,
            feedback_sources,
            version=version,
            artifact_path=artifact,
            version_meta_path=meta_path,
            created_by="retrain",
            seed=int(args.seed),
            progress=_print,
            extra_dataset_meta={
                "mode": data_mode,
                "public_rows": len(public_rows),
                "feedback_rows": len(feedback),
                "reviewed_reports_used": reviewed_count,
                "split_note": "Combined public snapshot/feeds and console feedback; group split by domain.",
            },
        )
        notes = (
            f"Retrain candidate from {data_mode} data: {len(public_rows)} public rows, "
            f"{len(feedback)} feedback rows ({reviewed_count} reviewed reports). Not active until approved."
        )
        with db.session() as session:
            model_row = register_model_version(
                session,
                settings,
                version=version,
                artifact_path=artifact,
                metadata=result.metadata,
                status="candidate",
                notes=notes,
                created_by="retrain",
            )
            session.add(
                AuditLog(
                    actor="retrain",
                    action="model.candidate",
                    target=version,
                    detail_json=json.dumps(
                        {
                            "mode": data_mode,
                            "public_rows": len(public_rows),
                            "feedback_rows": len(feedback),
                            "test_f1": result.metadata["metrics"]["test"]["f1"],
                        }
                    ),
                )
            )
            _print(f"candidate registered: {model_row.version} (status=candidate)")
        test = result.metadata["metrics"]["test"]
        _print(
            f"candidate test metrics: precision={test['precision']:.4f} recall={test['recall']:.4f} "
            f"f1={test['f1']:.4f} roc_auc={test['roc_auc']:.4f}"
        )
        _print(
            "review metrics before activation: admin console /admin/model "
            f"or `python -m phishguard.cli activate {version}`"
        )
        return 0
    finally:
        db.dispose()


def _cmd_activate(args: argparse.Namespace) -> int:
    from .db import Database
    from .ml import ModelLoadError, activate_model, bootstrap_model

    settings = load_settings()
    db = Database.from_path(settings.db_path)
    try:
        db.create_schema()
        bootstrap_model(db, settings)
        loaded = activate_model(db, settings, args.version, actor="cli")
        _print(
            f"active model: {loaded.version} (suspicious={loaded.threshold_suspicious}, phishing={loaded.threshold_phishing})"
        )
        return 0
    except (LookupError, ValueError, ModelLoadError) as exc:
        _print(f"error: {exc}")
        return 1
    finally:
        db.dispose()


def _cmd_seed_demo(_args: argparse.Namespace) -> int:
    from .seed import seed_demo_data

    settings = load_settings()
    summary = seed_demo_data(settings)
    _print(json.dumps(summary, indent=2))
    return 0


def _cmd_gen_keys(args: argparse.Namespace) -> int:
    """Print fresh credentials, or write them into an env file."""

    import re
    import secrets

    admin_key = f"pg_admin_{secrets.token_urlsafe(32)}"
    extension_key = f"pg_ext_{secrets.token_urlsafe(32)}"
    session_secret = secrets.token_urlsafe(48)
    lines = {
        "PHISHGUARD_ADMIN_KEY": admin_key,
        "PHISHGUARD_EXTENSION_KEY": extension_key,
        "PHISHGUARD_SESSION_SECRET": session_secret,
    }
    if args.write:
        target = Path(args.write).expanduser().resolve()
        existing = target.read_text(encoding="utf-8") if target.exists() else ""
        for name, value in lines.items():
            pattern = re.compile(rf"^{name}=.*$", re.MULTILINE)
            line = f"{name}={value}"
            if pattern.search(existing):
                existing = pattern.sub(line, existing)
            else:
                if existing and not existing.endswith("\n"):
                    existing += "\n"
                existing += f"{line}\n"
        target.write_text(existing.lstrip("\n"), encoding="utf-8")
        _print(f"credentials written to {target}")
        _print("Restart the service so the new values are loaded.")
        return 0
    _print("Add these to your .env file, then restart PhishGuard:")
    for name, value in lines.items():
        _print(f"{name}={value}")
    return 0


def _cmd_import_blocklist(args: argparse.Namespace) -> int:
    """Import a plain domain list into the block list or allow list."""

    from sqlalchemy import select

    from .db import AuditLog, Database, ListEntry
    from .domains import DomainError, normalize_list_domain

    path = Path(args.file).expanduser().resolve()
    if not path.exists():
        _print(f"error: file not found: {path}")
        return 1
    settings = load_settings()
    db = Database.from_path(settings.db_path)
    if not args.dry_run and not settings.db_path.exists():
        db.create_schema()
    seen: dict[str, str] = {}
    invalid = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            candidate = line.split()[0]
            try:
                domain = normalize_list_domain(candidate)
            except DomainError:
                invalid += 1
                continue
            seen.setdefault(domain, "")
    if args.limit is not None and int(args.limit) < 0:
        _print("error: --limit must be zero or positive")
        return 2
    try:
        if args.dry_run and not settings.db_path.exists():
            pending_count = len(seen)
            if args.limit:
                pending_count = min(pending_count, int(args.limit))
            _print(
                f"dry run: {pending_count} new {args.kind} entries, "
                f"0 already listed, 0 overlap the other list, "
                f"{invalid} lines skipped as invalid; rerun with --apply to write"
            )
            return 0
        with db.session() as session:
            existing = {
                (entry.domain, entry.kind) for entry in session.scalars(select(ListEntry)).all()
            }
            overlap_kind = "allow" if args.kind == "block" else "block"
            skip_existing = [d for d in seen if (d, args.kind) in existing]
            skip_overlap = [d for d in seen if (d, overlap_kind) in existing]
            pending = [
                domain
                for domain in seen
                if (domain, args.kind) not in existing and (domain, overlap_kind) not in existing
            ]
            if args.limit:
                pending = pending[: int(args.limit)]
            if args.dry_run:
                _print(
                    f"dry run: {len(pending)} new {args.kind} entries, "
                    f"{len(skip_existing)} already listed, {len(skip_overlap)} overlap the other list, "
                    f"{invalid} lines skipped as invalid; rerun with --apply to write"
                )
                return 0
            note = args.note or f"Imported from {path.name}"
            for domain in pending:
                session.add(ListEntry(kind=args.kind, domain=domain, note=note, created_by="cli"))
            session.add(
                AuditLog(
                    actor="cli",
                    action=f"list.import.{args.kind}",
                    target=path.name,
                    detail_json=json.dumps(
                        {
                            "added": len(pending),
                            "already_listed": len(skip_existing),
                            "overlaps_skipped": len(skip_overlap),
                            "invalid_lines": invalid,
                        }
                    ),
                )
            )
            _print(
                f"imported {len(pending)} {args.kind} entries "
                f"({len(skip_existing)} already listed, {len(skip_overlap)} overlaps skipped, "
                f"{invalid} invalid lines)"
            )
        return 0
    finally:
        db.dispose()


def _cmd_list_models(_args: argparse.Namespace) -> int:
    from sqlalchemy import select

    from .db import Database, ModelVersion
    from .ml import model_row_to_dict

    settings = load_settings()
    db = Database.from_path(settings.db_path)
    try:
        db.create_schema()
        with db.session() as session:
            rows = session.scalars(select(ModelVersion).order_by(ModelVersion.created_at.desc())).all()
            for row in rows:
                data = model_row_to_dict(row)
                test = data["metrics"].get("test", {})
                _print(
                    f"{data['version']} status={data['status']} f1={test.get('f1', 'n/a')} "
                    f"created={data['created_at']}"
                )
        return 0
    finally:
        db.dispose()


def _cmd_backup(args: argparse.Namespace) -> int:
    """Write a consistent copy of the live SQLite database while the app runs."""

    settings = load_settings()
    source = settings.db_path
    if not source.exists():
        _print(f"error: database not found at {source}")
        return 1
    if args.output:
        target = Path(args.output).expanduser().resolve()
    else:
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        target = source.with_name(f"phishguard-backup-{stamp}.db")
    if target == source.resolve():
        _print("error: choose a backup path that is not the live database")
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source) as src, sqlite3.connect(target) as dst:
        src.backup(dst)
    _print(f"backup written: {target} ({target.stat().st_size} bytes)")
    return 0


def _cmd_prune(args: argparse.Namespace) -> int:
    """Delete verdict history older than a retention window; dry run by default."""

    from datetime import timedelta

    from sqlalchemy import func, select

    from .db import AuditLog, Database, Report, Verdict

    if args.days < 1:
        _print("error: --days must be at least 1")
        return 2
    settings = load_settings()
    if not settings.db_path.exists():
        _print(f"error: database not found at {settings.db_path}")
        return 1
    cutoff = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=args.days)
    db = Database.from_path(settings.db_path)
    try:
        db.create_schema()
        with db.session() as session:
            old_ids = select(Verdict.id).where(Verdict.checked_at < cutoff)
            verdict_count = int(
                session.scalar(select(func.count()).select_from(Verdict).where(Verdict.checked_at < cutoff))
                or 0
            )
            report_count = int(
                session.scalar(select(func.count()).select_from(Report).where(Report.verdict_id.in_(old_ids)))
                or 0
            )
            if not args.apply:
                _print(
                    f"dry run: {verdict_count} verdicts and {report_count} reports are older than "
                    f"{args.days} days (cutoff {cutoff.isoformat()}Z); rerun with --apply to delete"
                )
                return 0
            session.query(Report).filter(Report.verdict_id.in_(old_ids)).delete(synchronize_session=False)
            session.query(Verdict).filter(Verdict.checked_at < cutoff).delete(synchronize_session=False)
            session.add(
                AuditLog(
                    actor="cli",
                    action="retention.prune",
                    target=f"{args.days}d",
                    detail_json=json.dumps(
                        {"verdicts": verdict_count, "reports": report_count, "cutoff": cutoff.isoformat()}
                    ),
                )
            )
            _print(f"deleted {verdict_count} verdicts and {report_count} reports older than {args.days} days")
        return 0
    finally:
        db.dispose()


def build_parser() -> argparse.ArgumentParser:
    from .config import APP_VERSION

    parser = argparse.ArgumentParser(prog="phishguard", description="PhishGuard maintenance commands")
    parser.add_argument("--version", action="version", version=f"PhishGuard {APP_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build-data", help="Fetch public feeds and write the processed dataset snapshot")
    p_build.add_argument("--raw-dir", help="Directory for raw feed downloads (default: data/raw)")
    p_build.add_argument(
        "--snapshot", help="Output snapshot path (default: data/dataset/phishguard_urls.csv.gz)"
    )
    p_build.add_argument("--refresh", action="store_true", help="Ignore cached raw files and download again")
    p_build.set_defaults(func=_cmd_build_data)

    p_train = sub.add_parser(
        "train", help="Train an artifact from the dataset snapshot (does not touch the DB)"
    )
    p_train.add_argument("--snapshot", help="Snapshot path")
    p_train.add_argument(
        "--version", default="v1", help="Version string written into the artifact (default: v1)"
    )
    p_train.add_argument("--output", help="Artifact output path (default: models/phishguard-v1.joblib)")
    p_train.add_argument("--seed", type=int, default=42)
    p_train.set_defaults(func=_cmd_train)

    p_retrain = sub.add_parser(
        "retrain", help="Build and register a candidate model from public feeds and console data"
    )
    p_retrain.add_argument(
        "--offline", action="store_true", help="Use the bundled snapshot instead of downloading feeds"
    )
    p_retrain.add_argument(
        "--refresh", action="store_true", help="Force fresh downloads when fetching live feeds"
    )
    p_retrain.add_argument("--version", help="Candidate version (default: timestamp-based)")
    p_retrain.add_argument("--raw-dir", help="Raw feed cache directory")
    p_retrain.add_argument("--snapshot", help="Snapshot fallback path")
    p_retrain.add_argument(
        "--no-feedback", action="store_true", help="Do not include allow/block/report feedback"
    )
    p_retrain.add_argument("--seed", type=int, default=42)
    p_retrain.set_defaults(func=_cmd_retrain)

    p_activate = sub.add_parser("activate", help="Activate a candidate model version")
    p_activate.add_argument("version")
    p_activate.set_defaults(func=_cmd_activate)

    p_seed = sub.add_parser("seed-demo", help="Load labelled sample data into the database (idempotent)")
    p_seed.set_defaults(func=_cmd_seed_demo)

    p_genkeys = sub.add_parser("gen-keys", help="Generate real API keys and a session secret")
    p_genkeys.add_argument(
        "--write", metavar="ENV_FILE", help="Write the generated values into this env file"
    )
    p_genkeys.set_defaults(func=_cmd_gen_keys)

    p_import = sub.add_parser("import-blocklist", help="Import a plain domain list into a console list")
    p_import.add_argument("file", help="Text file with one domain or URL per line")
    p_import.add_argument("--kind", choices=["block", "allow"], default="block")
    p_import.add_argument("--note", default="", help="Note stored on every imported entry")
    p_import.add_argument("--limit", type=int, default=0, help="Import at most this many entries")
    p_import.add_argument(
        "--apply",
        dest="dry_run",
        action="store_false",
        help="Write changes; without this flag the command is a dry run",
    )
    p_import.set_defaults(func=_cmd_import_blocklist, dry_run=True)

    p_models = sub.add_parser("models", help="List model versions and status")
    p_models.set_defaults(func=_cmd_list_models)

    p_backup = sub.add_parser("backup", help="Write a consistent copy of the SQLite database")
    p_backup.add_argument(
        "--output", help="Destination path (default: a timestamped file next to the database)"
    )
    p_backup.set_defaults(func=_cmd_backup)

    p_prune = sub.add_parser("prune", help="Delete verdict history older than a retention window")
    p_prune.add_argument("--days", type=int, default=90, help="Retention window in days (default: 90)")
    p_prune.add_argument(
        "--apply", action="store_true", help="Actually delete rows; without this the command is a dry run"
    )
    p_prune.set_defaults(func=_cmd_prune)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep CLI failures readable; tracebacks are opt-in via PHISHGUARD_DEBUG=1
        if os.getenv("PHISHGUARD_DEBUG") == "1":
            raise
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
