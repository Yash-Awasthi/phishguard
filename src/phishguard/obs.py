"""Structured logging helpers."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from .config import DEMO_SESSION_SECRET, Settings


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            # Extra fields must not overwrite the core log keys.
            for key, value in extra.items():
                if key not in payload:
                    payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(settings: Settings) -> logging.Logger:
    """Configure the phishguard logger once with single-line JSON output."""

    logger = logging.getLogger("phishguard")
    logger.setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))
    logger.propagate = False
    # Replace handlers so repeated create_app() calls in tests do not duplicate lines.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)

    if settings.using_demo_keys:
        logger.warning(
            "Demo API keys are in use. This is fine for local evaluation only; rotate keys before network exposure.",
            extra={"fields": {"event": "config_warning", "reason": "demo_api_keys"}},
        )
    if settings.session_secret == DEMO_SESSION_SECRET:
        logger.warning(
            "Demo session secret is in use. Set PHISHGUARD_SESSION_SECRET before network exposure.",
            extra={"fields": {"event": "config_warning", "reason": "demo_session_secret"}},
        )
    return logger


def log_request(
    logger: logging.Logger,
    *,
    request_id: str,
    method: str,
    path: str,
    status: int,
    duration_ms: float,
    role: str | None,
) -> None:
    fields: dict[str, Any] = {
        "event": "request",
        "request_id": request_id,
        "method": method,
        "path": path,
        "status": status,
        "duration_ms": round(duration_ms, 2),
        "role": role or "anonymous",
    }
    level = logging.ERROR if status >= 500 else logging.INFO
    logger.log(level, "request completed", extra={"fields": fields})
