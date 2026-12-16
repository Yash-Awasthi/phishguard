"""API key resolution and small auth helpers."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass

from .config import Settings


@dataclass(frozen=True)
class ApiPrincipal:
    role: str  # "admin" or "extension"
    client: str  # "admin" or "extension"


def _equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def resolve_api_key(settings: Settings, provided: str | None) -> ApiPrincipal | None:
    """Return the principal for a raw key, checking both configured keys in constant time."""

    candidate = (provided or "").strip()
    if not candidate:
        return None
    is_admin = _equals(candidate, settings.admin_key)
    is_extension = _equals(candidate, settings.extension_key)
    if is_admin:
        return ApiPrincipal(role="admin", client="admin")
    if is_extension:
        return ApiPrincipal(role="extension", client="extension")
    return None


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_matches(expected: str | None, provided: str | None) -> bool:
    if not expected or not provided or len(provided) > 256:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))
