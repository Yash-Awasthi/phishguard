"""Optional client for the sandboxed page-fetch service.

The service is disabled unless PHISHGUARD_PAGE_FETCH_URL is set. The API never
fetches a URL itself; it asks the separate sandbox container, which runs a
headless browser with no host mounts and returns derived signals only. Any
failure, timeout or bad response degrades to "no page signals" and never blocks
a verdict or surfaces an error to the user.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import dataclass

import httpx

from .config import Settings
from .features import ParsedURL
from .page_signals import PageSignals

logger = logging.getLogger("phishguard.page_fetch")

MAX_RESPONSE_BYTES = 64 * 1024
_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}


class PageFetchRefused(ValueError):
    """The URL must not be sent to the page sandbox."""


def _is_private_host(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def check_fetch_allowed(parsed: ParsedURL) -> None:
    """Reject URLs the sandbox must never visit.

    Link-local, private and loopback hosts cover cloud metadata addresses,
    router admin pages and the service's own network. Hostnames are also
    rejected when they resolve to a private literal.
    """

    if parsed.scheme not in {"http", "https"}:
        raise PageFetchRefused("only http and https URLs are fetched")
    if _is_private_host(parsed.hostname):
        raise PageFetchRefused("private, loopback and link-local hosts are not fetched")
    if parsed.port is not None and parsed.port not in {80, 443, 8080, 8443}:
        raise PageFetchRefused("unusual ports are not fetched")


@dataclass
class PageFetchResult:
    signals: PageSignals | None
    error: str = ""


def fetch_page_signals(
    settings: Settings,
    parsed: ParsedURL,
    *,
    transport: httpx.BaseTransport | None = None,
) -> PageFetchResult:
    """Fetch derived page signals through the sandbox service, if enabled."""

    base_url = (settings.page_fetch_url or "").strip().rstrip("/")
    if not base_url:
        return PageFetchResult(None, "")
    try:
        check_fetch_allowed(parsed)
    except PageFetchRefused as exc:
        logger.info(
            "page fetch refused for %s: %s", parsed.hostname, exc,
            extra={"fields": {"event": "page_fetch_refused", "host": parsed.hostname}},
        )
        return PageFetchResult(None, "refused")
    timeout = settings.page_fetch_timeout_seconds
    try:
        with httpx.Client(
            timeout=httpx.Timeout(timeout, connect=min(2.0, timeout)),
            follow_redirects=False,
            transport=transport,
        ) as client:
            response = client.post(
                f"{base_url}/fetch",
                json={"url": parsed.normalized, "timeout_seconds": timeout},
                headers={"X-Sandbox-Token": settings.page_fetch_token} if settings.page_fetch_token else None,
            )
            if response.status_code != 200:
                return PageFetchResult(None, f"status {response.status_code}")
            if len(response.content) > MAX_RESPONSE_BYTES:
                return PageFetchResult(None, "response too large")
            try:
                payload = response.json()
            except (json.JSONDecodeError, ValueError):
                return PageFetchResult(None, "invalid response")
            if not isinstance(payload, dict) or not isinstance(payload.get("signals"), dict):
                return PageFetchResult(None, "missing signals")
            return PageFetchResult(PageSignals.from_dict(payload["signals"]), "")
    except httpx.TimeoutException:
        logger.warning(
            "page fetch timed out for %s",
            parsed.hostname,
            extra={"fields": {"event": "page_fetch_timeout", "host": parsed.hostname}},
        )
        return PageFetchResult(None, "timeout")
    except httpx.HTTPError as exc:
        logger.warning(
            "page fetch failed for %s: %s", parsed.hostname, type(exc).__name__,
            extra={"fields": {"event": "page_fetch_error", "host": parsed.hostname}},
        )
        return PageFetchResult(None, "unreachable")
