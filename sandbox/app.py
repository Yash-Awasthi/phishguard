"""Sandboxed page fetch service.

Runs in its own container, built on a headless Chromium. It accepts one URL at
a time, refuses private, loopback and link-local targets (including DNS names
that resolve to them), loads only the main HTML document with JavaScript
disabled, and returns derived signals only. The HTML never leaves this process.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import urlsplit

# In the container app.py lives at /app next to the phishguard package; in the
# repository it lives in sandbox/ and the package is under src/.
for _candidate in (Path(__file__).resolve().parent, Path(__file__).resolve().parents[1] / "src"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from phishguard.page_signals import derive_page_signals

MAX_TIMEOUT_SECONDS = 15.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_HTML_BYTES = 500_000

ALLOWED_SCHEMES = {"http", "https"}


class FetchRequest(BaseModel):
    url: str = Field(min_length=8, max_length=4096)
    timeout_seconds: float = Field(default=6.0, ge=MIN_TIMEOUT_SECONDS, le=MAX_TIMEOUT_SECONDS)


class FetchResponse(BaseModel):
    signals: dict[str, Any]


@dataclass(frozen=True)
class PolicyError(Exception):
    message: str


def _is_blocked_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def resolve_host(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in addresses:
            addresses.append(str(sockaddr[0]))
    return addresses


def validate_target(url: str, resolver: Any = resolve_host) -> str:
    """Return the normalised URL or raise PolicyError when it must not be fetched."""

    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise PolicyError("URL could not be parsed") from exc
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise PolicyError("only http and https URLs are fetched")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise PolicyError("URL has no hostname")
    try:
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise PolicyError("URL has an invalid port") from exc
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_blocked_ip(literal):
            raise PolicyError("private, loopback and link-local hosts are not fetched")
        return parts.geturl()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost") or host.endswith(".local"):
        raise PolicyError("private, loopback and link-local hosts are not fetched")
    try:
        addresses = resolver(host, port)
    except OSError as exc:
        raise PolicyError("hostname could not be resolved") from exc
    if not addresses:
        raise PolicyError("hostname could not be resolved")
    for raw in addresses:
        try:
            address = ipaddress.ip_address(str(raw).split("%", 1)[0])
        except ValueError as exc:
            raise PolicyError("hostname resolved to an unparseable address") from exc
        if _is_blocked_ip(address):
            raise PolicyError("private, loopback and link-local hosts are not fetched")
    return parts.geturl()


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


async def _route_guard(route: Any) -> None:
    request = route.request
    url = request.url
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES or _host_of(url) in {"localhost", ""}:
        await route.abort()
        return
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and _is_blocked_ip(literal):
        await route.abort()
        return
    await route.continue_()


async def fetch_signals(url: str, timeout: float, *, browser: Any) -> dict[str, Any]:
    """Open one URL in a fresh browser context and return derived signals."""

    context = await browser.new_context(
        java_script_enabled=False,
        ignore_https_errors=True,
        accept_downloads=False,
        service_workers="block",
        permissions=[],
        locale="en-US",
        user_agent="PhishGuard-Sandbox/1.0 (+URL reputation checks; no HTML stored)",
    )
    try:
        await context.route("**/*", _route_guard)
        page = await context.new_page()
        timeout_ms = int(timeout * 1000)
        response = None
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        except Exception:
            # A navigation timeout or blocked request still records whatever
            # page state exists; treat it as an unavailable page.
            response = None
        status = 0
        final_url = page.url or url
        if response is not None:
            status = int(response.status)
        html = ""
        if status and 200 <= status < 500:
            try:
                html = (await page.content())[:MAX_HTML_BYTES]
            except Exception:
                html = ""
        signals = derive_page_signals(final_url, html)
        data = signals.as_dict()
        data["status"] = status
        return data
    finally:
        await context.close()


def create_app(token: str | None = None, *, browser_factory: Any = None) -> FastAPI:
    """Build the sandbox FastAPI app.

    `browser_factory` is an async callable returning a started browser and a
    stop callable; it exists so tests can drive the HTTP surface without a
    browser. In production it launches headless Chromium via Playwright.
    """

    expected_token = token if token is not None else os.getenv("PHISHGUARD_SANDBOX_TOKEN", "").strip()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if browser_factory is not None:
            browser, stop = await browser_factory()
        else:
            from playwright.async_api import async_playwright

            playwright = await async_playwright().start()
            browser = await playwright.chromium.launch(
                headless=True,
                args=["--disable-dev-shm-usage", "--no-first-run", "--disable-extensions"],
            )
            stop = playwright.stop
        app.state.browser = browser
        app.state.stop = stop
        try:
            yield
        finally:
            if app.state.browser is not None:
                try:
                    await app.state.browser.close()
                except Exception:
                    pass
            if app.state.stop is not None:
                try:
                    result = app.state.stop()
                    if asyncio.iscoroutine(result):
                        await result
                except Exception:
                    pass

    app = FastAPI(
        title="PhishGuard page sandbox",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.browser = None
    app.state.stop = None
    app.state.browser_factory = browser_factory

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok" if app.state.browser is not None else "starting"}

    @app.post("/fetch", response_model=FetchResponse)
    async def fetch(
        payload: FetchRequest,
        x_sandbox_token: str | None = Header(default=None),
    ) -> FetchResponse:
        if expected_token and (x_sandbox_token or "") != expected_token:
            raise HTTPException(status_code=401, detail="invalid sandbox token")
        try:
            target = validate_target(payload.url)
        except PolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if app.state.browser is None:
            raise HTTPException(status_code=503, detail="browser not ready")
        timeout = max(MIN_TIMEOUT_SECONDS, min(float(payload.timeout_seconds), MAX_TIMEOUT_SECONDS))
        try:
            signals = await asyncio.wait_for(
                fetch_signals(target, timeout, browser=app.state.browser), timeout=timeout + 3.0
            )
        except asyncio.TimeoutError as exc:
            raise HTTPException(status_code=504, detail="page fetch timed out") from exc
        return FetchResponse(signals=signals)

    return app


if __name__ == "__main__":  # pragma: no cover - container entry point
    import uvicorn

    uvicorn.run(create_app(), host="0.0.0.0", port=8000, log_level="warning")
