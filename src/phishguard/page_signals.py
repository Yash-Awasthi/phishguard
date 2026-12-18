"""Derived signals from an optional sandboxed page fetch.

Only derived facts leave the sandbox: status, final host, title, form and
iframe counts and whether a password form posts to another registrable domain.
The page HTML itself is never returned, stored or logged.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_TITLE_LENGTH = 120
MAX_EXTERNAL_HOSTS = 5


def _as_int(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, (int, float)):
        return max(0, int(value))
    if isinstance(value, str):
        try:
            return max(0, int(value))
        except ValueError:
            return 0
    return 0


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _registrable(host: str) -> str:
    """Coarse registrable-domain helper for comparing two hosts.

    Uses the last two labels, which is enough for the comparison this module
    makes (same site vs different site) and keeps the sandbox dependency-free.
    """

    parts = [part for part in host.split(".") if part]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


@dataclass(frozen=True)
class PageSignals:
    status: int = 0
    final_host: str = ""
    title: str = ""
    password_fields: int = 0
    form_count: int = 0
    form_posts_other_domain: bool = False
    external_script_hosts: tuple[str, ...] = ()
    iframe_count: int = 0
    hidden_iframe_count: int = 0

    def as_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["external_script_hosts"] = list(self.external_script_hosts)
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, object]) -> PageSignals:
        hosts = raw.get("external_script_hosts") or []
        return cls(
            status=_as_int(raw.get("status")),
            final_host=str(raw.get("final_host") or ""),
            title=str(raw.get("title") or ""),
            password_fields=_as_int(raw.get("password_fields")),
            form_count=_as_int(raw.get("form_count")),
            form_posts_other_domain=bool(raw.get("form_posts_other_domain")),
            external_script_hosts=tuple(str(host) for host in hosts)[:MAX_EXTERNAL_HOSTS]
            if isinstance(hosts, (list, tuple))
            else (),
            iframe_count=_as_int(raw.get("iframe_count")),
            hidden_iframe_count=_as_int(raw.get("hidden_iframe_count")),
        )


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.in_title = False
        self.password_fields = 0
        self.form_count = 0
        self.form_actions: list[str] = []
        self.script_srcs: list[str] = []
        self.iframe_count = 0
        self.hidden_iframe_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag == "title":
            self.in_title = True
        elif tag == "input" and values.get("type", "").lower() == "password":
            self.password_fields += 1
        elif tag == "form":
            self.form_count += 1
            self.form_actions.append(values.get("action", ""))
        elif tag == "script" and values.get("src"):
            self.script_srcs.append(values["src"])
        elif tag == "iframe":
            self.iframe_count += 1
            style = values.get("style", "").replace(" ", "").lower()
            if (
                values.get("hidden") is not None
                or values.get("width") in {"0", "1"}
                or values.get("height") in {"0", "1"}
                or "display:none" in style
                or "visibility:hidden" in style
            ):
                self.hidden_iframe_count += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)


def derive_page_signals(final_url: str, html: str) -> PageSignals:
    """Turn one fetched page into derived signals without keeping the HTML."""

    parser = _PageParser()
    try:
        parser.feed(html[:400_000])
        parser.close()
    except Exception:
        pass
    page_host = _host(final_url)
    page_site = _registrable(page_host)
    posts_other = False
    for action in parser.form_actions:
        action_host = _host(action) if "://" in action else ""
        if action_host and _registrable(action_host) != page_site:
            posts_other = True
            break
    external_scripts: list[str] = []
    for src in parser.script_srcs:
        script_host = _host(src) if "://" in src else ""
        site = _registrable(script_host)
        if site and site != page_site and site not in external_scripts:
            external_scripts.append(site)
    title = " ".join("".join(parser.title_parts).split())[:MAX_TITLE_LENGTH]
    return PageSignals(
        final_host=page_host,
        title=title,
        password_fields=min(parser.password_fields, 50),
        form_count=min(parser.form_count, 100),
        form_posts_other_domain=posts_other,
        external_script_hosts=tuple(external_scripts[:MAX_EXTERNAL_HOSTS]),
        iframe_count=min(parser.iframe_count, 50),
        hidden_iframe_count=min(parser.hidden_iframe_count, 50),
    )


def credential_post_risk(signals: PageSignals) -> bool:
    """True when the page asks for a password and sends the form to another site."""

    return signals.password_fields >= 1 and signals.form_posts_other_domain


def page_reasons(signals: PageSignals, *, page_domain: str, verdict: str) -> list[dict[str, str | float]]:
    """Plain-English reasons from fetched-page signals, in the reason dict shape."""

    reasons: list[dict[str, str | float]] = []
    if credential_post_risk(signals):
        reasons.append(
            {
                "code": "page_password_form_offsite",
                "text": (
                    "The page asks for a password and sends it to a different website "
                    f"from {page_domain or 'the link'} itself."
                ),
                "contribution": 0.0,
            }
        )
    if signals.hidden_iframe_count >= 1 and verdict != "safe":
        reasons.append(
            {
                "code": "page_hidden_iframe",
                "text": "The page contains a hidden embedded frame, which is used to overlay fake login forms.",
                "contribution": 0.0,
            }
        )
    if signals.title and verdict != "safe":
        reasons.append(
            {
                "code": "page_title",
                "text": f"The page title is '{signals.title}'.",
                "contribution": 0.0,
            }
        )
    if signals.status >= 400:
        reasons.append(
            {
                "code": "page_unavailable",
                "text": f"The page responded with HTTP status {signals.status} when checked in the sandbox.",
                "contribution": 0.0,
            }
        )
    return reasons
