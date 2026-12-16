"""Domain normalization, validation and allow/block list matching rules."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

MAX_DOMAIN_LENGTH = 253
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class DomainError(ValueError):
    """Raised when an admin-supplied domain or URL is not acceptable for a list."""


def normalize_list_domain(raw: str) -> str:
    """Reduce an admin entry to a lowercase ASCII hostname.

    Accepts a bare domain, a hostname with optional port, or a full http(s) URL.
    Rejects wildcards, IP literals, spaces, paths after a bare host with invalid
    characters, single-label names, and invalid labels.
    """

    if not isinstance(raw, str):
        raise DomainError("Domain must be text.")
    value = raw.strip()
    if not value:
        raise DomainError("Enter a domain such as supplier.example.")
    if len(value) > 2048:
        raise DomainError("Domain entry is too long.")
    if any(
        ch.isspace() or unicodedata.category(ch) == "Cf" or ord(ch) < 32 or 127 <= ord(ch) <= 159
        for ch in value
    ):
        raise DomainError("Domain must not contain spaces or control characters.")
    if "*" in value:
        raise DomainError(
            "Wildcards are not supported. Enter the domain itself; subdomains are covered automatically."
        )
    if "://" in value:
        scheme = value.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            raise DomainError("Only http or https URLs can be reduced to a domain.")
        candidate = value
    else:
        candidate = "http://" + value

    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        _ = parsed.port  # raises ValueError for an invalid port
    except ValueError as exc:
        raise DomainError("Domain contains an invalid port or characters.") from exc
    if not host:
        raise DomainError("Enter a valid domain such as supplier.example.")
    host = host.strip().lower().rstrip(".")
    if not host:
        raise DomainError("Enter a valid domain such as supplier.example.")

    # Reject IP literals and numeric shorthand (127.1, 999.1.1.1) explicitly.
    if _looks_numeric_host(host):
        raise DomainError("IP addresses cannot be added to a list. Use a domain name.")

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainError("Domain contains characters that cannot be converted to a hostname.") from exc
    if len(host) > MAX_DOMAIN_LENGTH:
        raise DomainError(f"Domain is too long (limit {MAX_DOMAIN_LENGTH} characters).")
    labels = host.split(".")
    if len(labels) < 2:
        raise DomainError("Enter a full domain name with a dot, such as supplier.example.")
    for label in labels:
        if not _LABEL.match(label):
            raise DomainError(
                "Domain contains an invalid label. Use letters, digits and hyphens only; "
                "labels cannot start or end with a hyphen."
            )
    return host


def _looks_numeric_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if host.isdigit():
        return True
    labels = host.split(".")
    return len(labels) >= 2 and all(label.isdigit() for label in labels)


def domain_matches(hostname: str, entry: str) -> bool:
    """True when hostname equals entry or is a subdomain of entry."""

    host = hostname.lower().rstrip(".")
    domain = entry.lower().rstrip(".")
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)


def domains_overlap(left: str, right: str) -> bool:
    """True when one domain is the same as or a parent/child of the other."""

    return domain_matches(left, right) or domain_matches(right, left)


def most_specific_match(hostname: str, entries: list[str]) -> str | None:
    """Return the longest matching list entry, or None."""

    matches = [entry for entry in entries if domain_matches(hostname, entry)]
    if not matches:
        return None
    return max(matches, key=len)
