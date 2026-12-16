"""URL validation, normalization and lexical feature extraction.

No network access happens here. The same feature vector is used for training,
serving and local explanations, so training and production cannot drift apart.
"""

from __future__ import annotations

import codecs
import ipaddress
import math
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import tldextract

MAX_URL_LENGTH = 4096
MAX_DOMAIN_LENGTH = 253

# Bundled public suffix snapshot; suffix_list_urls=() keeps extraction offline.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "hostname_dots",
    "hostname_hyphens",
    "hostname_digits",
    "subdomain_count",
    "path_depth",
    "query_param_count",
    "digit_ratio",
    "special_char_count",
    "percent_encoded_count",
    "url_entropy",
    "hostname_entropy",
    "path_entropy",
    "has_ip_host",
    "has_punycode",
    "has_non_ascii",
    "has_port",
    "suspicious_token_count",
    "has_suspicious_token",
    "tld_risk",
    "risky_extension",
    "has_at_symbol",
    "double_slash_path",
    "brand_distance",
    "brand_exact_domain",
    "brand_token_in_host",
    "brand_lookalike",
    "brand_in_path",
    "is_shortener",
    "sld_length",
    "sld_digits",
    "sld_hyphens",
    "sld_entropy",
    "sld_token_count",
    "sld_longest_token",
    "sld_vowel_ratio",
    "sld_max_consonant_run",
    "host_token_count",
    "host_longest_token",
    "hostname_digit_ratio",
    "sld_ends_digit",
    "subdomain_hyphens",
    "subdomain_token_count",
    "path_digit_ratio",
    "path_token_count",
    "path_longest_token",
    "path_hyphens",
    "path_underscores",
    "path_dot_count",
    "path_is_page_extension",
    "path_suspicious_tokens",
    "host_suspicious_tokens",
    "query_digit_ratio",
    "query_has_redirect",
    "query_longest_value",
    "query_token_count",
    "tld_length",
    "tld_is_legacy_gtld",
)

# Human-readable labels for feature snapshots and model page importance tables.
FEATURE_LABELS: dict[str, str] = {
    "url_length": "URL length",
    "hostname_length": "Hostname length",
    "path_length": "Path length",
    "query_length": "Query string length",
    "hostname_dots": "Dots in hostname",
    "hostname_hyphens": "Hyphens in hostname",
    "hostname_digits": "Digits in hostname",
    "subdomain_count": "Subdomain depth",
    "path_depth": "Path depth",
    "query_param_count": "Query parameters",
    "digit_ratio": "Digit ratio",
    "special_char_count": "Special characters",
    "percent_encoded_count": "Percent-encoded characters",
    "url_entropy": "URL character entropy",
    "hostname_entropy": "Hostname character entropy",
    "path_entropy": "Path character entropy",
    "has_ip_host": "IP address host",
    "has_punycode": "Punycode host",
    "has_non_ascii": "Non-ASCII characters",
    "has_port": "Non-standard port",
    "suspicious_token_count": "Phishing-style words",
    "has_suspicious_token": "Has phishing-style word",
    "tld_risk": "Top-level domain risk tier",
    "risky_extension": "Risky file extension",
    "has_at_symbol": "@ in URL authority",
    "double_slash_path": "Double slash in path",
    "brand_distance": "Edit distance to a brand name",
    "brand_exact_domain": "Exact brand domain",
    "brand_token_in_host": "Brand name elsewhere in host",
    "brand_lookalike": "Lookalike brand domain",
    "brand_in_path": "Brand name in path",
    "is_shortener": "URL shortener domain",
    "sld_length": "Site label length",
    "sld_digits": "Digits in site label",
    "sld_hyphens": "Hyphens in site label",
    "sld_entropy": "Site label character entropy",
    "sld_token_count": "Site label word count",
    "sld_longest_token": "Longest word in site label",
    "sld_vowel_ratio": "Vowel ratio of site label",
    "sld_max_consonant_run": "Longest consonant run in site label",
    "host_token_count": "Hostname word count",
    "host_longest_token": "Longest word in hostname",
    "hostname_digit_ratio": "Digit ratio in hostname",
    "sld_ends_digit": "Site label ends in a digit",
    "subdomain_hyphens": "Hyphens in subdomain",
    "subdomain_token_count": "Subdomain word count",
    "path_digit_ratio": "Digit ratio in path",
    "path_token_count": "Path and query word count",
    "path_longest_token": "Longest word in path or query",
    "path_hyphens": "Hyphens in path",
    "path_underscores": "Underscores in path",
    "path_dot_count": "Dots in final path segment",
    "path_is_page_extension": "Script page extension in path",
    "path_suspicious_tokens": "Phishing-style words in path or query",
    "host_suspicious_tokens": "Phishing-style words in hostname",
    "query_digit_ratio": "Digit ratio in query",
    "query_has_redirect": "Redirect-style query",
    "query_longest_value": "Longest query value",
    "query_token_count": "Query word count",
    "tld_length": "Top-level domain length",
    "tld_is_legacy_gtld": "Legacy top-level domain",
}

# Brands frequently impersonated in phishing. Matching is token-based, so
# "paypal-secure-login" counts as containing "paypal" but "pineapple" does not
# count as "apple".
BRANDS: tuple[str, ...] = (
    "paypal",
    "apple",
    "icloud",
    "microsoft",
    "office365",
    "outlook",
    "onedrive",
    "google",
    "gmail",
    "youtube",
    "amazon",
    "aws",
    "netflix",
    "spotify",
    "facebook",
    "instagram",
    "whatsapp",
    "linkedin",
    "dropbox",
    "adobe",
    "steam",
    "discord",
    "binance",
    "coinbase",
    "metamask",
    "chase",
    "wellsfargo",
    "citibank",
    "hsbc",
    "barclays",
    "santander",
    "dhl",
    "fedex",
    "usps",
    "flipkart",
    "paytm",
    "phonepe",
    "gpay",
    "sbi",
    "hdfc",
    "icici",
    "zerodha",
    "airbnb",
    "booking",
    "uber",
)

LOOKALIKE_BRANDS: tuple[str, ...] = tuple(b for b in BRANDS if len(b) >= 4)
_LOOKALIKE_BRAND_SET: frozenset[str] = frozenset(LOOKALIKE_BRANDS)

# Cyrillic, Greek and dotless Latin letters that read as an ASCII letter in a
# hostname. Punycode homographs swap every character, so edit distance misses
# them; folding to this skeleton exposes the brand they spell.
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",
        "\u0432": "b",
        "\u0435": "e",
        "\u043a": "k",
        "\u043c": "m",
        "\u043d": "h",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0442": "t",
        "\u0443": "y",
        "\u0445": "x",
        "\u0455": "s",
        "\u0456": "i",
        "\u0458": "j",
        "\u0501": "d",
        "\u04bb": "h",
        "\u04cf": "l",
        "\u051b": "q",
        "\u051d": "w",
        "\u04af": "y",
        "\u0475": "v",
        "\u04bd": "e",
        "\u0261": "g",
        "\u03b1": "a",
        "\u03b2": "b",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03c7": "x",
        "\u03c9": "w",
        "\u03b7": "n",
        "\u0131": "i",
        "\u0237": "j",
        "\u0251": "a",
        "\u028f": "y",
    }
)

SUSPICIOUS_TOKENS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "update",
        "confirm",
        "confirmation",
        "password",
        "passwd",
        "credential",
        "credentials",
        "wallet",
        "banking",
        "bank",
        "billing",
        "invoice",
        "payment",
        "payments",
        "support",
        "helpdesk",
        "unlock",
        "recover",
        "recovery",
        "suspend",
        "suspended",
        "alert",
        "notice",
        "validate",
        "validation",
        "authenticate",
        "authentication",
        "auth",
        "webscr",
        "cmd",
        "admin",
        "portal",
        "session",
        "expired",
        "limited",
        "unusual",
        "appeal",
        "dispute",
        "refund",
        "tax",
        "lottery",
        "prize",
        "bonus",
        "gift",
        "claim",
        "reward",
        "kyc",
        "otp",
        "ssn",
    }
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "xyz",
        "top",
        "click",
        "link",
        "live",
        "online",
        "site",
        "website",
        "space",
        "store",
        "shop",
        "club",
        "icu",
        "buzz",
        "cam",
        "rest",
        "monster",
        "quest",
        "cfd",
        "sbs",
        "cyou",
        "bond",
        "ink",
        "lol",
        "mom",
        "xin",
        "work",
        "fit",
        "loan",
        "men",
        "date",
        "review",
        "country",
        "stream",
        "download",
        "racing",
        "win",
        "bid",
        "party",
        "trade",
        "webcam",
        "science",
        "cricket",
        "accountant",
        "faith",
        "gdn",
    }
)
MEDIUM_RISK_TLDS: frozenset[str] = frozenset({"info", "biz", "pro", "pw", "cc", "ws", "su", "name", "today"})

RISKY_EXTENSIONS: frozenset[str] = frozenset(
    {
        "exe",
        "scr",
        "bat",
        "cmd",
        "msi",
        "apk",
        "zip",
        "rar",
        "7z",
        "iso",
        "hta",
        "vbs",
        "jar",
        "ps1",
        "docm",
        "xlsm",
    }
)

SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "t.ly",
        "rebrand.ly",
        "bl.ink",
        "lnkd.in",
        "s.id",
        "tiny.cc",
        "clck.ru",
        "v.gd",
        "adf.ly",
        "bit.do",
        "x.co",
        "shorl.com",
        "snip.ly",
        "soo.gd",
        "urlz.fr",
    }
)

_SPECIAL_CHARS = frozenset("@%_~+!$*,;")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_ASCII_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_BRAND_DISTANCE = 10


class InvalidURLError(ValueError):
    """Raised when a submitted URL cannot be checked."""

    def __init__(self, message: str, code: str = "invalid_url") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    normalized: str
    scheme: str
    hostname: str
    registered_domain: str
    sld: str
    subdomain: str
    suffix: str
    path: str
    query: str
    port: int | None
    has_userinfo: bool

    @property
    def display_host(self) -> str:
        return self.hostname


@dataclass(frozen=True)
class FeatureSet:
    parsed: ParsedURL
    values: dict[str, float]
    suspicious_tokens: tuple[str, ...] = ()
    nearest_brand: str = ""
    nearest_brand_distance: int = 99

    def vector(self) -> list[float]:
        return [self.values[name] for name in FEATURE_NAMES]

    def text(self) -> str:
        """Input for the character n-gram model: no scheme and no www prefix.

        The scheme and www prefix describe how a feed was collected, not whether
        a site is phishing, so neither model component sees them.
        """

        return model_text(self.parsed.normalized)


def model_text(normalized: str) -> str:
    rest = normalized.split("://", 1)[1] if "://" in normalized else normalized
    if rest.startswith("www."):
        rest = rest[4:]
    return rest


def normalize_url(raw: str) -> ParsedURL:
    """Validate an absolute http(s) URL and return its canonical parts.

    Normalization: lowercase scheme and host, IDNA-encode non-ASCII hosts, strip
    trailing host dot, drop default ports and drop the fragment.
    """

    if not isinstance(raw, str):
        raise InvalidURLError("URL must be text.")
    url = raw.strip()
    if not url:
        raise InvalidURLError("Enter a URL to check.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL is too long. The limit is {MAX_URL_LENGTH} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise InvalidURLError("URL contains control characters.", code="invalid_url")
    if any(unicodedata.category(ch) == "Cf" for ch in url):
        # Bidi overrides and zero-width characters only exist to make a link
        # render as a different address than it opens. Browsers percent-encode them.
        raise InvalidURLError("URL contains invisible formatting characters.", code="invalid_url")
    if any(ch.isspace() for ch in url):
        raise InvalidURLError("URL must not contain spaces. Encode spaces as %20.")

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise InvalidURLError("URL could not be parsed.") from exc

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidURLError("URL must start with http:// or https://.")

    try:
        raw_host = parts.hostname
        explicit_port = parts.port
    except ValueError as exc:
        raise InvalidURLError("URL has an invalid port.") from exc
    if not raw_host:
        raise InvalidURLError("URL must include a hostname.")
    if explicit_port == 0:
        raise InvalidURLError("URL has an invalid port.")
    if parts.username is not None and len(parts.username) > 128:
        raise InvalidURLError("URL username is too long.")

    is_ip = _is_ip_literal(raw_host)
    if is_ip:
        try:
            hostname = str(ipaddress.ip_address(raw_host))
        except ValueError as exc:
            raise InvalidURLError("URL has an invalid IP address.") from exc
    else:
        try:
            hostname = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise InvalidURLError("URL hostname contains invalid characters.") from exc
        _validate_hostname(hostname)

    default_port = 80 if scheme == "http" else 443
    port = explicit_port if explicit_port is not None and explicit_port != default_port else None

    host_for_netloc = f"[{hostname}]" if ":" in hostname else hostname
    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@"
    netloc = f"{userinfo}{host_for_netloc}" + (f":{port}" if port is not None else "")
    path = parts.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))

    if is_ip:
        registered_domain = hostname
        sld = hostname
        subdomain = ""
        suffix = ""
    else:
        ext = _TLD_EXTRACTOR(hostname)
        if ext.domain and ext.suffix:
            registered_domain = f"{ext.domain}.{ext.suffix}"
            sld = ext.domain
            subdomain = ext.subdomain or ""
            suffix = ext.suffix
        elif "." in hostname:
            # Unknown or reserved suffix (for example .example or an internal
            # zone): treat the last label as the suffix so the site label stays intact.
            labels = hostname.split(".")
            suffix = labels[-1]
            sld = labels[-2]
            registered_domain = f"{sld}.{suffix}"
            subdomain = ".".join(labels[:-2])
        else:
            registered_domain = hostname
            sld = hostname
            subdomain = ""
            suffix = ""

    return ParsedURL(
        raw=url,
        normalized=normalized,
        scheme=scheme,
        hostname=hostname,
        registered_domain=registered_domain,
        sld=sld,
        subdomain=subdomain,
        suffix=suffix,
        path=path,
        query=parts.query,
        port=port,
        has_userinfo="@" in parts.netloc,
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Some feeds use numeric or shorthand IPv4 forms. Treat all-numeric / dotted
    # decimal hosts as IP hosts so the model sees them.
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return True
    return bool(re.fullmatch(r"\d{7,12}", host))


def _validate_hostname(hostname: str) -> None:
    if not hostname:
        raise InvalidURLError("URL must include a hostname.")
    if len(hostname) > MAX_DOMAIN_LENGTH:
        raise InvalidURLError("URL hostname is too long.")
    labels = hostname.split(".")
    if any(not label for label in labels):
        raise InvalidURLError("URL hostname has an empty label.")
    for label in labels:
        if len(label) > 63 or not _ASCII_LABEL.match(label):
            raise InvalidURLError("URL hostname contains invalid characters.")


def extract_features(parsed: ParsedURL) -> FeatureSet:
    """Compute the ordered feature vector from a parsed URL."""

    host = parsed.hostname
    path = parsed.path
    query = parsed.query
    # Scheme and www prefix are collection artefacts, not phishing signals;
    # exclude them from every lexical count derived from the URL string.
    url = model_text(parsed.normalized)
    host_for_tokens = host
    if parsed.registered_domain and host.endswith(parsed.registered_domain):
        host_for_tokens = host[: -len(parsed.registered_domain)].rstrip(".")
    host_tokens = _tokens(f"{host_for_tokens} {parsed.sld}")
    path_tokens = _tokens(f"{path} {query}")
    all_tokens = host_tokens | path_tokens

    suspicious_tokens = sorted(all_tokens & SUSPICIOUS_TOKENS)
    sld_tokens = _tokens(parsed.sld)
    path_and_query_tokens = _tokens(f"{path} {query}")
    query_tokens = _tokens(query)
    host_and_path_tokens = _tokens(f"{parsed.subdomain} {parsed.sld}")
    brand_set = set(BRANDS)
    exact_brand = parsed.sld in brand_set
    # Host tokens include subdomain and SLD tokens. A brand token counts as
    # "elsewhere" when the registered label itself is not that exact brand.
    brand_tokens_present = sorted(host_tokens & brand_set)
    brand_token_in_host = bool(brand_tokens_present) and not exact_brand
    brand_in_path = bool(path_tokens & brand_set) and not exact_brand

    nearest_brand, brand_distance = _nearest_brand(parsed.sld)
    brand_lookalike = (not exact_brand) and _has_lookalike(parsed.sld)

    tld = parsed.suffix.rsplit(".", 1)[-1] if parsed.suffix else ""
    if tld in HIGH_RISK_TLDS:
        tld_risk = 2.0
    elif tld in MEDIUM_RISK_TLDS:
        tld_risk = 1.0
    else:
        tld_risk = 0.0

    has_ip = 1.0 if _is_ip_literal(host) else 0.0
    has_non_ascii = 1.0 if any(ord(ch) > 127 for ch in parsed.raw) else 0.0
    try:
        raw_host = urlsplit(parsed.raw).hostname or ""
    except ValueError:
        raw_host = ""
    raw_host_non_ascii = any(ord(ch) > 127 for ch in raw_host)
    has_punycode = 1.0 if ("xn--" in host or (not has_ip and raw_host_non_ascii)) else 0.0

    extension = ""
    last_segment = path.rsplit("/", 1)[-1].lower()
    if "." in last_segment:
        extension = last_segment.rsplit(".", 1)[-1]

    sld_alpha = [ch for ch in parsed.sld if ch.isalpha()]
    query_lower = query.lower()
    query_values = [part.partition("=")[2] for part in query.split("&") if part]
    path_suspicious = sorted(path_and_query_tokens & SUSPICIOUS_TOKENS)
    host_suspicious = sorted(host_and_path_tokens & SUSPICIOUS_TOKENS)

    values: dict[str, float] = {
        "url_length": float(len(url)),
        "hostname_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "hostname_dots": float(host.count(".")),
        "hostname_hyphens": float(host.count("-")),
        "hostname_digits": float(sum(ch.isdigit() for ch in host)),
        "subdomain_count": float(len([x for x in parsed.subdomain.split(".") if x])) if not has_ip else 0.0,
        "path_depth": float(len([seg for seg in path.split("/") if seg])),
        "query_param_count": float(len([p for p in query.split("&") if p])) if query else 0.0,
        "digit_ratio": _safe_ratio(sum(ch.isdigit() for ch in url), len(url)),
        "special_char_count": float(sum(ch in _SPECIAL_CHARS for ch in url)),
        "percent_encoded_count": float(url.count("%")),
        "url_entropy": _entropy(url),
        "hostname_entropy": _entropy(host),
        "path_entropy": _entropy(f"{path}?{query}" if query else path),
        "has_ip_host": has_ip,
        "has_punycode": has_punycode,
        "has_non_ascii": has_non_ascii,
        "has_port": 1.0 if parsed.port is not None else 0.0,
        "suspicious_token_count": float(min(len(suspicious_tokens), 12)),
        "has_suspicious_token": 1.0 if suspicious_tokens else 0.0,
        "tld_risk": tld_risk,
        "risky_extension": 1.0 if extension in RISKY_EXTENSIONS else 0.0,
        "has_at_symbol": 1.0 if parsed.has_userinfo else 0.0,
        "double_slash_path": 1.0 if "//" in path else 0.0,
        "brand_distance": float(brand_distance),
        "brand_exact_domain": 1.0 if exact_brand else 0.0,
        "brand_token_in_host": 1.0 if brand_token_in_host else 0.0,
        "brand_lookalike": 1.0 if brand_lookalike else 0.0,
        "brand_in_path": 1.0 if brand_in_path else 0.0,
        "is_shortener": 1.0 if parsed.registered_domain in SHORTENERS else 0.0,
        "sld_length": float(len(parsed.sld)),
        "sld_digits": float(sum(ch.isdigit() for ch in parsed.sld)),
        "sld_hyphens": float(parsed.sld.count("-")),
        "sld_entropy": _entropy(parsed.sld),
        "sld_token_count": float(len(sld_tokens)),
        "sld_longest_token": float(max((len(tok) for tok in sld_tokens), default=0)),
        "sld_vowel_ratio": _safe_ratio(sum(ch.lower() in "aeiou" for ch in sld_alpha), len(sld_alpha)),
        "sld_max_consonant_run": float(_max_consonant_run(parsed.sld)),
        "host_token_count": float(len(host_tokens)),
        "host_longest_token": float(max((len(tok) for tok in host_tokens), default=0)),
        "hostname_digit_ratio": _safe_ratio(sum(ch.isdigit() for ch in host), len(host)),
        "sld_ends_digit": 1.0 if parsed.sld[-1:].isdigit() else 0.0,
        "subdomain_hyphens": float(parsed.subdomain.count("-")),
        "subdomain_token_count": float(len(_tokens(parsed.subdomain))),
        "path_digit_ratio": _safe_ratio(sum(ch.isdigit() for ch in path), len(path)),
        "path_token_count": float(len(path_and_query_tokens)),
        "path_longest_token": float(max((len(tok) for tok in path_and_query_tokens), default=0)),
        "path_hyphens": float(path.count("-")),
        "path_underscores": float(path.count("_")),
        "path_dot_count": float(last_segment.count(".")),
        "path_is_page_extension": 1.0
        if extension in {"html", "htm", "php", "asp", "aspx", "jsp", "shtml"}
        else 0.0,
        "path_suspicious_tokens": float(len(path_suspicious)),
        "host_suspicious_tokens": float(len(host_suspicious)),
        "query_digit_ratio": _safe_ratio(sum(ch.isdigit() for ch in query), len(query)),
        "query_has_redirect": 1.0
        if query
        and (
            "http" in query_lower
            or any(
                key in query_lower
                for key in ("url=", "redirect", "next=", "return", "continue", "dest", "target=", "link=")
            )
        )
        else 0.0,
        "query_longest_value": float(max((len(value) for value in query_values), default=0)),
        "query_token_count": float(len(query_tokens)),
        "tld_length": float(len(tld)),
        "tld_is_legacy_gtld": 1.0 if tld in {"com", "org", "net", "edu", "gov", "mil", "int"} else 0.0,
    }
    missing = set(FEATURE_NAMES) - set(values)
    if missing:  # pragma: no cover - guards future feature additions
        raise RuntimeError(f"Feature extractor is missing: {sorted(missing)}")
    return FeatureSet(
        parsed=parsed,
        values=values,
        suspicious_tokens=tuple(suspicious_tokens),
        nearest_brand=nearest_brand,
        nearest_brand_distance=brand_distance,
    )


def extract_url(raw: str) -> FeatureSet:
    return extract_features(normalize_url(raw))


def _tokens(text: str) -> set[str]:
    return {tok for tok in _TOKEN_SPLIT.split(text.lower()) if tok}


def _safe_ratio(part: int, total: int) -> float:
    return float(part / total) if total else 0.0


def _max_consonant_run(text: str) -> int:
    best = 0
    current = 0
    for ch in text:
        if ch.isalpha() and ch not in "aeiouAEIOU":
            current += 1
            best = max(best, current)
        else:
            current = 0
    return best


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return float(-sum((count / length) * math.log2(count / length) for count in counts.values()))


def levenshtein(left: str, right: str) -> int:
    """Iterative Levenshtein edit distance with O(min(len)) memory."""

    if left == right:
        return 0
    if len(left) < len(right):
        left, right = right, left
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, lch in enumerate(left, start=1):
        current = [i]
        for j, rch in enumerate(right, start=1):
            cost = 0 if lch == rch else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def _nearest_brand(sld: str) -> tuple[str, int]:
    if not sld or "." in sld:
        return "", _MAX_BRAND_DISTANCE
    best_brand = ""
    best = _MAX_BRAND_DISTANCE + 1
    for brand in BRANDS:
        distance = levenshtein(sld, brand)
        if distance < best:
            best = distance
            best_brand = brand
            if best == 0:
                break
    if best > _MAX_BRAND_DISTANCE:
        return best_brand, _MAX_BRAND_DISTANCE
    return best_brand, best


def _has_lookalike(sld: str) -> bool:
    if not sld or len(sld) < 3:
        return False
    for brand in LOOKALIKE_BRANDS:
        if abs(len(sld) - len(brand)) > 2:
            continue
        distance = levenshtein(sld, brand)
        if 1 <= distance <= 2:
            return True
    return False


def ascii_skeleton(text: str) -> str:
    """Fold visually confusable characters to plain ASCII for homograph checks."""

    folded = unicodedata.normalize("NFKC", text)
    return folded.translate(_CONFUSABLES).lower()


def lookalike_brand_name(sld: str) -> str:
    """Return the brand a punycode label imitates, or an empty string.

    Punycode labels are compared in their decoded form because the encoded
    text hides the brand-like spelling. The feature vector keeps the encoded
    label so scoring stays unchanged; this helper only drives safeguards and
    explanations.
    """

    if not sld.startswith("xn--"):
        return ""
    try:
        decoded = codecs.decode(sld.encode("ascii"), "idna")
    except (UnicodeError, ValueError):
        return ""
    if not decoded or decoded == sld:
        return ""
    # A label that spells a brand entirely in lookalike letters has a large
    # edit distance yet is a full homograph, so compare folded skeletons first.
    skeleton = ascii_skeleton(decoded)
    if skeleton in _LOOKALIKE_BRAND_SET and skeleton != decoded:
        return skeleton
    brand, distance = _nearest_brand(decoded)
    if brand and 1 <= distance <= 2 and _has_lookalike(decoded):
        return brand
    return ""
