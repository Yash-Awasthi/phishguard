from __future__ import annotations

import math

import pytest

from phishguard.features import (
    FEATURE_NAMES,
    InvalidURLError,
    ascii_skeleton,
    extract_url,
    levenshtein,
    lookalike_brand_name,
    normalize_url,
)


def test_normalize_basic_canonicalization() -> None:
    parsed = normalize_url("HTTP://Example.COM:80/Path?x=1#frag")
    assert parsed.scheme == "http"
    assert parsed.hostname == "example.com"
    assert parsed.normalized == "http://example.com/Path?x=1"
    assert parsed.path == "/Path"
    assert parsed.query == "x=1"
    assert parsed.port is None


def test_normalize_keeps_non_default_port_and_strips_host_dot() -> None:
    parsed = normalize_url("https://Example.com.:8443/a")
    assert parsed.hostname == "example.com"
    assert parsed.port == 8443
    assert parsed.normalized == "https://example.com:8443/a"


def test_default_https_port_is_dropped() -> None:
    parsed = normalize_url("https://example.com:443/")
    assert parsed.port is None
    assert parsed.normalized == "https://example.com/"


def test_port_zero_is_rejected() -> None:
    with pytest.raises(InvalidURLError):
        normalize_url("https://example.com:0/")


def test_punycode_homograph_matches_brand_through_confusables() -> None:
    # Cyrillic "аррӏе" (apple) swaps every character, so edit distance is high.
    assert lookalike_brand_name("xn--80ak6aa92e") == "apple"
    assert ascii_skeleton("аррӏе") == "apple"
    assert lookalike_brand_name("xn--bcher-kva") == ""


def test_registered_domain_and_subdomain() -> None:
    parsed = normalize_url("https://login.secure.paypal.co.uk/account")
    assert parsed.registered_domain == "paypal.co.uk"
    assert parsed.sld == "paypal"
    assert parsed.subdomain == "login.secure"
    assert parsed.suffix == "co.uk"


def test_reserved_example_suffix_is_parsed_as_site_and_suffix() -> None:
    parsed = normalize_url("http://paypal-secure-login.example/verify/account")
    assert parsed.registered_domain == "paypal-secure-login.example"
    assert parsed.sld == "paypal-secure-login"
    assert parsed.suffix == "example"
    assert parsed.subdomain == ""


def test_single_label_host_is_allowed_and_kept_whole() -> None:
    parsed = normalize_url("http://intranet/docs")
    assert parsed.registered_domain == "intranet"
    assert parsed.sld == "intranet"
    assert parsed.suffix == ""


def test_idna_host_is_encoded_and_punycode_flag_set() -> None:
    parsed = normalize_url("http://bücher.example/")
    assert parsed.hostname == "xn--bcher-kva.example"
    assert parsed.normalized.startswith("http://xn--bcher-kva.example/")
    features = extract_url("http://bücher.example/")
    assert features.values["has_punycode"] == 1.0
    assert features.values["has_non_ascii"] == 1.0


def test_ip_literal_host_features() -> None:
    features = extract_url("http://192.168.1.10/login")
    assert features.parsed.registered_domain == "192.168.1.10"
    assert features.values["has_ip_host"] == 1.0
    assert features.values["subdomain_count"] == 0.0
    assert features.values["tld_risk"] == 0.0


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "example.com",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "http://",
        "http://exa mple.com/",
        "http://example.com/a b",
        "http://example.com:99999/",
        "http://-bad.example/",
        "http://bad-.example/",
        "http://example.com\\path",
        "http://example.com/a\nb",
        "http://example.com/a\tb",
        "https://example.com/\u202egnp.exe",
        "https://exam\u200bple.com/",
        "https://example.com/pay\u00adpal",
        "https://" + "a" * 60 + ".com/" + "x" * 4100,
    ],
)
def test_invalid_urls_raise(raw: str) -> None:
    with pytest.raises(InvalidURLError):
        normalize_url(raw)


def test_percent_encoded_formatting_characters_are_accepted() -> None:
    # A browser encodes the override before sending, so the encoded form is a normal URL.
    parsed = normalize_url("https://example.com/%E2%80%AEgnp.exe")
    assert parsed.normalized == "https://example.com/%E2%80%AEgnp.exe"


def test_levenshtein_small_examples() -> None:
    assert levenshtein("paypal", "paypal") == 0
    assert levenshtein("paypa1", "paypal") == 1
    assert levenshtein("", "abc") == 3


def test_brand_lookalike_and_exact_brand() -> None:
    lookalike = extract_url("http://paypa1.com/login")
    assert lookalike.nearest_brand == "paypal"
    assert lookalike.nearest_brand_distance == 1
    assert lookalike.values["brand_lookalike"] == 1.0
    assert lookalike.values["brand_distance"] == 1.0

    official = extract_url("https://www.paypal.com/signin")
    assert official.values["brand_exact_domain"] == 1.0
    assert official.values["brand_lookalike"] == 0.0
    assert official.values["brand_token_in_host"] == 0.0
    assert official.values["brand_in_path"] == 0.0


def test_brand_in_subdomain_or_path_but_not_registered_label() -> None:
    sub = extract_url("http://paypal.secure-login.example/")
    assert sub.values["brand_token_in_host"] == 1.0
    path = extract_url("http://secure-login.example/paypal/verify")
    assert path.values["brand_in_path"] == 1.0
    assert path.values["brand_token_in_host"] == 0.0


def test_suspicious_tokens_and_phishing_words() -> None:
    features = extract_url("http://paypal-secure-login.example/verify/account")
    assert features.values["suspicious_token_count"] >= 3
    assert features.values["has_suspicious_token"] == 1.0
    assert {"login", "verify", "account", "secure"}.issubset(set(features.suspicious_tokens))
    assert features.values["brand_token_in_host"] == 1.0


def test_tld_risk_tiers() -> None:
    assert extract_url("http://login.example.xyz/").values["tld_risk"] == 2.0
    assert extract_url("http://example.com/").values["tld_risk"] == 0.0


def test_risky_extension_shortener_and_misc_flags() -> None:
    assert extract_url("http://example.com/files/invoice.exe").values["risky_extension"] == 1.0
    assert extract_url("http://example.com/files/invoice.pdf").values["risky_extension"] == 0.0
    assert extract_url("https://bit.ly/abc").values["is_shortener"] == 1.0
    at = extract_url("http://user@example.com/")
    assert at.values["has_at_symbol"] == 1.0
    slash = extract_url("http://example.com/a//b")
    assert slash.values["double_slash_path"] == 1.0
    port = extract_url("http://example.com:8080/")
    assert port.values["has_port"] == 1.0


def test_scheme_and_www_are_not_model_inputs() -> None:
    # Feed artifacts, not phishing signals: neither component may see them.
    from phishguard.features import model_text

    https = extract_url("https://example.com/a/b")
    http = extract_url("http://example.com/a/b")
    assert "uses_https" not in https.values
    assert "is_www" not in https.values
    assert https.vector() == http.vector()
    assert https.text() == http.text()
    assert model_text("https://www.example.com/a/b") == "example.com/a/b"
    assert model_text("http://www.example.com/") == "example.com/"
    assert model_text("https://example.com/") == "example.com/"


def test_feature_vector_is_complete_and_finite() -> None:
    features = extract_url("https://login.secure.example.com:8443/a/b?x=1&y=2")
    vector = features.vector()
    assert len(vector) == len(FEATURE_NAMES)
    assert all(isinstance(value, float) for value in vector)
    assert all(math.isfinite(value) for value in vector)
    assert set(features.values) == set(FEATURE_NAMES)
