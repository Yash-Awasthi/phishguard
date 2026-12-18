"""Hard edge-case behaviour for the check path: what must and must not hold.

These are the difficult cases from the model-edges probe: real login and
reference pages on popular sites, spaced-out phishing styles, bare-domain
typosquats, IP shorthands and long query strings. The assertions pin the
behaviour the product promises (never block a popular login page, always
catch the deterministic impersonation classes, always explain risky verdicts).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

# Real, often-misflagged benign pages. They may warn; they must never block.
BENIGN_NEVER_BLOCKED = (
    "https://docs.python.org/3/library/re.html",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Promise",
    "https://kubernetes.io/docs/reference/kubectl/cheatsheet/",
    "https://www.google.com/search?q=phishing+url+checker&oq=phishing&aqs=chrome..69i57j0l5.1234j0j7&sourceid=chrome&ie=UTF-8",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc123&redirect_uri=https%3A%2F%2Foutlook.office.com&response_type=code&scope=openid",
    "https://accounts.google.com/signin/v2/identifier?service=mail&passive=true&continue=https%3A%2F%2Fmail.google.com%2Fmail%2F",
    "https://www.apple.com/shop/buy-iphone/iphone-16",
    "https://www.amazon.com/AmazonBasics/b?node=1",
    "https://github.com/paypal-sdk",
    "https://www.irs.gov/individuals/identity-theft-central",
    "https://www.amazon.com/gp/help/customer/display.html?nodeId=GX7NJQ4ZB8MHFRNJ",
    "https://en.wikipedia.org/wiki/Login_portal",
    "https://www.bankofamerica.com/online-banking/sign-in/",
    "https://wordpress.org/wp-login.php",
    "https://example.com/2026/12/17/news/article-123456789.html",
    "https://example.com/account/login?next=https://example.com/dashboard",
    "https://www.paypal.com/signin",
    "https://www.netflix.com/youraccount",
    "https://mail.google.com/mail/u/0/#inbox/abc123",
    "https://docs.google.com/forms/d/e/1FAIpQLSabcdefg/viewform",
    "https://forms.gle/abc123",
    "https://sites.google.com/view/secure-login",
    "https://github.com/verify-account/login",
)

# Deterministic impersonation classes that must always come back risky.
PHISHING_ALWAYS_RISKY = (
    ("https://paypa1.com/", "brand_lookalike"),
    ("https://rnicrosoft.com/", "brand_lookalike"),
    ("https://g00gle.com/", "brand_lookalike"),
    ("https://paypal.com.evil.example/login", "brand_token_in_host"),
    ("https://evil.example/paypal.com/login", "brand_in_path"),
    ("https://paypal.com@evil.example/", "has_at_symbol"),
    ("https://xn--pypal-4ve.com/signin", "has_punycode"),
    ("https://drive.google.com.secure-docs.top/file", "brand_token_in_host"),
    ("https://shop.example.shop/login", "tld_risk"),
    ("https://wordpress-login.example/wp-login.php", "suspicious_token_count"),
    ("https://bit.ly/3xYzAbC", "is_shortener"),
    ("https://t.co/abc123", "is_shortener"),
    ("http://127.0.0.1/", "has_ip_host"),
    ("http://169.254.169.254/latest/meta-data/", "has_ip_host"),
)

# Known misses (documented, not asserted as caught): bare-domain brand typosquats
# and brand+keyword domains on ordinary TLDs. The model card lists this weakness.
KNOWN_GAPS = (
    "https://whatsapp-web.com/",
    "https://netflix-billing.com/",
    "https://paypal.evil.example/",
    "https://secure-billing-update.com/",
    "https://m365-verify.app/",
    "https://verify.account.zip",
)


def test_hard_benign_pages_are_never_blocked(client: TestClient, ext_headers) -> None:
    for url in BENIGN_NEVER_BLOCKED:
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": url})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] != "phishing", (url, body)
        assert body["action"] != "block", (url, body)
        if body["verdict"] == "suspicious":
            assert body["action"] == "warn"
            assert len(body["reasons"]) >= 2, (url, body)


def test_deterministic_impersonation_classes_are_always_risky(client: TestClient, ext_headers) -> None:
    for url, expected_code in PHISHING_ALWAYS_RISKY:
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": url})
        assert response.status_code == 200, url
        body = response.json()
        assert body["verdict"] in {"suspicious", "phishing"}, (url, body)
        codes = {reason["code"] for reason in body["reasons"]}
        assert expected_code in codes, (url, expected_code, codes)
        assert len(body["reasons"]) >= 2, (url, body)


def test_known_bare_domain_gaps_are_visible_not_blocked(client: TestClient, ext_headers) -> None:
    """Documented limitation: bare-domain brand typosquats on .com score safe.

    If a future model starts catching one of these, this test fails so the
    model card and weakness notes get updated instead of drifting silently.
    """

    for url in KNOWN_GAPS:
        response = client.post("/api/v1/check", headers=ext_headers, json={"url": url})
        assert response.status_code == 200, url
        body = response.json()
        assert body["verdict"] == "safe", (url, body["verdict"], body["score"])


def test_hard_ip_shorthands_and_empty_url_handling(client: TestClient, ext_headers) -> None:
    decimal = client.post("/api/v1/check", headers=ext_headers, json={"url": "http://3232235777/"})
    assert decimal.status_code == 400
    assert decimal.json()["error"]["code"] == "invalid_url"
    empty = client.post("/api/v1/check", headers=ext_headers, json={"url": ""})
    assert empty.status_code == 422
    # A hex IPv4 literal is a hostname the model sees; it must not be blocked.
    hexip = client.post("/api/v1/check", headers=ext_headers, json={"url": "http://0x7f.0.0.1/"})
    assert hexip.status_code == 200
    assert hexip.json()["verdict"] == "safe"


def test_long_query_string_is_explained_not_silently_flagged(client: TestClient, ext_headers) -> None:
    url = (
        "https://example.com/account/verify?id=123456789&token=abcdef123456"
        "&redirect=https://example.com/return/to/a/long/path/that/keeps/going"
    )
    body = client.post("/api/v1/check", headers=ext_headers, json={"url": url}).json()
    assert body["verdict"] in {"suspicious", "phishing"}
    assert len(body["reasons"]) >= 2
    assert all(reason["text"].endswith(".") for reason in body["reasons"])
