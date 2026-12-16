"""Turn model contributions and URL facts into plain-English reasons."""

from __future__ import annotations

import difflib
from dataclasses import dataclass

from .features import FEATURE_LABELS, RISKY_EXTENSIONS, FeatureSet


@dataclass(frozen=True)
class Reason:
    code: str
    text: str
    contribution: float = 0.0

    def as_dict(self) -> dict[str, str | float]:
        return {"code": self.code, "text": self.text, "contribution": round(float(self.contribution), 4)}


MIN_CONTRIBUTION = 0.015
MAX_RISKY_REASONS = 4


def allowlist_reason(domain: str) -> Reason:
    return Reason(
        code="allowlist",
        text=f"{domain} is on your organisation's allow list, so PhishGuard lets this link open.",
        contribution=0.0,
    )


def blocklist_reason(domain: str) -> Reason:
    return Reason(
        code="blocklist",
        text=f"{domain} is on your organisation's block list, so PhishGuard blocks this link.",
        contribution=0.0,
    )


def blocklist_context_reason(domain: str, note: str = "") -> Reason:
    cleaned = note.strip().rstrip(".")
    if cleaned:
        text = f"The block list entry for {domain} says: {cleaned}."
    else:
        text = f"An administrator added {domain} to the block list, and only an administrator can remove it."
    return Reason(code="blocklist_context", text=text, contribution=0.0)


def popular_domain_reason(domain: str) -> Reason:
    return Reason(
        code="popular_domain",
        text=(
            f"{domain} is one of the most visited domains on the web, and a login or account path there "
            "often scores like phishing. It is flagged for review, not blocked."
        ),
        contribution=0.0,
    )


def generate_reasons(
    features: FeatureSet,
    contributions: dict[str, float],
    verdict: str,
    priority_features: tuple[str, ...] = (),
) -> list[Reason]:
    """Build the reason list for a model verdict.

    Risky verdicts (suspicious/phishing) show canonical signal reasons first,
    then the strongest positive feature contributions, and are padded with
    factual rule signals so there are always at least two reasons. Safe
    verdicts receive one reassuring sentence.
    """

    if verdict == "safe":
        return [
            Reason(
                code="no_strong_signal",
                text="The link does not show strong signs of phishing, and its domain is not on the block list.",
                contribution=0.0,
            )
        ]

    reasons: list[Reason] = []
    used_features: set[str] = set()
    seen_texts: set[str] = set()
    for feature in priority_features:
        if feature in used_features:
            continue
        built = _feature_reason(feature, features)
        if built is None:
            continue
        code, text = built
        if text in seen_texts:
            continue
        reasons.append(Reason(code=code, text=text, contribution=contributions.get(feature, 0.0)))
        used_features.add(feature)
        seen_texts.add(text)
        if len(reasons) >= MAX_RISKY_REASONS:
            return reasons

    positive = sorted(
        ((name, value) for name, value in contributions.items() if value >= MIN_CONTRIBUTION),
        key=lambda item: item[1],
        reverse=True,
    )
    for feature, contribution in positive:
        if feature in used_features:
            continue
        built = _feature_reason(feature, features)
        if built is None:
            if contribution >= 0.15 and len(reasons) < 2:
                generic_text = _generic_signal_text(feature)
                if generic_text and generic_text not in seen_texts:
                    reasons.append(
                        Reason(
                            code=f"model_{feature}",
                            text=generic_text,
                            contribution=contribution,
                        )
                    )
                    used_features.add(feature)
                    seen_texts.add(generic_text)
            continue
        code, text = built
        if text in seen_texts:
            continue
        reasons.append(Reason(code=code, text=text, contribution=contribution))
        used_features.add(feature)
        seen_texts.add(text)
        if len(reasons) >= MAX_RISKY_REASONS:
            break

    if len(reasons) < 2:
        for feature in _RULE_FALLBACK_ORDER:
            if len(reasons) >= 2:
                break
            if feature in used_features:
                continue
            built = _feature_reason(feature, features)
            if built is None:
                continue
            code, text = built
            if text in seen_texts:
                continue
            reasons.append(
                Reason(code=f"rule_{code}", text=text, contribution=contributions.get(feature, 0.0))
            )
            used_features.add(feature)
            seen_texts.add(text)

    if len(reasons) < 2:
        if not reasons:
            reasons.append(
                Reason(
                    code="pattern_match",
                    text="The link's overall pattern is close to known phishing links.",
                    contribution=0.0,
                )
            )
        reasons.append(
            Reason(
                code="review_advised",
                text="No single signal stands out, so treat the link with caution until an admin reviews it.",
                contribution=0.0,
            )
        )
    return reasons[:MAX_RISKY_REASONS]


_RULE_FALLBACK_ORDER: tuple[str, ...] = (
    "brand_token_in_host",
    "brand_lookalike",
    "suspicious_token_count",
    "host_suspicious_tokens",
    "path_suspicious_tokens",
    "query_has_redirect",
    "tld_risk",
    "brand_in_path",
    "has_ip_host",
    "has_punycode",
    "has_at_symbol",
    "is_shortener",
    "brand_distance",
    "risky_extension",
    "has_port",
    "subdomain_count",
    "hostname_hyphens",
    "path_depth",
    "query_param_count",
    "hostname_entropy",
    "url_length",
    "digit_ratio",
    "percent_encoded_count",
    "double_slash_path",
    "has_non_ascii",
)


_GENERIC_SIGNAL_SENTENCES: dict[str, str] = {
    "path_entropy": "One strong signal is an unusual character pattern in the path after the domain.",
    "hostname_entropy": "One strong signal is an unusual mix of characters in the hostname.",
    "url_entropy": "One strong signal is an unusual mix of characters across the link.",
    "digit_ratio": "One strong signal is an unusually high share of digits in the link.",
    "path_token_count": "One strong signal is an unusually high number of words in the path.",
    "path_depth": "One strong signal is an unusually deep path into the site.",
    "tld_is_legacy_gtld": "One strong signal is an older top-level domain that phishing links often use.",
    "path_is_page_extension": "One strong signal is a page file extension that copied login pages often use.",
    "hostname_length": "One strong signal is an unusually long hostname.",
    "sld_entropy": "One strong signal is an unusual mix of characters in the site name.",
    "host_token_count": "One strong signal is an unusually high number of words in the hostname.",
}


def _generic_signal_text(feature: str) -> str | None:
    known = _GENERIC_SIGNAL_SENTENCES.get(feature)
    if known:
        return known
    label = FEATURE_LABELS.get(feature)
    if not label:
        return None
    return f"One strong signal is the link's {label.lower()}, which appears in many phishing links."


def _feature_reason(feature: str, features: FeatureSet) -> tuple[str, str] | None:
    """Return (code, sentence) for a feature, or None when the feature does not hold a risky value."""

    v = features.values.get(feature, 0.0)
    p = features.parsed

    if feature == "url_length" and v >= 75:
        return feature, f"The link is unusually long ({v:.0f} characters), which can hide a fake login page."
    if feature == "hostname_length" and v >= 30:
        return feature, f"The hostname is long ({v:.0f} characters), which can hide the real site name."
    if feature == "path_length" and v >= 30:
        return (
            feature,
            "The web address has a long path after the domain, which is common on fake login pages.",
        )
    if feature == "query_length" and v >= 40:
        return feature, "The link carries a long query string, which can hide where it really leads."
    if feature == "hostname_dots" and v >= 3:
        return feature, f"The hostname has {v:.0f} dots, which can make a fake address look official."
    if feature == "hostname_hyphens" and v >= 2:
        return (
            feature,
            f"The hostname contains {v:.0f} hyphens, often used to join words like 'secure-login'.",
        )
    if feature == "hostname_digits" and v >= 3:
        return (
            feature,
            f"The hostname contains {v:.0f} digits, which is common in lookalike or generated domains.",
        )
    if feature == "subdomain_count" and v >= 3:
        return feature, f"The link uses {v:.0f} subdomains, which can push the real domain out of view."
    if feature == "path_depth" and v >= 4:
        return feature, f"The link points {v:.0f} levels deep into the site, typical of copied login pages."
    if feature == "query_param_count" and v >= 4:
        return (
            feature,
            f"The link has {v:.0f} query parameters, which makes its real destination harder to read.",
        )
    if feature == "digit_ratio" and v >= 0.25:
        return (
            feature,
            f"Digits make up {v * 100:.0f}% of the link, which is unusual and often hides the real address.",
        )
    if feature == "special_char_count" and v >= 5:
        return feature, f"The link contains {v:.0f} special symbols, which can obscure where it leads."
    if feature == "percent_encoded_count" and v >= 3:
        return feature, f"The link uses {v:.0f} percent-encoded characters, which can hide the real text."
    if feature == "url_entropy" and v >= 4.2:
        return feature, "The link has an unusual mix of characters, making it harder to read at a glance."
    if feature == "hostname_entropy" and v >= 3.4:
        return (
            feature,
            "The hostname has an unusual mix of characters, which appears in generated domains but also in some long site names.",
        )
    if feature == "path_entropy" and v >= 3.8:
        return (
            feature,
            "The path after the domain has an unusual character pattern, which is common on copied login pages.",
        )
    if feature == "has_ip_host" and v >= 1:
        return feature, "The link points to a raw IP address instead of a named website."
    if feature == "has_punycode" and v >= 1:
        return (
            feature,
            "The hostname uses punycode, an encoded form that can copy the spelling of a real brand.",
        )
    if feature == "has_non_ascii" and v >= 1:
        return (
            feature,
            "The link contains non-English characters, which can be used to imitate a familiar address.",
        )
    if feature == "has_port" and v >= 1:
        port = f" ({p.port})" if p.port is not None else ""
        return feature, f"The link uses a non-standard network port{port}."
    if feature == "suspicious_token_count" and v >= 1:
        words = features.suspicious_tokens[:3]
        if words:
            quoted = ", ".join(f"'{w}'" for w in words[:2])
            if len(words) > 2:
                quoted += f" and '{words[2]}'"
            return feature, f"The link contains phishing-style words such as {quoted}."
        return feature, "The link contains words often used on fake login and account-recovery pages."
    if feature == "has_suspicious_token" and v >= 1:
        return _feature_reason("suspicious_token_count", features)
    if feature == "tld_risk" and v >= 1:
        tld = p.suffix.rsplit(".", 1)[-1] if p.suffix else ""
        if not tld:
            return None
        if v >= 2:
            return feature, f"The link uses the .{tld} top-level domain, which is often abused for phishing."
        return (
            feature,
            f"The link uses the .{tld} top-level domain, which is less common for established login pages.",
        )
    if feature == "risky_extension" and v >= 1:
        ext = p.path.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower()
        if ext in RISKY_EXTENSIONS:
            return (
                feature,
                f"The link points to a downloadable .{ext} file, which can install unwanted software.",
            )
        return None
    if feature == "has_at_symbol" and v >= 1:
        return feature, (
            "The link contains an '@' symbol. A browser opens the host after it, "
            "so the address shown before it is not where the link goes."
        )
    if feature == "double_slash_path" and v >= 1:
        return (
            feature,
            "The path contains a double slash, a pattern sometimes used to hide the real destination.",
        )
    if feature == "brand_distance" and features.nearest_brand and 1 <= features.nearest_brand_distance <= 2:
        distance = features.nearest_brand_distance
        ratio = difflib.SequenceMatcher(None, p.sld, features.nearest_brand).ratio()
        if len(p.sld) >= 4 and ratio > 0.8:
            unit = "character" if distance == 1 else "characters"
            return (
                feature,
                f"The domain name is only {distance} {unit} away from the brand '{features.nearest_brand}', "
                "which it does not belong to.",
            )
        return None
    if feature == "brand_exact_domain":
        return None
    if feature == "brand_token_in_host" and v >= 1:
        brand = _first_brand_in_host(features)
        if brand:
            return (
                feature,
                f"The hostname uses the brand name '{brand}', but the registered domain is '{p.registered_domain}'.",
            )
        return (
            feature,
            f"The hostname uses a well-known brand name, but the registered domain is '{p.registered_domain}'.",
        )
    if feature == "brand_lookalike" and v >= 1:
        if features.nearest_brand:
            return (
                feature,
                f"The domain '{p.sld}' closely imitates the brand name '{features.nearest_brand}'.",
            )
        return feature, f"The domain '{p.sld}' closely imitates a well-known brand name."
    if feature == "brand_in_path" and v >= 1:
        return (
            feature,
            f"The link mentions a well-known brand in its path or query, but the registered domain is "
            f"'{p.registered_domain}'.",
        )
    if feature == "is_shortener" and v >= 1:
        return feature, "The link uses a URL shortener, so its final destination is hidden."
    if feature == "sld_length" and v >= 16:
        return (
            feature,
            f"The site name in the domain is unusually long ({v:.0f} characters), which can hide a fake or brand-like name.",
        )
    if feature == "sld_digits" and v >= 2:
        return (
            feature,
            f"The site name in the domain contains {v:.0f} digits, which is common in generated or lookalike domains.",
        )
    if feature == "sld_hyphens" and v >= 1:
        unit = "hyphen" if v == 1 else "hyphens"
        return (
            feature,
            f"The site name contains {v:.0f} {unit}, often used to join words such as 'secure-login'.",
        )
    if feature == "sld_entropy" and v >= 3.2 and len(p.sld) >= 8:
        return feature, "The site name has an unusual mix of characters, which appears in generated domains."
    if feature == "sld_token_count" and v >= 3:
        return (
            feature,
            f"The site name is built from {v:.0f} separate words, making the real brand harder to spot.",
        )
    if feature == "sld_longest_token" and v >= 12:
        return (
            feature,
            f"The site name contains a long word ({v:.0f} letters), which can mimic a brand plus a suffix.",
        )
    if feature == "sld_vowel_ratio" and v <= 0.2 and len(p.sld) >= 6:
        return (
            feature,
            "The site name has very few vowels, which is unusual for a real word and common in generated domains.",
        )
    if feature == "sld_max_consonant_run" and v >= 5:
        return (
            feature,
            f"The site name contains a run of {v:.0f} consonants, which looks like a randomly generated domain.",
        )
    if feature == "host_token_count" and v >= 4:
        return (
            feature,
            f"The hostname is built from {v:.0f} separate words, which can make a fake address look official.",
        )
    if feature == "host_longest_token" and v >= 14:
        return (
            feature,
            f"The hostname contains a long word ({v:.0f} letters), which can hide the real site name.",
        )
    if feature == "hostname_digit_ratio" and v >= 0.1:
        return (
            feature,
            "An unusually high share of the hostname is digits, which is common in generated domains.",
        )
    if feature == "sld_ends_digit" and v >= 1 and len(p.sld) >= 4:
        return feature, "The site name ends in a digit, a common pattern in lookalike domains."
    if feature == "subdomain_hyphens" and v >= 1:
        return feature, "The subdomain contains hyphens, which can make a fake address look official."
    if feature == "subdomain_token_count" and v >= 3:
        return (
            feature,
            "The subdomain is built from several words, which can push the real domain out of view.",
        )
    if feature == "path_digit_ratio" and v >= 0.2:
        return (
            feature,
            "Digits make up a large share of the path after the domain, which is common on generated pages.",
        )
    if feature == "path_token_count" and v >= 5:
        return (
            feature,
            f"The part after the domain contains {v:.0f} separate words, which can hide where the link really leads.",
        )
    if feature == "path_longest_token" and v >= 20:
        return (
            feature,
            f"The path or query contains a very long word ({v:.0f} characters), which can hide a redirect or token.",
        )
    if feature == "path_hyphens" and v >= 3:
        return feature, f"The path contains {v:.0f} hyphens, often used to build long fake login addresses."
    if feature == "path_underscores" and v >= 2:
        return (
            feature,
            "The path contains several underscores, a pattern more common on generated or copied pages.",
        )
    if feature == "path_dot_count" and v >= 2:
        return (
            feature,
            "The final part of the path contains several dots, which can disguise the file type or destination.",
        )
    if feature == "path_is_page_extension" and v >= 1:
        ext = p.path.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower()
        return feature, f"The link ends in a .{ext} page, a common format for copied login pages."
    if feature == "path_suspicious_tokens" and v >= 1:
        return (
            feature,
            "The path or query contains words often used on fake login and account-recovery pages.",
        )
    if feature == "host_suspicious_tokens" and v >= 1:
        return (
            feature,
            "The domain name contains words often used in phishing, such as 'secure', 'login' or 'verify'.",
        )
    if feature == "query_digit_ratio" and v >= 0.2:
        return (
            feature,
            "The query string is mostly digits, which is common in generated tracking or redirect links.",
        )
    if feature == "query_has_redirect" and v >= 1:
        return (
            feature,
            "The query string looks like a redirect, so the link on screen may not show the real destination.",
        )
    if feature == "query_longest_value" and v >= 60:
        return feature, "The query string contains a very long value, which can hide the real destination."
    if feature == "query_token_count" and v >= 6:
        return (
            feature,
            "The query string contains many separate words, making the real destination harder to read.",
        )
    if feature == "tld_length" and v >= 7:
        return feature, "The top-level domain is unusually long, which can make an address look unfamiliar."
    return None


def _first_brand_in_host(features: FeatureSet) -> str:
    """Recover the first brand token present in the hostname for display."""

    from .features import BRANDS, _tokens

    p = features.parsed
    host_for_tokens = p.hostname
    if p.registered_domain and host_for_tokens.endswith(p.registered_domain):
        host_for_tokens = host_for_tokens[: -len(p.registered_domain)].rstrip(".")
    tokens = _tokens(f"{host_for_tokens} {p.sld}")
    for brand in BRANDS:
        if brand in tokens:
            return brand
    return ""
