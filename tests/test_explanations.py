from __future__ import annotations

from fastapi.testclient import TestClient

from phishguard.explain import allowlist_reason, blocklist_context_reason, blocklist_reason, generate_reasons
from phishguard.features import extract_url
from phishguard.ml import load_artifact


def test_list_reasons_are_plain_english() -> None:
    allow = allowlist_reason("supplier.example")
    assert allow.code == "allowlist"
    assert "supplier.example" in allow.text
    assert "allow list" in allow.text.lower()
    block = blocklist_reason("known-phish.example")
    assert block.code == "blocklist"
    assert "known-phish.example" in block.text
    assert "block list" in block.text.lower()
    context = blocklist_context_reason("known-phish.example", "Confirmed campaign")
    assert context.code == "blocklist_context"
    assert "Confirmed campaign" in context.text
    assert context.text.endswith(".")


def test_safe_model_verdict_gets_one_reassuring_reason() -> None:
    features = extract_url("https://www.example.com/")
    reasons = generate_reasons(features, {"url_length": 0.2}, "safe")
    assert len(reasons) == 1
    assert reasons[0].code == "no_strong_signal"
    assert reasons[0].text.endswith(".")


def test_rule_fallback_always_gives_two_reasons_for_risky_verdict() -> None:
    features = extract_url("http://192.168.1.10/login")
    reasons = generate_reasons(features, {}, "phishing")
    assert len(reasons) >= 2
    assert all(reason.text.strip().endswith(".") for reason in reasons)
    joined = " ".join(reason.text for reason in reasons).lower()
    assert "ip address" in joined or "login" in joined or "http" in joined


def test_positive_contributors_appear_first() -> None:
    features = extract_url("http://paypal-secure-login.example/verify/account")
    contributions = dict.fromkeys(
        [
            "url_length",
            "has_ip_host",
            "suspicious_token_count",
            "brand_token_in_host",
            "tld_risk",
        ],
        0.0,
    )
    contributions["suspicious_token_count"] = 0.31
    contributions["brand_token_in_host"] = 0.22
    reasons = generate_reasons(features, contributions, "phishing")
    assert len(reasons) >= 2
    assert reasons[0].code == "suspicious_token_count"
    assert reasons[0].contribution == 0.31
    assert reasons[1].code == "brand_token_in_host"
    assert "paypal" in reasons[1].text.lower()


def test_high_contribution_without_specific_template_still_gets_evidence() -> None:
    features = extract_url("https://www.amazon.com/s?k=usb+cable")
    reasons = generate_reasons(features, {"path_entropy": 0.7}, "phishing")
    assert any(reason.code == "model_path_entropy" for reason in reasons)
    generic = next(reason for reason in reasons if reason.code == "model_path_entropy")
    assert generic.contribution == 0.7
    assert "entropy" not in generic.text.lower()
    assert generic.text.endswith(".")


def test_brand_distance_reason_requires_a_close_spelling() -> None:
    for url in ("http://bit.ly/abc", "http://t.co/abc"):
        features = extract_url(url)
        reasons = generate_reasons(features, {"brand_distance": 0.2}, "suspicious")
        assert all("which it does not belong to" not in reason.text for reason in reasons)


def test_brand_lookalike_reason_names_the_imitated_brand() -> None:
    features = extract_url("https://faceb00k.com/login")
    reasons = generate_reasons(features, {"brand_lookalike": 0.5}, "phishing")
    assert reasons[0].code == "brand_lookalike"
    assert "facebook" in reasons[0].text.lower()


def test_duplicate_token_reasons_are_not_repeated() -> None:
    features = extract_url("http://paypal-secure-login.example/verify/account")
    reasons = generate_reasons(
        features,
        {"suspicious_token_count": 0.4, "has_suspicious_token": 0.3, "path_suspicious_tokens": 0.2},
        "phishing",
    )
    assert len({reason.text for reason in reasons}) == len(reasons)


def test_local_contributions_from_bundled_model(client: TestClient) -> None:
    service = client.app.state.service
    model = service.model
    risky = extract_url("http://paypal-secure-login.example/verify/account")
    probability, verdict, action, contributions = model.predict_features(risky)
    assert verdict in {"suspicious", "phishing"}
    assert action in {"warn", "block"}
    assert set(contributions) == set(model.feature_names)
    assert any(value > 0 for value in contributions.values())
    assert probability > 0.5

    # A URL with only the benign reference values scores far lower on the same
    # feature profile, so the perturbed probability must move when features match it.
    import numpy as np

    reference = np.asarray(model.reference_benign, dtype=np.float64)
    numeric = model.predict_proba_matrix(np.tile(reference, (1, 1)))[0]
    assert numeric != probability
    assert len(model.reference_benign) == len(model.feature_names)

    reasons = generate_reasons(risky, contributions, verdict)
    assert len(reasons) >= 2
    assert len({reason.code for reason in reasons}) == len(reasons)
    for reason in reasons:
        assert reason.text and reason.text[0].isupper()
        assert reason.text.endswith(".")


def test_list_artifact_loads_and_explains(client: TestClient, settings) -> None:
    loaded = load_artifact(
        settings.model_dir / "phishguard-v1.joblib",
        expected_version="v1",
        settings=settings,
    )
    assert loaded.summary()["version"] == "v1"
    features = extract_url("http://192.168.1.10/login")
    probability, verdict, _, contributions = loaded.predict_features(features)
    assert 0.0 <= probability <= 1.0
    assert verdict in {"suspicious", "phishing"}
    reasons = generate_reasons(features, contributions, verdict)
    assert len(reasons) >= 2

    checked = client.post(
        "/api/v1/check",
        headers={"X-API-Key": "test_extension_key"},
        json={"url": "http://192.168.1.10/login"},
    ).json()
    assert checked["verdict"] in {"suspicious", "phishing"}
    assert any(reason["code"] == "has_ip_host" for reason in checked["reasons"])
