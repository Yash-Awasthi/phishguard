"""Every vector from scripts/red_team_probe.py replayed through the test client."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.conftest import EXTENSION_KEY


def _load_probe_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "red_team_probe.py"
    spec = importlib.util.spec_from_file_location("red_team_probe", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PROBE = _load_probe_module()
CASES = PROBE.CASES


def test_probe_reports_an_unhealthy_service(monkeypatch, capsys) -> None:
    monkeypatch.setattr(PROBE, "_health", lambda *_args, **_kwargs: (503, {"status": "degraded", "model_version": None}))
    monkeypatch.setattr(PROBE, "_post", lambda *_args, **_kwargs: (200, {"verdict": "safe", "reasons": []}))
    assert PROBE.main(["--base-url", "http://test"]) == 1
    output = capsys.readouterr().out
    assert "FAIL /health returned 503 degraded" in output


def test_probe_passes_when_health_and_vectors_match(monkeypatch) -> None:
    responses = {
        case.url: (case.status, {"verdict": case.verdicts[0] if case.verdicts else "safe", "reasons": [{"code": code} for code in case.reason_codes]})
        for case in CASES
    }
    monkeypatch.setattr(PROBE, "_health", lambda *_args, **_kwargs: (200, {"status": "ok", "model_version": "v1"}))
    monkeypatch.setattr(PROBE, "_post", lambda _base, _key, url, *_args, **_kwargs: responses[url])
    assert PROBE.main(["--base-url", "http://test"]) == 0


def test_probe_forwards_timeout_flag(monkeypatch) -> None:
    seen = {}

    def fake_health(_base, timeout=30):
        seen["health"] = timeout
        return 200, {"status": "ok", "model_version": "v1"}

    def fake_post(_base, _key, url, timeout=30):
        seen["post"] = timeout
        for case in CASES:
            if case.url == url:
                return case.status, {
                    "verdict": case.verdicts[0] if case.verdicts else "safe",
                    "reasons": [{"code": code} for code in case.reason_codes],
                }
        return 200, {}

    monkeypatch.setattr(PROBE, "_health", fake_health)
    monkeypatch.setattr(PROBE, "_post", fake_post)
    assert PROBE.main(["--base-url", "http://test", "--timeout", "4.5"]) == 0
    assert seen == {"health": 4.5, "post": 4.5}


@pytest.mark.parametrize("case", CASES, ids=[case.url[:60] for case in CASES])
def test_red_team_vector_matches_expected_decision(case, client: TestClient) -> None:
    response = client.post(
        "/api/v1/check",
        headers={"X-API-Key": EXTENSION_KEY},
        json={"url": case.url},
    )
    assert response.status_code == case.status
    if case.status != 200:
        return
    body = response.json()
    if case.verdicts:
        assert body["verdict"] in case.verdicts
    codes = {reason["code"] for reason in body.get("reasons", [])}
    for code in case.reason_codes:
        assert code in codes
