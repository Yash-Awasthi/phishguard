from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from phishguard.app import create_app
from phishguard.cache import TTLCache
from phishguard.ml import register_model_version
from tests.conftest import EXTENSION_KEY, build_settings, copy_model_as

SUSPICIOUS_URL = "http://paypal-secure-login.example/verify/account"
SAFE_URL = "https://www.example.com/"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_ttl_cache_hits_expiry_and_lru_eviction() -> None:
    clock = FakeClock()
    cache = TTLCache(ttl_seconds=10, max_entries=2, clock=clock)
    assert cache.get("a") is None
    cache.set("a", 1)
    cache.set("b", 2)
    assert cache.get("a") == 1
    cache.set("c", 3)  # evicts the least recently used entry, which is "b"
    assert cache.get("b") is None
    assert cache.get("a") == 1 and cache.get("c") == 3
    clock.now += 11
    assert cache.get("a") is None
    stats = cache.stats()
    assert stats["hits"] == 3
    assert stats["evictions"] == 1
    assert stats["expirations"] == 1
    assert stats["misses"] == 3


def test_ttl_cache_soak_stays_within_the_configured_size() -> None:
    clock = FakeClock()
    cache = TTLCache(ttl_seconds=60, max_entries=50, clock=clock)
    for index in range(5_000):
        cache.set(f"https://site{index}.example/", index)
        if index % 7 == 0:
            clock.now += 0.01
        assert cache.stats()["size"] <= 50
    stats = cache.stats()
    assert stats["size"] == 50
    assert stats["sets"] == 5_000
    assert stats["evictions"] == 4_950
    # The newest keys survived the churn.
    assert cache.get("https://site4999.example/") == 4999
    assert cache.get("https://site0.example/") is None


def test_many_distinct_checks_keep_the_cache_bounded(tmp_path: Path) -> None:
    settings = build_settings(tmp_path / "soak", cache_max_entries=25)
    with TestClient(create_app(settings)) as client:
        for index in range(60):
            response = client.post(
                "/api/v1/check",
                headers={"X-API-Key": EXTENSION_KEY},
                json={"url": f"https://soak{index}.example/page"},
            )
            assert response.status_code == 200, index
            assert response.headers["x-cache"] == "MISS"
            assert client.app.state.service.cache.stats()["size"] <= 25

        stats = client.app.state.service.cache.stats()
        assert stats["size"] == 25
        assert stats["evictions"] == 35

        repeat = client.post(
            "/api/v1/check",
            headers={"X-API-Key": EXTENSION_KEY},
            json={"url": "https://soak59.example/page"},
        )
        assert repeat.headers["x-cache"] == "HIT"


def test_disabled_cache_never_stores() -> None:
    cache = TTLCache(ttl_seconds=0, max_entries=5)
    cache.set("a", 1)
    assert cache.get("a") is None
    assert cache.stats()["sets"] == 0


def test_check_uses_cache_and_stores_history_per_request(
    client: TestClient, ext_headers, admin_headers
) -> None:
    first = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert first.status_code == 200
    assert first.headers["x-cache"] == "MISS"
    first_body = first.json()
    assert first_body["cached"] is False

    second = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL + "#section"})
    assert second.status_code == 200
    assert second.headers["x-cache"] == "HIT"
    second_body = second.json()
    assert second_body["cached"] is True
    assert second_body["verdict"] == first_body["verdict"]
    assert second_body["score"] == first_body["score"]
    assert second_body["reasons"] == first_body["reasons"]
    assert second_body["verdict_id"] != first_body["verdict_id"]
    assert second_body["normalized_url"] == first_body["normalized_url"]

    third = client.post("/api/v1/check", headers=ext_headers, json={"url": SAFE_URL})
    assert third.headers["x-cache"] == "MISS"
    assert third.json()["cached"] is False

    history = client.get("/api/v1/admin/verdicts", headers=admin_headers).json()
    assert history["total"] == 3
    assert sum(1 for item in history["items"] if item["cached"]) == 1


def test_list_changes_override_a_cached_model_verdict(client: TestClient, ext_headers, admin_headers) -> None:
    first = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert first.json()["source"] == "model" and first.headers["x-cache"] == "MISS"

    # A cached model result exists, but the allow list is checked first.
    added = client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "allow", "domain": "paypal-secure-login.example", "note": "Test override"},
    )
    assert added.status_code == 201
    allowed = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert allowed.status_code == 200
    assert allowed.headers["x-cache"] == "BYPASS"
    body = allowed.json()
    assert body["verdict"] == "safe" and body["action"] == "allow"
    assert body["source"] == "allowlist"
    assert body["cached"] is False
    assert length_checks(client, admin_headers) == 2

    # Removing the allow entry makes the old cached model decision apply again on a HIT.
    entry_id = added.json()["id"]
    client.delete(f"/api/v1/admin/lists/{entry_id}", headers=admin_headers)
    restored = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert restored.headers["x-cache"] == "HIT"
    assert restored.json()["source"] == "model"
    assert restored.json()["verdict"] == "phishing"

    # A newly added block entry wins over the cached model safe result.
    safe_first = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://block-me.example/hello"}
    )
    assert safe_first.headers["x-cache"] in {"MISS", "HIT"}
    client.post(
        "/api/v1/admin/lists",
        headers=admin_headers,
        json={"kind": "block", "domain": "block-me.example", "note": "Test block"},
    )
    blocked = client.post(
        "/api/v1/check", headers=ext_headers, json={"url": "https://block-me.example/hello"}
    )
    assert blocked.headers["x-cache"] == "BYPASS"
    assert blocked.json()["verdict"] == "phishing"
    assert blocked.json()["source"] == "blocklist"


def length_checks(client: TestClient, admin_headers) -> int:
    return client.get("/api/v1/admin/verdicts", headers=admin_headers).json()["total"]


def test_model_activation_clears_cache_and_switches_version(
    client: TestClient, settings, ext_headers, admin_headers
) -> None:
    version = "v2-test"
    copy_model_as(settings, version)
    with client.app.state.db.session() as session:
        register_model_version(
            session,
            settings,
            version=version,
            artifact_path=settings.model_dir / "candidates" / f"{version}.joblib",
            metadata={
                "version": version,
                "threshold_suspicious": 0.14,
                "threshold_phishing": 0.64,
                "metrics": {},
            },
            status="candidate",
            notes="test candidate",
            created_by="test",
        )

    first = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert first.headers["x-cache"] == "MISS"
    assert first.json()["model_version"] == "v1"
    second = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert second.headers["x-cache"] == "HIT"

    models_before = client.get("/api/v1/admin/models", headers=admin_headers).json()
    assert models_before["active"]["version"] == "v1"
    assert models_before["cache"]["hits"] >= 1

    activated = client.post(f"/api/v1/admin/models/{version}/activate", headers=admin_headers)
    assert activated.status_code == 200
    assert activated.json()["version"] == version
    assert activated.json()["active"] is True

    after = client.post("/api/v1/check", headers=ext_headers, json={"url": SUSPICIOUS_URL})
    assert after.headers["x-cache"] == "MISS"
    assert after.json()["model_version"] == version
    assert after.json()["cached"] is False

    health = client.get("/health").json()
    assert health["status"] == "ok"
    assert health["model_version"] == version

    models_after = client.get("/api/v1/admin/models", headers=admin_headers).json()
    assert models_after["active"]["version"] == version
    statuses = {item["version"]: item["status"] for item in models_after["versions"]}
    assert statuses["v1"] == "archived"
    assert statuses[version] == "active"
    assert models_after["cache"]["size"] == 1


def test_archived_model_can_be_reactivated(client: TestClient, settings, ext_headers, admin_headers) -> None:
    version = "v2-rollback"
    copy_model_as(settings, version)
    with client.app.state.db.session() as session:
        register_model_version(
            session,
            settings,
            version=version,
            artifact_path=settings.model_dir / "candidates" / f"{version}.joblib",
            metadata={
                "version": version,
                "threshold_suspicious": 0.2,
                "threshold_phishing": 0.6,
                "metrics": {},
            },
            status="candidate",
            notes="test candidate",
            created_by="test",
        )

    assert client.post(f"/api/v1/admin/models/{version}/activate", headers=admin_headers).status_code == 200
    rolled_back = client.post("/api/v1/admin/models/v1/activate", headers=admin_headers)
    assert rolled_back.status_code == 200
    assert rolled_back.json()["version"] == "v1"
    assert rolled_back.json()["active"] is True

    models = client.get("/api/v1/admin/models", headers=admin_headers).json()
    assert models["active"]["version"] == "v1"
    statuses = {item["version"]: item["status"] for item in models["versions"]}
    assert statuses["v1"] == "active"
    assert statuses[version] == "archived"
    checked = client.post("/api/v1/check", headers=ext_headers, json={"url": "https://github.com/login"})
    assert checked.json()["model_version"] == "v1"
