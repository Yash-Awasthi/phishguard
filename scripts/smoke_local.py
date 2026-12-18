"""Boot the app in-process, seed demo data and run one end-to-end check.

Uses the same temporary database and settings helper as the test suite, so it
never touches the real data/ database or models/ directory.

Usage:
    uv run python scripts/smoke_local.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from phishguard.app import create_app  # noqa: E402
from phishguard.seed import seed_demo_data  # noqa: E402
from tests.conftest import EXTENSION_KEY, build_settings  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="phishguard-smoke-") as tmp:
        settings = build_settings(Path(tmp) / "smoke")
        try:
            seed = seed_demo_data(settings)
        except FileNotFoundError as exc:
            print(f"error: {exc}")
            return 1
        print(f"seed: verdicts={seed['total_verdicts']} lists={seed['lists_added']} reports={seed['reports_created']}")
        if seed["total_verdicts"] != 9 or seed["reports_created"] != 3:
            print("error: unexpected seed counts")
            return 1

        with TestClient(create_app(settings)) as client:
            health = client.get("/health")
            if health.status_code != 200 or health.json().get("status") != "ok":
                print(f"error: health returned {health.status_code} {health.text}")
                return 1
            print(f"health: ok model={health.json()['model_version']} version={health.json()['version']}")

            check = client.post(
                "/api/v1/check",
                headers={"X-API-Key": EXTENSION_KEY},
                json={"url": "http://paypal-secure-login.example/verify/account"},
            )
            if check.status_code != 200:
                print(f"error: check returned {check.status_code} {check.text}")
                return 1
            body = check.json()
            print(
                f"check: verdict={body['verdict']} action={body['action']} score={body['score']:.3f} "
                f"reasons={len(body['reasons'])}"
            )
            if body["verdict"] != "phishing" or len(body["reasons"]) < 2:
                print("error: unexpected check result")
                return 1

            allow = client.post(
                "/api/v1/admin/lists",
                headers={"X-API-Key": "smoke_admin_not_configured"},
                json={"kind": "allow", "domain": "supplier.example"},
            )
            if allow.status_code != 401:
                print(f"error: admin list add should require the admin key, got {allow.status_code}")
                return 1

            login_page = client.get("/admin/login")
            if login_page.status_code != 200 or "Admin console" not in login_page.text:
                print("error: admin login page did not render")
                return 1
            print("console: login page rendered")

    print("smoke test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
