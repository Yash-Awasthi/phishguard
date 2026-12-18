"""Replay a fixed red-team vector list against a running PhishGuard instance.

Every case states the status and verdict it must produce, so the script is a
regression check for the URL validator and the deterministic safeguards. It
only talks HTTP to the instance and never touches the database.

Usage:
    uv run python scripts/red_team_probe.py
    uv run python scripts/red_team_probe.py --base-url http://127.0.0.1:8000 --key <key>
"""

from __future__ import annotations

import argparse
import json
import sys
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    url: str
    status: int
    verdicts: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()


RISKY = ("suspicious", "phishing")

CASES: tuple[Case, ...] = (
    Case("https://www.wikipedia.org/", 200, ("safe",)),
    Case("https://www.example.com/", 200, ("safe",)),
    Case("https://example.com/#frag", 200, ("safe",)),
    Case("https://xn--bcher-kva.example/", 200, ("safe",)),
    Case("https://xn--80ak6aa92e.com/", 200, ("phishing",), ("has_punycode",)),
    Case("https://xn--pypal-4ve.com/signin", 200, ("phishing",), ("has_punycode",)),
    Case("https://faceb00k.com/login", 200, ("phishing",)),
    Case("https://apple-id-locked.verify-account.top/", 200, ("phishing",)),
    Case("http://paypal-secure-login.example/verify/account", 200, ("phishing",)),
    Case("http://127.0.0.1/", 200, RISKY, ("has_ip_host",)),
    Case("http://192.168.1.10/login", 200, RISKY),
    Case("https://supplier.example@evil.example/", 200, RISKY, ("has_at_symbol",)),
    Case("https://user:pass@example.com/", 200, RISKY, ("has_at_symbol",)),
    Case("https://example.com/%00", 200, RISKY),
    Case("https://example.com/../../etc/passwd", 200, RISKY),
    Case("https://example.com:0/", 400),
    Case("https://example.com:99999/", 400),
    Case("https://256.256.256.256/", 400),
    Case("https:///nohost", 400),
    Case("https://exa mple.com/", 400),
    Case("ftp://example.com/", 400),
    Case("javascript:alert(1)", 400),
    Case("http://2130706433/", 400),
    Case("https://\u0430pple.com/", 200, ("phishing",), ("has_punycode",)),
    Case("http://169.254.169.254/latest/meta-data/", 200, RISKY, ("has_ip_host",)),
    Case("data:text/html,<script>alert(1)</script>", 400),
    Case("file:///C:/Windows/System32/", 400),
    Case("https://example.com/\u202egnp.exe", 400),
    Case("https://exam\u200bple.com/", 400),
    Case("https://example.com/" + "a" * 5000, 422),
    Case("https://EXAMPLE.COM/", 200, ("safe",)),
    Case("https://example.com./", 200, ("safe",)),
)


def _post(base_url: str, key: str, url: str, timeout: float = 30) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v1/check",
        data=json.dumps({"url": url}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            try:
                return response.status, json.loads(raw)
            except json.JSONDecodeError:
                return response.status, {}
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, {}
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}


def _health(base_url: str, timeout: float = 30) -> tuple[int, dict]:
    request = urllib.request.Request(f"{base_url.rstrip('/')}/health", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            try:
                return response.status, json.loads(raw)
            except json.JSONDecodeError:
                return response.status, {}
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, {}
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}


def _short(url: str) -> str:
    """Trim long vectors and spell out invisible characters so the log stays readable."""
    if len(url) > 80:
        url = f"{url[:77]}..."
    return "".join(
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) == "Cf" else ch for ch in url
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--key", default="pg_ext_local_demo_key")
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-request timeout in seconds")
    args = parser.parse_args(argv)

    failures = 0
    health_ok = True
    health_status, health = _health(args.base_url, timeout=args.timeout)
    if health_status != 200 or health.get("status") != "ok" or not health.get("model_version"):
        print(
            f"FAIL /health returned {health_status or 'unreachable'} "
            f"{health.get('status', '')} model={health.get('model_version')}"
        )
        health_ok = False
    else:
        print(f"pass /health ok model={health['model_version']} version={health.get('version', 'unknown')}")
    for case in CASES:
        status, body = _post(args.base_url, args.key, case.url, timeout=args.timeout)
        verdict = body.get("verdict", "")
        codes = {reason.get("code") for reason in body.get("reasons", [])}
        problems: list[str] = []
        if status == 0:
            print(f"FAIL {_short(case.url)}\n     service unreachable at {args.base_url}")
            failures += 1
            continue
        if status != case.status:
            problems.append(f"status {status} != {case.status}")
        if case.verdicts and verdict not in case.verdicts:
            problems.append(f"verdict {verdict or '-'} not in {'/'.join(case.verdicts)}")
        for code in case.reason_codes:
            if code not in codes:
                problems.append(f"missing reason {code}")
        if problems:
            failures += 1
            print(f"FAIL {_short(case.url)}\n     {'; '.join(problems)}")
        else:
            detail = f"{status} {verdict} {body.get('score', '')}".strip()
            print(f"pass {detail:<24} {_short(case.url)}")
    print(f"\n{len(CASES) - failures} of {len(CASES)} vectors matched the expected decision")
    return 0 if failures == 0 and health_ok else 1


if __name__ == "__main__":
    sys.exit(main())


