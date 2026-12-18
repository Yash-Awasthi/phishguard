"""Load test a running PhishGuard instance over HTTP.

Sends single-URL checks from a thread pool and prints latency percentiles,
status counts and cache hit counts. Point it at a local instance; it never
touches the database directly.

Usage:
    uv run python scripts/load_test.py
    uv run python scripts/load_test.py --requests 200 --concurrency 8
    uv run python scripts/load_test.py --bulk-size 50 --requests 20
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field


@dataclass
class Result:
    status: int
    duration: float
    cache: str = ""
    error: str = ""


@dataclass
class Summary:
    durations: list[float] = field(default_factory=list)
    statuses: Counter = field(default_factory=Counter)
    cache: Counter = field(default_factory=Counter)
    errors: Counter = field(default_factory=Counter)


def _check(base_url: str, key: str, body: dict, timeout: float, endpoint: str = "/api/v1/check") -> Result:
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{endpoint}",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read()
            cache = response.headers.get("X-Cache", "")
            if not cache and response.headers.get("X-Cache-Hits") is not None:
                cache = "HIT" if int(response.headers.get("X-Cache-Hits") or 0) > 0 else "MISS"
            return Result(
                status=response.status,
                duration=time.perf_counter() - started,
                cache=cache,
            )
    except urllib.error.HTTPError as exc:
        exc.read()
        return Result(status=exc.code, duration=time.perf_counter() - started)
    except Exception as exc:  # network errors and timeouts
        return Result(status=0, duration=time.perf_counter() - started, error=type(exc).__name__)


def _single(base_url: str, key: str, index: int, timeout: float) -> Result:
    return _check(base_url, key, {"url": f"https://loadtest.example/page-{index}"}, timeout)


def _bulk(base_url: str, key: str, index: int, size: int, timeout: float) -> Result:
    urls = [f"https://loadtest.example/bulk-{index}-{n}" for n in range(size)]
    return _check(base_url, key, {"urls": urls}, timeout, endpoint="/api/v1/check/bulk")


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(len(ordered) * fraction)) - 1))
    return ordered[index]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--key", default="pg_ext_local_demo_key")
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--bulk-size", type=int, default=0, help="Check this many URLs per request instead")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument(
        "--repeat-urls",
        action="store_true",
        help="Reuse a small URL set so cached verdicts can be measured",
    )
    args = parser.parse_args(argv)

    if args.requests < 1 or args.concurrency < 1:
        print("error: requests and concurrency must be positive")
        return 2
    if args.bulk_size < 0 or args.bulk_size > 50:
        print("error: bulk-size must be between 0 (single URL) and 50")
        return 2
    if args.timeout <= 0:
        print("error: timeout must be positive")
        return 2

    summary = Summary()

    def work(index: int) -> Result:
        if args.bulk_size:
            return _bulk(args.base_url, args.key, index, args.bulk_size, args.timeout)
        url_index = index % 25 if args.repeat_urls else index
        return _single(args.base_url, args.key, url_index, args.timeout)

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        for result in pool.map(work, range(args.requests)):
            summary.durations.append(result.duration)
            summary.statuses[result.status] += 1
            if result.cache:
                summary.cache[result.cache] += 1
            if result.error:
                summary.errors[result.error] += 1
    elapsed = time.perf_counter() - started

    p50 = _percentile(summary.durations, 0.50)
    p95 = _percentile(summary.durations, 0.95)
    p99 = _percentile(summary.durations, 0.99)
    slowest = max(summary.durations) if summary.durations else 0.0
    print(
        f"requests={args.requests} concurrency={args.concurrency} "
        f"bulk_size={args.bulk_size or 1} elapsed={elapsed:.2f}s "
        f"throughput={(args.requests / elapsed) if elapsed > 0 else 0.0:.1f}/s"
    )
    print(f"latency p50={p50 * 1000:.1f}ms p95={p95 * 1000:.1f}ms p99={p99 * 1000:.1f}ms max={slowest * 1000:.1f}ms")
    print(f"status={dict(sorted(summary.statuses.items()))} cache={dict(summary.cache)}")
    if summary.errors:
        print(f"errors={dict(summary.errors)}")
    if not summary.durations:
        print("error: no requests completed")
        return 1
    failures = sum(count for status, count in summary.statuses.items() if status != 200)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
