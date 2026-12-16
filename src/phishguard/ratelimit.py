"""In-memory sliding-window rate limiter for API keys and admin login."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: float
    retry_after_seconds: float


class SlidingWindowLimiter:
    """Per-key sliding-window limiter. State is process-local by design."""

    def __init__(self, clock: Callable[[], float] | None = None, max_keys: int = 20_000) -> None:
        self._clock = clock or time.monotonic
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._max_keys = max(100, int(max_keys))
        self._rejections = 0

    @property
    def rejections(self) -> int:
        with self._lock:
            return self._rejections

    def check(self, key: str, limit: int, window_seconds: int, cost: int = 1) -> RateLimitResult:
        cost = max(1, int(cost))
        limit = max(1, int(limit))
        window = max(1, int(window_seconds))
        now = self._clock()
        cutoff = now - window
        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                self._maybe_cleanup(cutoff)
                if len(self._events) >= self._max_keys:
                    stale = [k for k, b in self._events.items() if not b or b[-1] <= cutoff]
                    for k in stale:
                        del self._events[k]
                if len(self._events) >= self._max_keys:
                    oldest_key = min(
                        self._events, key=lambda k: self._events[k][-1] if self._events[k] else -1.0
                    )
                    del self._events[oldest_key]
                bucket = deque()
                self._events[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) + cost > limit:
                oldest = bucket[0] if bucket else now
                retry_after = max(0.0, window - (now - oldest))
                self._rejections += 1
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=max(0, limit - len(bucket)),
                    reset_after_seconds=retry_after,
                    retry_after_seconds=retry_after,
                )
            bucket.extend([now] * cost)
            oldest = bucket[0]
            reset_after = max(0.0, window - (now - oldest)) if bucket else float(window)
            remaining = max(0, limit - len(bucket))
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=remaining,
                reset_after_seconds=reset_after,
                retry_after_seconds=0.0,
            )

    def refund(self, key: str, cost: int = 1) -> None:
        """Return recently charged units to a key after a later check fails."""

        units = max(1, int(cost))
        with self._lock:
            bucket = self._events.get(key)
            if not bucket:
                return
            for _ in range(units):
                if bucket:
                    bucket.pop()

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)

    def _maybe_cleanup(self, cutoff: float) -> None:
        if len(self._events) < 5000:
            return
        stale = [key for key, bucket in self._events.items() if not bucket or bucket[-1] <= cutoff]
        for key in stale:
            del self._events[key]


def rate_limit_headers(result: RateLimitResult) -> dict[str, str]:
    headers = {
        "X-RateLimit-Limit": str(result.limit),
        "X-RateLimit-Remaining": str(result.remaining),
        "X-RateLimit-Reset": str(max(1, int(result.reset_after_seconds + 0.999))),
    }
    if not result.allowed:
        headers["Retry-After"] = str(max(1, int(result.retry_after_seconds + 0.999)))
    return headers
