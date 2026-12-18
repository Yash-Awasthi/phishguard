"""Process-local Prometheus histogram for request latency.

The exposition is assembled here rather than in the route so the middleware
only pays one lock acquisition per request. Buckets are cumulative on render,
which is what Prometheus expects.
"""

from __future__ import annotations

import threading
import time
from typing import Any

LATENCY_BUCKETS: tuple[float, ...] = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)

_GROUPS = ("api", "admin", "health", "metrics", "static", "other")


def route_group(path: str) -> str:
    if path.startswith("/api/"):
        return "api"
    if path.startswith("/admin"):
        return "admin"
    if path == "/health":
        return "health"
    if path == "/metrics":
        return "metrics"
    if path.startswith("/static/"):
        return "static"
    return "other"


class RequestMetrics:
    """Counters and one latency histogram, scoped to a single app instance."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, list[int]] = {group: [0] * len(LATENCY_BUCKETS) for group in _GROUPS}
        self._counts: dict[str, int] = {group: 0 for group in _GROUPS}
        self._sums: dict[str, float] = {group: 0.0 for group in _GROUPS}
        self.started_at = time.monotonic()

    def observe(self, path: str, seconds: float) -> None:
        group = route_group(path)
        with self._lock:
            self._counts[group] += 1
            self._sums[group] += seconds
            for index, bound in enumerate(LATENCY_BUCKETS):
                if seconds <= bound:
                    self._buckets[group][index] += 1

    def render(self) -> list[str]:
        with self._lock:
            counts = dict(self._counts)
            sums = dict(self._sums)
            buckets = {group: list(values) for group, values in self._buckets.items()}
        lines = [
            "# HELP phishguard_request_duration_seconds HTTP request duration",
            "# TYPE phishguard_request_duration_seconds histogram",
        ]
        for group in _GROUPS:
            running = 0
            for index, bound in enumerate(LATENCY_BUCKETS):
                running += buckets[group][index]
                lines.append(
                    f'phishguard_request_duration_seconds_bucket{{route="{group}",le="{bound}"}} {running}'
                )
            lines.append(
                f'phishguard_request_duration_seconds_bucket{{route="{group}",le="+Inf"}} {counts[group]}'
            )
            lines.append(f'phishguard_request_duration_seconds_sum{{route="{group}"}} {sums[group]:.6f}')
            lines.append(f'phishguard_request_duration_seconds_count{{route="{group}"}} {counts[group]}')
        return lines


def render_counter(
    name: str, help_text: str, samples: list[tuple[dict[str, Any], int | float]]
) -> list[str]:
    """Render a labelled counter block from (labels, value) samples."""

    lines = [f"# HELP {name} {help_text}", f"# TYPE {name} counter"]
    for labels, value in samples:
        label_text = ",".join(f'{key}="{val}"' for key, val in labels.items())
        lines.append(f"{name}{{{label_text}}} {value}")
    return lines
