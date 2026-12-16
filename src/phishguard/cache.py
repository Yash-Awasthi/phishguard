"""Thread-safe in-memory TTL cache for model decisions."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    evictions: int = 0
    expirations: int = 0
    sets: int = 0
    clears: int = 0
    size: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "expirations": self.expirations,
            "sets": self.sets,
            "clears": self.clears,
            "size": self.size,
        }


class TTLCache:
    """Small LRU + TTL cache. A TTL of zero disables storing and returning entries."""

    def __init__(
        self, ttl_seconds: int = 300, max_entries: int = 5000, clock: Callable[[], float] | None = None
    ) -> None:
        self.ttl_seconds = int(ttl_seconds)
        self.max_entries = max(1, int(max_entries))
        self._clock = clock or time.monotonic
        self._data: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        self._expirations = 0
        self._sets = 0
        self._clears = 0

    @property
    def enabled(self) -> bool:
        return self.ttl_seconds > 0

    def get(self, key: str) -> Any | None:
        if not self.enabled:
            with self._lock:
                self._misses += 1
            return None
        with self._lock:
            item = self._data.get(key)
            if item is None:
                self._misses += 1
                return None
            expires_at, value = item
            if expires_at <= self._clock():
                del self._data[key]
                self._expirations += 1
                self._misses += 1
                return None
            self._data.move_to_end(key)
            self._hits += 1
            return value

    def set(self, key: str, value: Any) -> None:
        if not self.enabled:
            return
        with self._lock:
            now = self._clock()
            if key in self._data:
                del self._data[key]
            while len(self._data) >= self.max_entries:
                self._data.popitem(last=False)
                self._evictions += 1
            self._data[key] = (now + self.ttl_seconds, value)
            self._sets += 1

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._clears += 1

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "ttl_seconds": self.ttl_seconds,
                "max_entries": self.max_entries,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "expirations": self._expirations,
                "sets": self._sets,
                "clears": self._clears,
                "size": len(self._data),
            }
