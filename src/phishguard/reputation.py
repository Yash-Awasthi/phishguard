"""Popular-domain reputation data used to avoid blocking everyday pages.

The bundled list is the Tranco top 10,000 domains. A block-level model score on a
path under one of these domains is common for legitimate login and account
pages, so the check service downgrades it to a warning unless a hard signal
(raw IP, punycode, brand lookalike, shortener) also fired.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

POPULAR_DOMAINS_PATH = Path(__file__).with_name("data") / "popular_domains.txt"


@lru_cache(maxsize=1)
def _load(path: str) -> frozenset[str]:
    file_path = Path(path)
    try:
        lines = file_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(line.strip().lower() for line in lines if line.strip())


def popular_domains(path: Path | None = None) -> frozenset[str]:
    """Return the bundled popular-domain set, loaded once per process."""

    return _load(str(path or POPULAR_DOMAINS_PATH))


def is_popular_domain(domain: str, path: Path | None = None) -> bool:
    return domain.strip().lower() in popular_domains(path)
