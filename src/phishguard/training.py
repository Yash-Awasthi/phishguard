"""Public data collection, dataset building and model training.

This module is used by the CLI and tests, never on the serving hot path.
"""

from __future__ import annotations

import concurrent.futures
import csv
import gzip
import hashlib
import io
import json
import random
import time
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx
import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from .features import FEATURE_NAMES, InvalidURLError, extract_url, normalize_url

SEED = 42
SNAPSHOT_COLUMNS = ("url", "label", "source")
MAX_DOWNLOAD_BYTES = 130 * 1024 * 1024
USER_AGENT = "PhishGuard/1.0 (training data fetch; contact: local deployment)"

SOURCE_INFO: dict[str, dict[str, str]] = {
    "openphish": {
        "name": "OpenPhish public feed",
        "url": "https://openphish.com/feed.txt",
        "license": "Public feed, free community edition; see openphish.com",
        "note": "Live phishing URLs, captured as a snapshot.",
    },
    "phishing_database": {
        "name": "Phishing.Database active links",
        "url": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
        "license": "Public repository; see repository license",
        "note": (
            "Active full phishing URLs with paths and query strings, aggregated from public feeds "
            "(PhishTank, OpenPhish, URLhaus and others); http/https only, bare domains excluded, sampled with a per-domain cap."
        ),
    },
    "tranco": {
        "name": "Tranco top sites list (root URLs)",
        "url": "https://tranco-list.eu/top-1m.csv.zip",
        "license": "Research ranking, freely available; see tranco-list.eu",
        "note": "Benign registrable domains from the top of the list; converted to root URLs with a deterministic scheme and www variant.",
    },
    "tranco_links": {
        "name": "Tranco top sites homepages (linked pages)",
        "url": "https://tranco-list.eu/top-1m.csv.zip",
        "license": "Research ranking, freely available; see tranco-list.eu",
        "note": (
            "Same-site links found on the homepages of top Tranco domains, fetched once with bounded time and response size. "
            "Gives the model realistic benign paths and query strings instead of root pages only."
        ),
    },
    "phreshphish": {
        "name": "PhreshPhish real-world phishing dataset",
        "url": "https://huggingface.co/datasets/phreshphish/phreshphish",
        "license": "CC BY 4.0 (Dalton et al., PhreshPhish, arXiv:2507.10854)",
        "note": (
            "Real-world URLs collected 2024-2025 with matching HTML. Save a URL-and-label export as "
            "data/raw/phreshphish_test.csv (columns url,label) to include it; the file is not fetched automatically "
            "because the full Parquet split includes 36 GB of HTML. Benign pages carry real paths and https, and "
            "phishing rows are page URLs rather than bare domains."
        ),
    },
    "phishtank": {
        "name": "PhishTank online valid",
        "url": "https://data.phishtank.com/data/online-valid.csv",
        "license": "Public feed requiring an application key",
        "note": "Optional; only fetched when PHISHTANK_APP_KEY is set. Anonymous access returned HTTP 403 at build time.",
    },
    "jpcert": {
        "name": "JPCERT/CC phishing URL list",
        "url": "https://github.com/JPCERTCC/phishurl-list",
        "license": "Public research dataset from JPCERT/CC; see the repository README",
        "note": (
            "Monthly CSV files of reported phishing URLs (date, URL, description), 2019 to present; "
            "full URLs only, bare domains excluded, sampled with a per-domain cap."
        ),
    },
    "phiusiil": {
        "name": "PhiUSIIL Phishing URL Dataset",
        "url": "https://raw.githubusercontent.com/elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL/main/PhiUSIIL_Phishing_URL_Dataset.csv",
        "license": "Public research dataset (Prasad & Chandra, Computers & Security 2023); see the GitHub repository",
        "note": (
            "Labelled URL set (134,850 legitimate and 100,945 phishing after cleaning). "
            "Phishing rows with a path or query are used; legitimate rows are root URLs only."
        ),
    },
}

RAW_FILES = {
    "openphish": "openphish_feed.txt",
    "phishing_database": "phishing_database_active.txt",
    "tranco": "tranco_top_1m.csv.zip",
    "phiusiil": "phiusiil.csv",
}

PHRESH_FILE = "phreshphish_test.csv"

JPCERT_DIR = "jpcert"
JPCERT_API = "https://api.github.com/repos/JPCERTCC/phishurl-list/contents"
JPCERT_YEARS = range(2019, 2027)

# Sampling targets keep the dataset diverse and bounded.
TARGET_PHISHING_DATABASE = 90000
TARGET_JPCERT = 50000
TARGET_PHIUSIIL = 30000
TARGET_TRANCO_LINKS = 12000
TARGET_TRANCO_ROOTS = 40000
TARGET_PHRESH_PHISHING = 50000
TARGET_PHRESH_BENIGN = 160000
MAX_PER_HOSTING_DOMAIN = 5
MAX_JPCERT_PER_DOMAIN = 5
MAX_PHIUSIIL_PER_DOMAIN = 5
MAX_PHRESH_PER_DOMAIN = 10

# Character n-gram model. It learns the shape of paths and query strings, which
# the numeric features describe only in aggregate.
TEXT_VECTORIZER_PARAMS: dict[str, Any] = {
    "analyzer": "char_wb",
    "ngram_range": (2, 5),
    "max_features": 200_000,
    "min_df": 3,
    "sublinear_tf": True,
    "lowercase": True,
}
TEXT_CLASSIFIER_ALPHA = 0.25

# Bounded homepage crawl settings for realistic benign paths.
TRANCO_LINKS_FILE = "tranco_links.json"
CRAWL_DOMAIN_LIMIT = 8000
CRAWL_WORKERS = 40
CRAWL_TIMEOUT_SECONDS = 5.0
CRAWL_MAX_BYTES = 180 * 1024
CRAWL_LINKS_PER_DOMAIN = 6
MAX_LINKS_PER_DOMAIN = 6
_NON_PAGE_SUFFIXES = (
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".pdf",
    ".xml",
    ".json",
    ".zip",
    ".mp4",
    ".mp3",
    ".webm",
)


@dataclass(frozen=True)
class TrainingResult:
    version: str
    metadata: dict[str, Any]
    artifact_path: Path
    metadata_path: Path


class DataFetchError(RuntimeError):
    """Raised when a public data source cannot be downloaded or parsed."""


def utc_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _deterministic_int(value: str) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:8], 16)


def _tranco_url(domain: str) -> str:
    # The feed gives registrable domains without a scheme or www prefix; use a
    # fixed synthetic form rather than a hash-invented mix that would become a
    # label-correlated feature.
    return f"https://{domain}/"


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------


def download_file(
    url: str, destination: Path, *, timeout: float = 90.0, max_bytes: int = MAX_DOWNLOAD_BYTES
) -> Path:
    """Download a URL to a file with size and time bounds. Overwrites atomically."""

    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(destination.suffix + ".part")
    total = 0
    try:
        with (
            httpx.Client(
                follow_redirects=True,
                timeout=httpx.Timeout(timeout, connect=20.0),
                headers={"User-Agent": USER_AGENT},
            ) as client,
            client.stream("GET", url) as response,
        ):
            response.raise_for_status()
            with tmp.open("wb") as handle:
                for chunk in response.iter_bytes(1024 * 256):
                    total += len(chunk)
                    if total > max_bytes:
                        raise DataFetchError(f"Download exceeded {max_bytes} bytes: {url}")
                    handle.write(chunk)
        tmp.replace(destination)
        return destination
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def fetch_public_feeds(
    raw_dir: Path,
    *,
    refresh: bool = False,
    max_age_hours: float = 24.0,
    phishtank_key: str | None = None,
    timeout: float = 90.0,
    progress: Any = None,
) -> dict[str, Path]:
    """Download public sources into raw_dir, reusing fresh cached files.

    Returns a mapping source key -> raw file path. Raises DataFetchError if any
    required source cannot be obtained.
    """

    raw_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    now = time.time()
    for key, filename in RAW_FILES.items():
        dest = raw_dir / filename
        fresh = dest.exists() and (now - dest.stat().st_mtime) < max_age_hours * 3600
        if fresh and not refresh:
            if progress:
                progress(f"using cached {key} ({dest.name})")
            paths[key] = dest
            continue
        if progress:
            progress(f"fetching {key} from {SOURCE_INFO[key]['url']}")
        try:
            download_file(SOURCE_INFO[key]["url"], dest, timeout=timeout)
        except Exception as exc:
            raise DataFetchError(f"Could not fetch {key}: {exc}") from exc
        paths[key] = dest

    links_dest = raw_dir / TRANCO_LINKS_FILE
    fresh_links = links_dest.exists() and (now - links_dest.stat().st_mtime) < max_age_hours * 3600
    if refresh or not fresh_links:
        if progress:
            progress("crawling Tranco homepages for benign linked pages (bounded, cached after first run)")
        try:
            count = crawl_tranco_links(paths["tranco"], links_dest, progress=progress)
            if progress:
                progress(f"benign homepage links collected: {count}")
        except Exception as exc:
            if links_dest.exists():
                if progress:
                    progress(f"warning: homepage link crawl failed ({exc}); reusing cached {links_dest.name}")
            else:
                raise DataFetchError(f"Could not collect benign homepage links: {exc}") from exc
    else:
        if progress:
            progress(f"using cached tranco_links ({links_dest.name})")

    if phishtank_key:
        url = f"https://data.phishtank.com/data/{phishtank_key}/online-valid.csv"
        dest = raw_dir / "phishtank_online_valid.csv"
        if refresh or not dest.exists() or (now - dest.stat().st_mtime) >= max_age_hours * 3600:
            if progress:
                progress("fetching phishtank with supplied application key")
            try:
                download_file(url, dest, timeout=timeout)
                paths["phishtank"] = dest
            except Exception as exc:
                if progress:
                    progress(f"warning: could not fetch phishtank: {exc}")
        else:
            paths["phishtank"] = dest
    try:
        jpcert_files = fetch_jpcert(raw_dir / JPCERT_DIR, refresh=refresh, max_age_hours=max_age_hours, timeout=timeout, progress=progress)
        if jpcert_files:
            paths["jpcert"] = raw_dir / JPCERT_DIR
    except DataFetchError as exc:
        if progress:
            progress(f"warning: could not fetch jpcert: {exc}")
    return paths


def fetch_jpcert(
    directory: Path,
    *,
    refresh: bool = False,
    max_age_hours: float = 24.0,
    timeout: float = 90.0,
    progress: Any = None,
) -> list[Path]:
    """Download all monthly JPCERT/CC phishing CSV files into directory."""

    directory.mkdir(parents=True, exist_ok=True)
    existing = [p for p in directory.glob("*.csv") if p.stat().st_size > 0]
    now = time.time()
    if existing and not refresh and (now - max(p.stat().st_mtime for p in existing)) < max_age_hours * 3600:
        if progress:
            progress(f"using cached jpcert ({len(existing)} files)")
        return existing
    downloaded: list[Path] = []
    with httpx.Client(timeout=httpx.Timeout(timeout, connect=20.0), follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        for year in JPCERT_YEARS:
            try:
                listing = client.get(f"{JPCERT_API}/{year}")
            except Exception:
                continue
            if listing.status_code != 200:
                continue
            try:
                items = listing.json()
            except ValueError:
                continue
            if not isinstance(items, list):
                continue
            for item in items:
                name = str(item.get("name", ""))
                if not name.endswith(".csv"):
                    continue
                target = directory / f"{year}-{name}"
                if target.exists() and target.stat().st_size > 0 and not refresh:
                    downloaded.append(target)
                    continue
                url = item.get("download_url")
                if not url:
                    continue
                try:
                    download_file(str(url), target, timeout=timeout)
                    downloaded.append(target)
                except Exception:
                    continue
    if progress:
        progress(f"jpcert files available: {len(downloaded)}")
    if not downloaded and not existing:
        raise DataFetchError("Could not download any JPCERT files")
    return downloaded or existing


class _AnchorCollector(HTMLParser):
    """Collect up to a fixed number of anchor hrefs from one HTML document."""

    def __init__(self, limit: int = 300) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self._limit = limit

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a" or len(self.hrefs) >= self._limit:
            return
        for key, value in attrs:
            if key == "href" and value:
                self.hrefs.append(value)
                break


def _tranco_domains(path: Path, limit: int) -> list[str]:
    """Return the first `limit` registrable domains from the Tranco zip, in rank order."""

    domains: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            names = [n for n in archive.namelist() if n.lower().endswith(".csv")]
            if not names:
                raise DataFetchError("Tranco zip does not contain a CSV file")
            with archive.open(names[0]) as raw:
                text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
                for record in csv.reader(text):
                    if len(record) < 2:
                        continue
                    domain = record[1].strip().lower().rstrip(".")
                    if not domain or "." not in domain or " " in domain:
                        continue
                    domains.append(domain)
                    if len(domains) >= limit:
                        break
    except zipfile.BadZipFile as exc:
        raise DataFetchError("Tranco download is not a valid zip file") from exc
    return domains


def _crawl_homepage_links(client: httpx.Client, domain: str) -> list[str]:
    """Fetch one homepage and return up to N same-site, non-root, page-like links."""

    try:
        with client.stream("GET", f"https://{domain}/", follow_redirects=True) as response:
            if response.status_code != 200:
                return []
            if "html" not in response.headers.get("content-type", "").lower():
                return []
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes(32768):
                chunks.append(chunk)
                total += len(chunk)
                if total >= CRAWL_MAX_BYTES:
                    break
            document = b"".join(chunks).decode("utf-8", errors="replace")
            base_url = str(response.url)
    except Exception:
        return []

    collector = _AnchorCollector()
    try:
        collector.feed(document)
    except Exception:
        return []

    candidates: list[str] = []
    local_seen: set[str] = set()
    for href in collector.hrefs:
        href = href.strip()
        if not href or href.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
            continue
        absolute = urljoin(base_url, href)
        if len(absolute) > 200 or not absolute.lower().startswith(("http://", "https://")):
            continue
        try:
            parsed = normalize_url(absolute)
        except InvalidURLError:
            continue
        if parsed.registered_domain != domain or parsed.path in ("", "/"):
            continue
        if len(parsed.query) > 120:
            continue
        if any(parsed.path.lower().endswith(suffix) for suffix in _NON_PAGE_SUFFIXES):
            continue
        normalized = parsed.normalized
        if normalized in local_seen:
            continue
        local_seen.add(normalized)
        candidates.append(normalized)

    rng = random.Random(_deterministic_int("links:" + domain))
    rng.shuffle(candidates)
    return candidates[:CRAWL_LINKS_PER_DOMAIN]


def crawl_tranco_links(
    tranco_path: Path,
    destination: Path,
    *,
    limit_domains: int = CRAWL_DOMAIN_LIMIT,
    target: int = TARGET_TRANCO_LINKS,
    workers: int = CRAWL_WORKERS,
    progress: Any = None,
) -> int:
    """Collect benign linked pages from top Tranco homepages and cache them as JSON.

    Domains are visited in rank order in batches so the crawl can stop as soon as
    enough links are collected. Only one request per domain is made, with a short
    timeout, a response size cap and no JavaScript execution.
    """

    domains = _tranco_domains(tranco_path, limit_domains)
    links: list[str] = []
    seen: set[str] = set()
    domains_with_links = 0
    checked = 0
    started = time.time()
    limits = httpx.Limits(max_connections=workers, max_keepalive_connections=workers)
    timeout = httpx.Timeout(CRAWL_TIMEOUT_SECONDS, connect=3.0)
    batch_size = 400
    with (
        httpx.Client(
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            limits=limits,
            follow_redirects=True,
            max_redirects=3,
        ) as client,
        concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool,
    ):
        for start in range(0, len(domains), batch_size):
            if len(links) >= target:
                break
            batch = domains[start : start + batch_size]
            fetch = lambda domain: _crawl_homepage_links(client, domain)  # noqa: E731
            for found in pool.map(fetch, batch):
                checked += 1
                if not found:
                    continue
                domains_with_links += 1
                for url in found:
                    if url in seen:
                        continue
                    seen.add(url)
                    links.append(url)
                    if len(links) >= target:
                        break
                if len(links) >= target:
                    break
            if progress:
                progress(
                    f"crawled {checked}/{len(domains)} Tranco homepages: "
                    f"{len(links)} benign links in {time.time() - started:.0f}s"
                )

    links = links[:target]
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(destination.suffix + ".part")
    payload = {
        "captured_at": utc_iso(),
        "domains_checked": checked,
        "domains_with_links": domains_with_links,
        "links": links,
    }
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    tmp.replace(destination)
    return len(links)


# ---------------------------------------------------------------------------
# Dataset construction
# ---------------------------------------------------------------------------


def _normalize_candidate(raw_url: str) -> Any | None:
    url = raw_url.strip()
    if not url or len(url) > 4096:
        return None
    try:
        return normalize_url(url)
    except InvalidURLError:
        return None


def _is_root_url(parsed: Any) -> bool:
    """True for a bare domain or home page without a path or query."""

    return parsed.path in ("", "/") and not parsed.query


def _add_candidate(
    rows: list[dict[str, Any]],
    seen: set[str],
    raw_url: str,
    label: int,
    source: str,
    parsed: Any,
) -> bool:
    normalized = parsed.normalized
    if normalized in seen:
        return False
    seen.add(normalized)
    rows.append({"url": raw_url.strip(), "label": label, "source": source, "_norm": normalized})
    return True


def _parse_openphish(path: Path, rows: list[dict[str, Any]], seen: set[str], cap: int = 5000) -> int:
    added = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or not line.lower().startswith(("http://", "https://")):
            continue
        parsed = _normalize_candidate(line)
        if parsed is None or _is_root_url(parsed):
            continue
        if _add_candidate(rows, seen, line, 1, "openphish", parsed):
            added += 1
            if added >= cap:
                break
    return added


def _parse_phishing_database(
    path: Path, rows: list[dict[str, Any]], seen: set[str], domains: set[str] | None = None
) -> int:
    candidates: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if line.lower().startswith(("http://", "https://")):
                candidates.append(line)
    rng = random.Random(SEED + 1)
    rng.shuffle(candidates)
    added = 0
    per_domain: dict[str, int] = {}
    for url in candidates:
        parsed = _normalize_candidate(url)
        if parsed is None:
            continue
        if domains is not None:
            domains.add(parsed.registered_domain)
        if added >= TARGET_PHISHING_DATABASE:
            continue
        if _is_root_url(parsed):
            continue
        key = parsed.registered_domain
        if per_domain.get(key, 0) >= MAX_PER_HOSTING_DOMAIN:
            continue
        if _add_candidate(rows, seen, url, 1, "phishing_database", parsed):
            per_domain[key] = per_domain.get(key, 0) + 1
            added += 1
    return added


def _parse_phishtank(path: Path, rows: list[dict[str, Any]], seen: set[str], cap: int = 8000) -> int:
    added = 0
    try:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for record in reader:
                url = (record.get("url") or "").strip()
                if not url:
                    continue
                parsed = _normalize_candidate(url)
                if parsed is None or _is_root_url(parsed):
                    continue
                if _add_candidate(rows, seen, url, 1, "phishtank", parsed):
                    added += 1
                    if added >= cap:
                        break
    except (OSError, csv.Error):
        return added
    return added


def _parse_phiusiil(
    path: Path, rows: list[dict[str, Any]], seen: set[str], *, domains: set[str] | None = None
) -> int:
    """Add path-bearing phishing URLs from the PhiUSIIL dataset (label 0 is phishing)."""

    if not path.is_file():
        return 0
    candidates: list[str] = []
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            for record in csv.DictReader(handle):
                if (record.get("label") or "").strip() != "0":
                    continue
                url = (record.get("URL") or "").strip()
                if url.lower().startswith(("http://", "https://")):
                    candidates.append(url)
    except (OSError, csv.Error):
        return 0
    rng = random.Random(SEED + 4)
    rng.shuffle(candidates)
    added = 0
    per_domain: dict[str, int] = {}
    for url in candidates:
        parsed = _normalize_candidate(url)
        if parsed is None or _is_root_url(parsed):
            continue
        key = parsed.registered_domain
        if domains is not None:
            domains.add(key)
        if added >= TARGET_PHIUSIIL:
            continue
        if per_domain.get(key, 0) >= MAX_PHIUSIIL_PER_DOMAIN:
            continue
        if _add_candidate(rows, seen, url, 1, "phiusiil", parsed):
            per_domain[key] = per_domain.get(key, 0) + 1
            added += 1
    return added


def _parse_phreshphish(
    path: Path, rows: list[dict[str, Any]], seen: set[str], *, domains: set[str] | None = None
) -> int:
    """Add real-world benign and phishing URLs from PhreshPhish CSV exports.

    Both test and train exports (columns url, label, date, target, lang, split) are read
    when present. Labels are the strings ``benign`` and ``phish``. Rows are capped per
    registered domain so one host cannot dominate a class.
    """

    if not path.is_file():
        return 0
    sibling_train = path.with_name("phreshphish_train.csv")
    inputs = [path] + ([sibling_train] if sibling_train.is_file() else [])
    benign: list[str] = []
    phishing: list[str] = []
    for source_path in inputs:
        try:
            with source_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                for record in csv.DictReader(handle):
                    label = (record.get("label") or "").strip().lower()
                    url = (record.get("url") or "").strip()
                    if not url or not url.lower().startswith(("http://", "https://")):
                        continue
                    if label == "benign":
                        benign.append(url)
                    elif label == "phish":
                        phishing.append(url)
        except (OSError, csv.Error):
            continue
    if not benign and not phishing:
        return 0
    rng = random.Random(SEED + 5)
    added = 0
    for candidates, target, source, class_label in (
        (benign, TARGET_PHRESH_BENIGN, "phreshphish", 0),
        (phishing, TARGET_PHRESH_PHISHING, "phreshphish_phish", 1),
    ):
        rng.shuffle(candidates)
        count = 0
        per_domain: dict[str, int] = {}
        for url in candidates:
            if count >= target:
                break
            parsed = _normalize_candidate(url)
            if parsed is None:
                continue
            # Match the other phishing sources: full URLs only, bare domains excluded.
            if class_label == 1 and _is_root_url(parsed):
                continue
            key = parsed.registered_domain
            # Only domains with phishing rows are excluded from benign sources.
            if domains is not None and class_label == 1:
                domains.add(key)
            if per_domain.get(key, 0) >= MAX_PHRESH_PER_DOMAIN:
                continue
            if _add_candidate(rows, seen, url, class_label, source, parsed):
                per_domain[key] = per_domain.get(key, 0) + 1
                count += 1
        added += count
    return added


def _parse_jpcert(
    directory: Path, rows: list[dict[str, Any]], seen: set[str], *, domains: set[str] | None = None
) -> int:
    """Parse the downloaded JPCERT/CC monthly CSVs (date, URL, description)."""

    if not directory.is_dir():
        return 0
    candidates: list[str] = []
    for path in sorted(directory.glob("*.csv")):
        try:
            with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                for record in csv.DictReader(handle):
                    url = (record.get("URL") or "").strip()
                    if url.lower().startswith(("http://", "https://")):
                        candidates.append(url)
        except (OSError, csv.Error):
            continue
    rng = random.Random(SEED + 3)
    rng.shuffle(candidates)
    added = 0
    per_domain: dict[str, int] = {}
    for url in candidates:
        parsed = _normalize_candidate(url)
        if parsed is None or _is_root_url(parsed):
            continue
        key = parsed.registered_domain
        if domains is not None:
            domains.add(key)
        if added >= TARGET_JPCERT:
            continue
        if per_domain.get(key, 0) >= MAX_JPCERT_PER_DOMAIN:
            continue
        if _add_candidate(rows, seen, url, 1, "jpcert", parsed):
            per_domain[key] = per_domain.get(key, 0) + 1
            added += 1
    return added


def _parse_tranco_links(
    path: Path,
    rows: list[dict[str, Any]],
    seen: set[str],
    *,
    bad_domains: set[str] | None = None,
    cap: int = TARGET_TRANCO_LINKS,
) -> int:
    """Add benign linked pages collected from Tranco homepages."""

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    bad = bad_domains or set()
    added = 0
    per_domain: dict[str, int] = {}
    for raw_url in payload.get("links", []):
        if added >= cap:
            break
        if not isinstance(raw_url, str):
            continue
        parsed = _normalize_candidate(raw_url)
        if parsed is None or _is_root_url(parsed):
            continue
        key = parsed.registered_domain
        if key in bad or per_domain.get(key, 0) >= MAX_LINKS_PER_DOMAIN:
            continue
        if _add_candidate(rows, seen, raw_url, 0, "tranco_links", parsed):
            per_domain[key] = per_domain.get(key, 0) + 1
            added += 1
    return added


def _parse_tranco(
    path: Path,
    rows: list[dict[str, Any]],
    seen: set[str],
    *,
    bad_domains: set[str] | None = None,
    target: int = TARGET_TRANCO_ROOTS,
) -> int:
    bad = bad_domains or set()
    added = 0
    try:
        with zipfile.ZipFile(path) as archive:
            names = [n for n in archive.namelist() if n.lower().endswith(".csv")]
            if not names:
                raise DataFetchError("Tranco zip does not contain a CSV file")
            with archive.open(names[0]) as raw:
                text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
                reader = csv.reader(text)
                for record in reader:
                    if len(record) < 2:
                        continue
                    domain = record[1].strip().lower().rstrip(".")
                    if not domain or "." not in domain or " " in domain or domain in bad:
                        continue
                    url = _tranco_url(domain)
                    parsed = _normalize_candidate(url)
                    if parsed is not None and _add_candidate(rows, seen, url, 0, "tranco", parsed):
                        added += 1
                        if added >= target:
                            break
    except zipfile.BadZipFile as exc:
        raise DataFetchError("Tranco download is not a valid zip file") from exc
    return added


def build_dataset_from_raw(
    raw_dir: Path, *, progress: Any = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse raw downloads into deduplicated rows and source metadata.

    Returns (rows, sources). Rows are dicts {url, label, source}; labels are
    0 (benign) and 1 (phishing). Conflicting labels for the same normalized URL
    are dropped from both classes.
    """

    paths = {key: raw_dir / filename for key, filename in RAW_FILES.items()}
    phishtank_path = raw_dir / "phishtank_online_valid.csv"
    if phishtank_path.exists():
        paths["phishtank"] = phishtank_path
    links_path = raw_dir / TRANCO_LINKS_FILE

    raw_rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    counts: dict[str, int] = {}

    if paths["openphish"].exists():
        counts["openphish"] = _parse_openphish(paths["openphish"], raw_rows, seen)
    else:
        raise DataFetchError("Missing raw file: openphish")
    if not paths["phishing_database"].exists():
        raise DataFetchError("Missing raw file: phishing_database")
    bad_domains: set[str] = set()
    counts["phishing_database"] = _parse_phishing_database(
        paths["phishing_database"], raw_rows, seen, domains=bad_domains
    )
    jpcert_dir = raw_dir / JPCERT_DIR
    if jpcert_dir.is_dir():
        counts["jpcert"] = _parse_jpcert(jpcert_dir, raw_rows, seen, domains=bad_domains)
    phiusiil_path = paths.get("phiusiil")
    if phiusiil_path is not None and phiusiil_path.is_file():
        counts["phiusiil"] = _parse_phiusiil(phiusiil_path, raw_rows, seen, domains=bad_domains)
    phresh_path = raw_dir / PHRESH_FILE
    if phresh_path.is_file():
        counts["phreshphish"] = _parse_phreshphish(phresh_path, raw_rows, seen, domains=bad_domains)
    if "phishtank" in paths:
        counts["phishtank"] = _parse_phishtank(paths["phishtank"], raw_rows, seen)
    if not paths["tranco"].exists():
        raise DataFetchError("Missing raw file: tranco")
    # Linked pages come first so the root-page quota fills the remaining benign budget.
    if links_path.exists():
        counts["tranco_links"] = _parse_tranco_links(
            links_path, raw_rows, seen, bad_domains=bad_domains
        )
    counts["tranco"] = _parse_tranco(paths["tranco"], raw_rows, seen, bad_domains=bad_domains)

    # Remove URL conflicts across sources: same normalized URL with both labels.
    label_by_norm: dict[str, set[int]] = {}
    norm_by_row: list[str] = []
    for row in raw_rows:
        norm = row.get("_norm") or _normalize_candidate(row["url"]).normalized  # type: ignore[union-attr]
        norm_by_row.append(norm)
        label_by_norm.setdefault(norm, set()).add(int(row["label"]))
    conflicts = {norm for norm, labels in label_by_norm.items() if len(labels) > 1}
    rows = [
        {"url": row["url"], "label": int(row["label"]), "source": row["source"]}
        for row, norm in zip(raw_rows, norm_by_row, strict=True)
        if norm not in conflicts
    ]

    sources: list[dict[str, Any]] = []
    captured = utc_iso()
    for key, count in counts.items():
        info = SOURCE_INFO[key]
        sources.append(
            {
                "key": key,
                "name": info["name"],
                "url": info["url"],
                "rows": int(count),
                "captured_at": captured,
                "note": info["note"],
                "license": info["license"],
            }
        )
    if progress:
        benign = sum(1 for r in rows if int(r["label"]) == 0)
        phishing = sum(1 for r in rows if int(r["label"]) == 1)
        progress(
            f"dataset built: {len(rows)} rows ({benign} benign, {phishing} phishing), "
            f"{len(conflicts)} conflicting URLs dropped"
        )
    return rows, sources


def save_snapshot(
    rows: list[dict[str, Any]], sources: list[dict[str, Any]], path: Path, meta_path: Path | None = None
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".part")
    with gzip.open(tmp, "wt", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(SNAPSHOT_COLUMNS))
        writer.writeheader()
        for row in rows:
            writer.writerow({"url": row["url"], "label": int(row["label"]), "source": row["source"]})
    tmp.replace(path)
    if meta_path is not None:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        meta = {
            "created_at": utc_iso(),
            "rows": len(rows),
            "benign": sum(1 for r in rows if int(r["label"]) == 0),
            "phishing": sum(1 for r in rows if int(r["label"]) == 1),
            "sources": sources,
            "sha256": digest,
            "seed": SEED,
            "description": (
                "Processed snapshot of public feeds and top-sites data used to train the bundled model. "
                "Labels: 0 benign, 1 phishing. Phishing rows require a path or query; linked benign pages are "
                "capped at six per site."
            ),
        }
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


def load_snapshot(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not path.exists():
        raise FileNotFoundError(f"Dataset snapshot not found: {path}")
    rows: list[dict[str, Any]] = []
    with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for record in reader:
            url = (record.get("url") or "").strip()
            if not url:
                continue
            try:
                label = int(record.get("label", ""))
            except (TypeError, ValueError):
                continue
            if label not in (0, 1):
                continue
            rows.append({"url": url, "label": label, "source": (record.get("source") or "snapshot").strip()})
    sources: list[dict[str, Any]] = []
    meta_path = path.with_name(path.name.replace(".csv.gz", ".meta.json"))
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            sources = list(meta.get("sources") or [])
        except (OSError, json.JSONDecodeError):
            sources = []
    if not sources:
        by_source: dict[str, int] = {}
        for row in rows:
            by_source[row["source"]] = by_source.get(row["source"], 0) + 1
        sources = [{"key": key, "name": key, "rows": count} for key, count in sorted(by_source.items())]
    return rows, sources


def build_snapshot(
    raw_dir: Path,
    snapshot_path: Path,
    *,
    refresh: bool = False,
    phishtank_key: str | None = None,
    progress: Any = None,
) -> dict[str, Any]:
    """Fetch public feeds and write the processed snapshot + metadata."""

    fetch_public_feeds(raw_dir, refresh=refresh, phishtank_key=phishtank_key, progress=progress)
    rows, sources = build_dataset_from_raw(raw_dir, progress=progress)
    meta_path = snapshot_path.with_name(snapshot_path.name.replace(".csv.gz", ".meta.json"))
    save_snapshot(rows, sources, snapshot_path, meta_path)
    return json.loads(meta_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Splitting, training and evaluation
# ---------------------------------------------------------------------------


def _feature_matrix(
    rows: list[dict[str, Any]], progress: Any = None
) -> tuple[np.ndarray, np.ndarray, list[str], list[str]]:
    vectors: list[list[float]] = []
    labels: list[int] = []
    groups: list[str] = []
    texts: list[str] = []
    total = len(rows)
    started = time.time()
    for index, row in enumerate(rows, start=1):
        try:
            features = extract_url(str(row["url"]))
        except InvalidURLError:
            continue
        vectors.append(features.vector())
        labels.append(1 if int(row["label"]) == 1 else 0)
        groups.append(features.parsed.registered_domain or features.parsed.hostname)
        texts.append(features.text())
        if progress and (index % 5000 == 0 or index == total):
            progress(f"featurized {index}/{total} rows in {time.time() - started:.1f}s")
    return (
        np.asarray(vectors, dtype=np.float64),
        np.asarray(labels, dtype=np.int64),
        groups,
        texts,
    )


def _group_split(
    groups: list[str],
    labels: np.ndarray,
    *,
    seed: int = SEED,
    fractions: tuple[float, float, float] = (0.70, 0.15, 0.15),
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Stratified split by registrable domain.

    Groups are assigned wholly to train, validation or test. Groups containing
    both labels are treated as phishing for stratification so mixed hosting
    domains are spread across splits rather than all landing in train.
    """

    group_label: dict[str, int] = {}
    for group, label in zip(groups, labels.tolist(), strict=True):
        group_label[group] = max(group_label.get(group, 0), int(label))

    rng = random.Random(seed)
    assignment: dict[str, str] = {}
    for label in (0, 1):
        members = sorted(g for g, lab in group_label.items() if lab == label)
        rng.shuffle(members)
        n = len(members)
        n_train = int(round(n * fractions[0]))
        n_val = int(round(n * fractions[1]))
        # Guarantee at least one group in validation/test when enough groups exist.
        if n >= 3:
            n_train = min(n_train, n - 2)
            n_val = max(1, min(n_val, n - n_train - 1))
        for i, group in enumerate(members):
            assignment[group] = "train" if i < n_train else ("validation" if i < n_train + n_val else "test")

    train_idx = np.asarray([i for i, g in enumerate(groups) if assignment[g] == "train"], dtype=np.int64)
    val_idx = np.asarray([i for i, g in enumerate(groups) if assignment[g] == "validation"], dtype=np.int64)
    test_idx = np.asarray([i for i, g in enumerate(groups) if assignment[g] == "test"], dtype=np.int64)
    return train_idx, val_idx, test_idx


def _threshold_rows(y_true: np.ndarray, probs: np.ndarray) -> list[dict[str, float]]:
    rows: list[dict[str, float]] = []
    for t_int in range(5, 96, 1):
        t = round(t_int / 100.0, 2)
        preds = (probs >= t).astype(np.int64)
        precision = precision_score(y_true, preds, zero_division=0)
        recall = recall_score(y_true, preds, zero_division=0)
        f1 = f1_score(y_true, preds, zero_division=0)
        rows.append({"threshold": t, "precision": float(precision), "recall": float(recall), "f1": float(f1)})
    return rows


def select_thresholds(y_val: np.ndarray, probs_val: np.ndarray) -> tuple[float, float]:
    """Choose operating thresholds on the validation split.

    Phishing threshold: highest F1, preferring points with precision and recall
    both at least 0.90 when such a point exists. Suspicious threshold: the
    lowest threshold with precision and recall both at least 0.95 for "risky or
    worse", at least 0.15 below the phishing threshold, so a warning is rarely
    raised for a benign link.
    """

    rows = _threshold_rows(y_val, probs_val)
    good = [r for r in rows if r["precision"] >= 0.90 and r["recall"] >= 0.90]
    pool = good or rows
    best = max(pool, key=lambda r: (r["f1"], r["precision"], -r["threshold"]))
    phishing_threshold = float(best["threshold"])

    suspicious_candidates = [
        r
        for r in rows
        if r["recall"] >= 0.95 and r["precision"] >= 0.95 and r["threshold"] <= phishing_threshold - 0.15
    ]
    if suspicious_candidates:
        suspicious_threshold = float(min(r["threshold"] for r in suspicious_candidates))
    else:
        suspicious_threshold = max(0.05, round(phishing_threshold - 0.25, 2))
    suspicious_threshold = min(suspicious_threshold, round(max(0.05, phishing_threshold - 0.05), 2))
    suspicious_threshold = max(0.05, round(suspicious_threshold, 2))
    phishing_threshold = round(phishing_threshold, 2)
    if not 0.0 < suspicious_threshold < phishing_threshold <= 1.0:
        raise ValueError(
            "Validation split produced unusable thresholds "
            f"(suspicious={suspicious_threshold}, phishing={phishing_threshold})"
        )
    return suspicious_threshold, phishing_threshold


def _metric_block(
    y_true: np.ndarray,
    probs: np.ndarray,
    *,
    threshold_phishing: float,
    threshold_suspicious: float,
) -> dict[str, Any]:
    preds = (probs >= threshold_phishing).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    risky_preds = (probs >= threshold_suspicious).astype(np.int64)
    risky_precision = precision_score(y_true, risky_preds, zero_division=0)
    risky_recall = recall_score(y_true, risky_preds, zero_division=0)
    return {
        "threshold": float(threshold_phishing),
        "accuracy": float(accuracy_score(y_true, preds)),
        "precision": float(precision_score(y_true, preds, zero_division=0)),
        "recall": float(recall_score(y_true, preds, zero_division=0)),
        "f1": float(f1_score(y_true, preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, probs)) if len(set(y_true.tolist())) == 2 else 0.0,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "support": {"benign": int((y_true == 0).sum()), "phishing": int((y_true == 1).sum())},
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "risky_band": {
            "threshold_suspicious": float(threshold_suspicious),
            "precision": float(risky_precision),
            "recall": float(risky_recall),
            "flagged_benign": int(((y_true == 0) & (risky_preds == 1)).sum()),
            "flagged_phishing": int(((y_true == 1) & (risky_preds == 1)).sum()),
        },
    }


def _feature_importance(
    model: HistGradientBoostingClassifier,
    x_val: np.ndarray,
    y_val: np.ndarray,
    *,
    seed: int = SEED,
    max_rows: int = 2000,
) -> dict[str, float]:
    if len(y_val) == 0 or len(set(y_val.tolist())) < 2:
        return {name: 0.0 for name in FEATURE_NAMES}
    rng = np.random.default_rng(seed)
    if len(y_val) > max_rows:
        # Sample while keeping both classes represented.
        idx0 = np.flatnonzero(y_val == 0)
        idx1 = np.flatnonzero(y_val == 1)
        take0 = min(len(idx0), max_rows // 2)
        take1 = min(len(idx1), max_rows - take0)
        chosen = np.concatenate(
            [
                rng.choice(idx0, size=take0, replace=False),
                rng.choice(idx1, size=take1, replace=False),
            ]
        )
    else:
        chosen = np.arange(len(y_val))
    result = permutation_importance(
        model,
        x_val[chosen],
        y_val[chosen],
        scoring="roc_auc",
        n_repeats=2,
        random_state=seed,
        n_jobs=1,
    )
    return {
        name: round(float(max(0.0, mean)), 6)
        for name, mean in zip(FEATURE_NAMES, result.importances_mean, strict=True)
    }


KNOWN_WEAKNESSES = [
    "URL-only model: it cannot see page content, TLS certificates, DNS history, domain age or who owns a domain.",
    "Phishing URLs on compromised or user-content hosting domains can share lexical patterns with benign pages on the same host.",
    "Benign URLs are top-site root pages, up to six linked pages per top site and historical deep URLs filtered to Tranco domains; they cover common site structures but not every internal path, language or query format, so unusual benign pages can still be scored as suspicious.",
    "Phishing examples are full URLs with a path or query string. Bare phishing domains are excluded from training because their lexical shape overlaps with benign home pages, so a newly seen bare domain is judged mainly by domain and TLD cues.",
    "Some domains ranked in the Tranco top one million are parked, adult or low-quality sites. Limiting linked pages per site reduces their weight but does not remove label noise from the benign class.",
    "PhishTank's public CSV was not available without an application key at capture time; data comes from OpenPhish, Phishing.Database (which aggregates public feeds), JPCERT/CC, PhiUSIIL and the Tranco top-sites list. PhishTank is used when PHISHTANK_APP_KEY is supplied.",
    "Domain-only blocklists were excluded from training because a bare malicious domain is lexically indistinguishable from a benign home page; public full-URL feeds are used instead.",
    "Public feeds change hourly; new campaigns, brands and TLDs need retraining. Class labels in public feeds can contain errors.",
]


def _logit(probabilities: np.ndarray) -> np.ndarray:
    clipped = np.clip(np.asarray(probabilities, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(clipped / (1 - clipped))


def blend_probabilities(
    numeric: np.ndarray, text: np.ndarray, weight: float
) -> np.ndarray:
    """Blend two probability streams in logit space.

    `weight` is the share of the numeric-feature model. The character n-gram
    model contributes the rest.
    """

    combined = weight * _logit(numeric) + (1.0 - weight) * _logit(text)
    return 1.0 / (1.0 + np.exp(-combined))


def _root_page_mask(urls: list[str]) -> np.ndarray:
    from urllib.parse import urlsplit

    flags: list[bool] = []
    for url in urls:
        # Text-model inputs are scheme-stripped; add a scheme so urlsplit
        # parses the host instead of treating the whole string as a path.
        parts = urlsplit(url if "://" in url else f"https://{url}")
        flags.append(not parts.path.strip("/") and not parts.query)
    return np.asarray(flags, dtype=bool)


def _subset_counts(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    mask: np.ndarray,
    *,
    threshold_phishing: float,
) -> dict[str, Any]:
    subset_y = y_true[mask]
    subset_p = probabilities[mask]
    benign = int((subset_y == 0).sum())
    phishing = int((subset_y == 1).sum())
    flagged_benign = int(((subset_y == 0) & (subset_p >= threshold_phishing)).sum())
    missed_phishing = int(((subset_y == 1) & (subset_p < threshold_phishing)).sum())
    return {
        "rows": int(mask.sum()),
        "benign": benign,
        "phishing": phishing,
        "flagged_benign": flagged_benign,
        "false_positive_rate": float(flagged_benign / benign) if benign else 0.0,
        "missed_phishing": missed_phishing,
        "false_negative_rate": float(missed_phishing / phishing) if phishing else 0.0,
    }


def train_candidate(
    rows: list[dict[str, Any]],
    sources: list[dict[str, Any]],
    *,
    version: str,
    artifact_path: Path,
    version_meta_path: Path,
    created_by: str = "training",
    seed: int = SEED,
    progress: Any = None,
    extra_dataset_meta: dict[str, Any] | None = None,
) -> TrainingResult:
    """Train, evaluate and save a model artifact and its JSON metadata.

    The caller is responsible for any database side effects. This function
    never changes the active model.
    """

    if not rows:
        raise ValueError("Cannot train on an empty dataset")
    x, y, groups, texts = _feature_matrix(rows, progress=progress)
    if len(y) < 50 or len(set(y.tolist())) < 2:
        raise ValueError("Training data must contain both benign and phishing rows")
    train_idx, val_idx, test_idx = _group_split(groups, y, seed=seed)
    if min(len(train_idx), len(val_idx), len(test_idx)) == 0:
        raise ValueError("Not enough domain groups to build train/validation/test splits")
    x_train, y_train = x[train_idx], y[train_idx]
    x_val, y_val = x[val_idx], y[val_idx]
    x_test, y_test = x[test_idx], y[test_idx]
    texts_train = [texts[i] for i in train_idx]
    texts_val = [texts[i] for i in val_idx]
    texts_test = [texts[i] for i in test_idx]
    if len(set(y_val.tolist())) < 2 or len(set(y_test.tolist())) < 2:
        raise ValueError("Validation and test splits must each contain benign and phishing rows")

    params = {
        "max_iter": 700,
        "learning_rate": 0.05,
        "max_leaf_nodes": 63,
        "min_samples_leaf": 20,
        "l2_regularization": 1.0,
        "early_stopping": True,
        "validation_fraction": 0.1,
        "n_iter_no_change": 40,
        "random_state": seed,
    }
    model = HistGradientBoostingClassifier(**params)
    if progress:
        progress(f"training on {len(train_idx)} rows across {len(set(groups[i] for i in train_idx))} domains")
    started = time.time()
    model.fit(x_train, y_train)
    if progress:
        progress(f"numeric model trained in {time.time() - started:.1f}s")

    vectorizer = TfidfVectorizer(**TEXT_VECTORIZER_PARAMS)
    text_classifier_params = {
        "alpha": TEXT_CLASSIFIER_ALPHA,
        "max_iter": 1000,
        "solver": "lbfgs",
        "random_state": seed,
    }
    if progress:
        progress("vectorizing URL text and fitting the character n-gram model")
    started = time.time()
    text_train = vectorizer.fit_transform(texts_train)
    text_classifier = LogisticRegression(**text_classifier_params)
    text_classifier.fit(text_train, y_train)
    text_val = vectorizer.transform(texts_val)
    text_test = vectorizer.transform(texts_test)
    if progress:
        progress(f"character n-gram model trained in {time.time() - started:.1f}s")

    numeric_val = model.predict_proba(x_val)[:, 1]
    numeric_test = model.predict_proba(x_test)[:, 1]
    text_probs_val = text_classifier.predict_proba(text_val)[:, 1]
    text_probs_test = text_classifier.predict_proba(text_test)[:, 1]

    weight_scores: dict[str, float] = {}
    for candidate_weight in (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7):
        blended = blend_probabilities(numeric_val, text_probs_val, candidate_weight)
        weight_scores[f"{candidate_weight:.1f}"] = round(float(roc_auc_score(y_val, blended)), 5)
    blend_weight = float(max(weight_scores, key=lambda key: weight_scores[key]))
    probs_val = blend_probabilities(numeric_val, text_probs_val, blend_weight)
    probs_test = blend_probabilities(numeric_test, text_probs_test, blend_weight)
    threshold_suspicious, threshold_phishing = select_thresholds(y_val, probs_val)
    if progress:
        progress(
            f"ensemble blend weight={blend_weight} (numeric share); "
            f"validation AUC by weight: {weight_scores}"
        )

    metrics = {
        "validation": _metric_block(
            y_val,
            probs_val,
            threshold_phishing=threshold_phishing,
            threshold_suspicious=threshold_suspicious,
        ),
        "test": _metric_block(
            y_test,
            probs_test,
            threshold_phishing=threshold_phishing,
            threshold_suspicious=threshold_suspicious,
        ),
    }
    root_test = _root_page_mask(texts_test)
    metrics["test_subsets"] = {
        "root_pages": _subset_counts(
            y_test, probs_test, root_test, threshold_phishing=threshold_phishing
        ),
        "pages_with_path": _subset_counts(
            y_test, probs_test, ~root_test, threshold_phishing=threshold_phishing
        ),
    }

    # Benign reference profile: median feature values of benign training rows.
    benign_train = x_train[y_train == 0]
    reference_benign = {
        name: round(float(np.median(benign_train[:, i])), 6) for i, name in enumerate(FEATURE_NAMES)
    }

    importance = _feature_importance(model, x_val, y_val, seed=seed, max_rows=2000)
    top_importance = sorted(importance.items(), key=lambda item: item[1], reverse=True)
    if progress:
        top = ", ".join(f"{name}={value:.3f}" for name, value in top_importance[:5])
        progress(f"top permutation importance in the numeric component (ROC AUC drop): {top}")
        progress(
            "test metrics: "
            f"precision={metrics['test']['precision']:.4f} "
            f"recall={metrics['test']['recall']:.4f} "
            f"f1={metrics['test']['f1']:.4f} "
            f"threshold_phishing={threshold_phishing} threshold_suspicious={threshold_suspicious}"
        )

    dataset_counts = {
        "benign": int((y == 0).sum()),
        "phishing": int((y == 1).sum()),
        "split": {"train": int(len(train_idx)), "validation": int(len(val_idx)), "test": int(len(test_idx))},
        "rows_submitted": len(rows),
    }
    dataset_meta: dict[str, Any] = {
        "sources": sources,
        "counts": dataset_counts,
        "seed": seed,
        "split_method": "stratified group split by registrable domain (70/15/15)",
    }
    if extra_dataset_meta:
        dataset_meta.update(extra_dataset_meta)

    metadata: dict[str, Any] = {
        "version": version,
        "created_at": utc_iso(),
        "created_by": created_by,
        "algorithm": (
            "HistGradientBoostingClassifier + character n-gram logistic regression ensemble"
        ),
        "model_params": {
            "numeric": params,
            "text": {
                "vectorizer": {**TEXT_VECTORIZER_PARAMS, "ngram_range": list(TEXT_VECTORIZER_PARAMS["ngram_range"])},
                "classifier": text_classifier_params,
            },
            "blend_weight": blend_weight,
            "blend_weight_search": weight_scores,
        },
        "threshold_suspicious": threshold_suspicious,
        "threshold_phishing": threshold_phishing,
        "feature_names": list(FEATURE_NAMES),
        "metrics": metrics,
        "dataset": dataset_meta,
        "feature_importance": importance,
        "feature_importance_note": (
            "Permutation importance for the numeric feature component only; the character "
            "n-gram model has no named features."
        ),
        "reference_benign": reference_benign,
        "known_weaknesses": list(KNOWN_WEAKNESSES),
    }

    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    version_meta_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": model,
        "text_model": {"vectorizer": vectorizer, "classifier": text_classifier},
        "blend_weight": blend_weight,
        "feature_names": list(FEATURE_NAMES),
        "reference_benign": reference_benign,
        "threshold_suspicious": threshold_suspicious,
        "threshold_phishing": threshold_phishing,
        "version": version,
    }
    tmp_artifact = artifact_path.with_suffix(artifact_path.suffix + ".part")
    joblib.dump(bundle, tmp_artifact, compress=3)
    tmp_artifact.replace(artifact_path)
    version_meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return TrainingResult(
        version=version, metadata=metadata, artifact_path=artifact_path, metadata_path=version_meta_path
    )


# ---------------------------------------------------------------------------
# Console feedback
# ---------------------------------------------------------------------------


def feedback_rows_from_db(session: Any, *, max_rows: int = 2000) -> tuple[list[dict[str, Any]], int]:
    """Convert allow list, block list and reviewed reports into labelled rows.

    Returns (rows, reviewed_report_count). List labels win over report labels for
    the same normalized URL. When the cap is reached the most recent entries are
    kept, because recent corrections are the ones worth retraining on.
    """

    from .db import ListEntry, Report, Verdict

    rows: list[dict[str, Any]] = []
    seen_norm: set[str] = set()
    seen_domains: set[str] = set()

    entries = (
        session.query(ListEntry)
        .order_by(ListEntry.created_at.desc(), ListEntry.id.desc())
        .all()
    )
    for entry in entries:
        if len(rows) >= max_rows:
            break
        domain_key = (entry.domain or "").strip().lower()
        if entry.kind == "allow":
            url = f"https://{domain_key}/"
            label, source = 0, "console:allowlist"
        elif entry.kind == "block":
            url = f"http://{domain_key}/"
            label, source = 1, "console:blocklist"
        else:
            continue
        if domain_key in seen_domains:
            continue
        try:
            norm = extract_url(url).parsed.normalized
        except InvalidURLError:
            continue
        if norm in seen_norm:
            continue
        seen_domains.add(domain_key)
        seen_norm.add(norm)
        rows.append({"url": url, "label": label, "source": source})

    reports = (
        session.query(Report, Verdict)
        .join(Verdict, Report.verdict_id == Verdict.id)
        .filter(Report.status == "reviewed")
        .order_by(Report.created_at.desc(), Report.id.desc())
        .all()
    )
    reviewed_count = 0
    for _report, verdict in reports:
        url = verdict.normalized_url or verdict.url
        try:
            norm = extract_url(url).parsed.normalized
        except InvalidURLError:
            continue
        if norm in seen_norm:
            continue
        if len(rows) >= max_rows:
            break
        reviewed_count += 1
        seen_norm.add(norm)
        rows.append({"url": url, "label": 0, "source": "console:reviewed_false_positive"})
    return rows, reviewed_count
