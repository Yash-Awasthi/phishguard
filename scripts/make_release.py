"""Build the source release zip under dist/."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from phishguard.config import APP_VERSION  # noqa: E402

INCLUDE_DIRS = (
    "src",
    "sandbox",
    "extension",
    "models",
    "data/sample",
    "data/dataset",
    "docs",
    "scripts",
    "tests",
)
INCLUDE_FILES = (
    ".dockerignore",
    ".env.example",
    ".gitignore",
    ".python-version",
    "CHANGELOG.md",
    "Dockerfile",
    "LICENSE",
    "README.md",
    "docker-compose.yml",
    "pyproject.toml",
    "requirements.lock",
    "uv.lock",
)
REQUIRED_PATHS = (
    "CHANGELOG.md",
    "Dockerfile",
    "LICENSE",
    "README.md",
    "docker-compose.yml",
    "pyproject.toml",
    "models/phishguard-v1.joblib",
    "data/sample/sample_urls.csv",
    "sandbox/Dockerfile",
    "sandbox/app.py",
)
EXCLUDE_PARTS = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "candidates",
}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}


def _iter_files() -> list[Path]:
    missing = [name for name in REQUIRED_PATHS if not (ROOT / name).exists()]
    if missing:
        raise FileNotFoundError(f"Required release files are missing: {', '.join(missing)}")
    files: list[Path] = []
    for name in INCLUDE_FILES:
        path = ROOT / name
        if path.is_file():
            files.append(path)
    for name in INCLUDE_DIRS:
        base = ROOT / name
        if not base.is_dir():
            raise FileNotFoundError(f"Required release directory is missing: {name}")
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(ROOT)
            if any(part in EXCLUDE_PARTS for part in relative.parts):
                continue
            if path.suffix in EXCLUDE_SUFFIXES or path.name.endswith(".part"):
                continue
            files.append(path)
    return sorted(set(files))


def main() -> int:
    destination = ROOT / "dist" / f"phishguard-{APP_VERSION}-release.zip"
    destination.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"phishguard-{APP_VERSION}"
    files = _iter_files()
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files:
            relative = path.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(f"{prefix}/{relative}", date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            archive.writestr(info, path.read_bytes())
    size_mb = destination.stat().st_size / (1024 * 1024)
    print(f"release zip written: {destination} ({len(files)} files, {size_mb:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
