"""Build the distributable extension zip from the extension directory."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from .config import APP_VERSION


def build_extension_zip(extension_dir: Path, *, prefix: str = "phishguard-extension") -> bytes:
    """Return a deterministic zip of the extension directory (files only, sorted)."""

    root = extension_dir.resolve()
    if not root.is_dir() or not (root / "manifest.json").is_file():
        raise FileNotFoundError(f"Extension directory is missing manifest.json: {extension_dir}")
    buffer = io.BytesIO()
    files = sorted(p for p in root.rglob("*") if p.is_file())
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            relative = path.relative_to(root).as_posix()
            if relative.startswith(".") or "/." in relative:
                continue
            info = zipfile.ZipInfo(f"{prefix}/{relative}", date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            archive.writestr(info, path.read_bytes())
    return buffer.getvalue()


def extension_zip_filename() -> str:
    return f"phishguard-extension-{APP_VERSION}.zip"
