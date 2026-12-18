"""Write the unpacked Chromium extension zip to dist/."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from phishguard.packaging import build_extension_zip, extension_zip_filename  # noqa: E402


def main() -> int:
    destination = ROOT / "dist" / extension_zip_filename()
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        payload = build_extension_zip(ROOT / "extension")
    except FileNotFoundError as exc:
        print(f"error: {exc}")
        return 1
    part = destination.with_suffix(destination.suffix + ".part")
    part.write_bytes(payload)
    part.replace(destination)
    print(f"extension zip written: {destination} ({destination.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
