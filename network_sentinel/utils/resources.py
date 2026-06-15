from __future__ import annotations

import sys
from pathlib import Path


def project_root() -> Path:
    if hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parents[2]


def icon_png_path() -> Path:
    candidates = [
        project_root() / "resources" / "icon" / "icon_512.png",
        project_root() / "assets" / "icon_placeholder.png",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def icon_icns_path() -> Path:
    return project_root() / "resources" / "icon" / "icon.icns"
