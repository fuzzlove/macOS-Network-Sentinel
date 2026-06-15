from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_SETTINGS = {
    "trusted_dns_resolvers": [
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
    ],
    "recently_modified_threshold_days": 7,
    "include_raw_command_output": True,
}


def load_settings(path: str | Path = "reports/settings.json") -> dict[str, Any]:
    settings_path = Path(path)
    if not settings_path.exists():
        return dict(DEFAULT_SETTINGS)
    try:
        loaded = json.loads(settings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return dict(DEFAULT_SETTINGS)
    settings = dict(DEFAULT_SETTINGS)
    if isinstance(loaded, dict):
        settings.update(loaded)
    return settings


def save_settings(settings: dict[str, Any], path: str | Path = "reports/settings.json") -> None:
    settings_path = Path(path)
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    merged = dict(DEFAULT_SETTINGS)
    merged.update(settings)
    settings_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
