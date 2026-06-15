from __future__ import annotations

import json
from pathlib import Path

KNOWN_APPLE_PROCESSES = {
    "apsd",
    "assistantd",
    "cloudd",
    "configd",
    "mDNSResponder",
    "rapportd",
    "sharingd",
    "softwareupdated",
    "trustd",
}

KNOWN_BROWSER_PROCESSES = {
    "Arc",
    "Brave Browser",
    "Chromium",
    "firefox",
    "Google Chrome",
    "Safari",
}

KNOWN_UPDATERS = {
    "com.apple.MobileSoftwareUpdate.UpdateBrainService",
    "InstallAssistant",
    "softwareupdated",
}


class Allowlist:
    def __init__(self, user_defined: set[str] | None = None) -> None:
        self.user_defined = user_defined or set()

    def is_allowed_process(self, process: str) -> bool:
        return process in KNOWN_APPLE_PROCESSES | KNOWN_BROWSER_PROCESSES | KNOWN_UPDATERS | self.user_defined


def load_user_allowlist(path: str | Path = "reports/allowlist.json") -> set[str]:
    allowlist_path = Path(path)
    if not allowlist_path.exists():
        return set()
    try:
        payload = json.loads(allowlist_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    processes = payload.get("processes", []) if isinstance(payload, dict) else []
    return {str(item).strip() for item in processes if str(item).strip()}


def save_user_allowlist(processes: set[str], path: str | Path = "reports/allowlist.json") -> None:
    allowlist_path = Path(path)
    allowlist_path.parent.mkdir(parents=True, exist_ok=True)
    allowlist_path.write_text(json.dumps({"processes": sorted(processes)}, indent=2), encoding="utf-8")
