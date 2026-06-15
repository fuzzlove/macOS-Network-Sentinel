from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from network_sentinel.storage.models import Connection, Listener
from network_sentinel.utils.command import run_command
from network_sentinel.utils.hashing import sha256_file

SUSPICIOUS_PATH_PARTS = ("/tmp/", "/var/tmp/", "/private/tmp/", "/Downloads/", "/.config/", "/.local/")
_CACHE: dict[tuple[str, str], dict] = {}


def parse_codesign_details(output: str, returncode: int = 0) -> dict:
    text = output or ""
    lowered = text.lower()
    if "adhoc" in lowered or "adhoc" in lowered.replace("-", ""):
        status = "Ad-hoc"
    elif returncode != 0 and "not signed" in lowered:
        status = "Unsigned"
    elif returncode == 0 and ("authority=" in lowered or "teamidentifier=" in lowered):
        status = "Signed"
    elif returncode == 0:
        status = "Signed"
    else:
        status = "Unknown"
    team_id = ""
    match = re.search(r"TeamIdentifier=([A-Za-z0-9.\-]+)", text)
    if match:
        team_id = match.group(1)
    return {"code_signing_status": status, "team_identifier": team_id}


def _modified_timestamp(path: str) -> str:
    if not path:
        return ""
    try:
        return datetime.fromtimestamp(Path(path).stat().st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds")
    except OSError:
        return ""


def _metadata_for_path(path: str) -> dict:
    modified = _modified_timestamp(path)
    cache_key = (path, modified)
    if cache_key in _CACHE:
        return dict(_CACHE[cache_key])
    metadata = {
        "executable_path": path,
        "code_signing_status": "Unknown",
        "team_identifier": "",
        "sha256": "",
        "file_modified": modified,
        "path_risk": "Suspicious location" if any(part in path for part in SUSPICIOUS_PATH_PARTS) else "Normal location",
    }
    if path and Path(path).is_file():
        signature = run_command(["codesign", "-dv", "--verbose=4", path], timeout=6)
        metadata.update(parse_codesign_details(signature.stderr + signature.stdout, signature.returncode))
        metadata["sha256"] = sha256_file(path)
    _CACHE[cache_key] = dict(metadata)
    return metadata


def enrich_process_metadata(
    processes: list[dict],
    connections: list[Connection],
    listeners: list[Listener],
) -> list[dict]:
    by_pid = {item.get("pid"): item for item in processes}
    pids = {item.pid for item in connections if item.pid is not None} | {item.pid for item in listeners if item.pid is not None}
    enriched: list[dict] = []
    for pid in sorted(pids):
        proc = by_pid.get(pid, {})
        parent = by_pid.get(proc.get("ppid"), {})
        path = proc.get("binary_path", "")
        item = {
            "process_name": Path(path).name if path else "",
            "pid": pid,
            "ppid": proc.get("ppid"),
            "parent_process_name": Path(parent.get("binary_path", "")).name if parent else "",
            "user": proc.get("user", ""),
            "executable_path": path,
            "command_line": proc.get("command", ""),
            "first_seen": "",
            "last_seen": "",
        }
        item.update(_metadata_for_path(path))
        timestamps = [conn.first_seen for conn in connections if conn.pid == pid] + [conn.last_seen for conn in connections if conn.pid == pid]
        item["first_seen"] = min([ts for ts in timestamps if ts], default="")
        item["last_seen"] = max([ts for ts in timestamps if ts], default="")
        enriched.append(item)
    return enriched
