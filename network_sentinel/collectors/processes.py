from __future__ import annotations

from network_sentinel.utils.command import run_command


def collect_processes() -> tuple[list[dict], list[str]]:
    result = run_command(["ps", "axo", "pid=,ppid=,user=,comm=,args="], timeout=8)
    errors: list[str] = []
    processes: list[dict] = []
    if not result.ok:
        return processes, [f"ps failed: {result.stderr.strip()}"]
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        pid, ppid, user, command = parts[:4]
        args = parts[4] if len(parts) > 4 else ""
        try:
            pid_value = int(pid)
            ppid_value = int(ppid)
        except ValueError:
            continue
        processes.append({"pid": pid_value, "ppid": ppid_value, "user": user, "binary_path": command, "command": args})
    return processes, errors


def process_index(processes: list[dict]) -> dict[int, dict]:
    return {item["pid"]: item for item in processes if "pid" in item}
