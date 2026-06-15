from __future__ import annotations

from network_sentinel.utils.command import run_command


SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def collect_firewall_status() -> tuple[dict, list[str]]:
    state = run_command([SOCKETFILTERFW, "--getglobalstate"], timeout=6)
    apps = run_command([SOCKETFILTERFW, "--listapps"], timeout=8)
    errors: list[str] = []
    data = {"global_state": "Unknown", "apps": []}
    if state.ok:
        data["global_state"] = state.stdout.strip()
    else:
        errors.append(f"firewall status failed: {state.stderr.strip()}")
    if apps.ok:
        data["apps"] = [line.strip() for line in apps.stdout.splitlines() if line.strip()]
    else:
        errors.append(f"firewall apps failed: {apps.stderr.strip()}")
    return data, errors
