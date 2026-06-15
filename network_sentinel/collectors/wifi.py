from __future__ import annotations

from network_sentinel.utils.command import run_command


def collect_wifi() -> tuple[dict, list[str]]:
    result = run_command(["system_profiler", "SPAirPortDataType"], timeout=15)
    if not result.ok:
        return {}, [f"Wi-Fi collection failed: {result.stderr.strip()}"]
    data = {"raw_summary": ""}
    lines = []
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if any(label in stripped for label in ("Current Network Information:", "Network Name:", "BSSID:", "Channel:", "Security:")):
            lines.append(stripped)
    data["raw_summary"] = "\n".join(lines)
    return data, []
