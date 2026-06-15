from __future__ import annotations

import re

from network_sentinel.utils.command import run_command


def collect_interfaces() -> tuple[list[dict], list[str]]:
    result = run_command(["ifconfig"], timeout=8)
    if not result.ok:
        return [], [f"ifconfig failed: {result.stderr.strip()}"]
    interfaces: list[dict] = []
    current: dict | None = None
    for line in result.stdout.splitlines():
        if line and not line.startswith("\t") and ":" in line:
            if current:
                interfaces.append(current)
            name = line.split(":", 1)[0]
            current = {"name": name, "status": "active" if "UP" in line else "inactive", "ipv4": [], "ipv6": [], "mac": ""}
        elif current:
            stripped = line.strip()
            if stripped.startswith("inet "):
                current["ipv4"].append(stripped.split()[1])
            elif stripped.startswith("inet6 "):
                current["ipv6"].append(stripped.split()[1])
            elif stripped.startswith("ether "):
                current["mac"] = stripped.split()[1]
    if current:
        interfaces.append(current)

    hardware = run_command(["networksetup", "-listallhardwareports"], timeout=8)
    if hardware.ok:
        port_name = ""
        device_map: dict[str, str] = {}
        for line in hardware.stdout.splitlines():
            if line.startswith("Hardware Port:"):
                port_name = line.split(":", 1)[1].strip()
            elif line.startswith("Device:"):
                device_map[line.split(":", 1)[1].strip()] = port_name
        for item in interfaces:
            item["hardware_port"] = device_map.get(item["name"], "")
    return interfaces, []
