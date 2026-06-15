from __future__ import annotations

from network_sentinel.utils.command import run_command


def collect_routes() -> tuple[dict, list[str]]:
    errors: list[str] = []
    route = run_command(["route", "-n", "get", "default"], timeout=6)
    table = run_command(["netstat", "-rn"], timeout=8)
    data = {"default_route": {}, "routing_table": table.stdout if table.ok else ""}
    if route.ok:
        for line in route.stdout.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                data["default_route"][key.strip()] = value.strip()
    else:
        errors.append(f"default route collection failed: {route.stderr.strip()}")
    if not table.ok:
        errors.append(f"routing table collection failed: {table.stderr.strip()}")
    return data, errors
