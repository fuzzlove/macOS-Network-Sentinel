from __future__ import annotations

import re

from network_sentinel.utils.command import run_command


def collect_dns_config() -> tuple[list[dict], list[str]]:
    result = run_command(["scutil", "--dns"], timeout=8)
    if not result.ok:
        return [], [f"DNS configuration collection failed: {result.stderr.strip()}"]
    entries: list[dict] = []
    resolver = "global"
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("resolver #"):
            resolver = stripped
        match = re.match(r"nameserver\[[0-9]+\]\s*:\s*(.+)", stripped)
        if match:
            entries.append({"resolver": resolver, "nameserver": match.group(1)})
        if stripped.startswith("search domain["):
            entries.append({"resolver": resolver, "search_domain": stripped.split(":", 1)[-1].strip()})
    return entries, []
