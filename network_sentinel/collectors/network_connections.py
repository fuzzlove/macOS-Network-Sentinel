from __future__ import annotations

import re

from network_sentinel.storage.models import Connection
from network_sentinel.utils.command import run_command
from network_sentinel.utils.timestamps import now_iso


L_SOF_SPLIT = re.compile(r"\s+")


def _split_endpoint(endpoint: str) -> tuple[str, str]:
    endpoint = endpoint.strip()
    if endpoint in {"*", "*:*"}:
        return "*", ""
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host.strip("[]"), port
    if ":" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host, port
    return endpoint, ""


def _parse_name(name: str) -> tuple[str, str, str, str, str]:
    state = ""
    state_match = re.search(r"\(([^)]+)\)$", name)
    if state_match:
        state = state_match.group(1)
        name = name[: state_match.start()].strip()
    if "->" in name:
        local, remote = [part.strip() for part in name.split("->", 1)]
    else:
        local, remote = name.strip(), ""
    local_address, local_port = _split_endpoint(local)
    remote_address, remote_port = _split_endpoint(remote)
    return local_address, local_port, remote_address, remote_port, state


def collect_connections(processes: dict[int, dict] | None = None) -> tuple[list[Connection], list[str]]:
    timestamp = now_iso()
    result = run_command(["lsof", "-nP", "-iTCP", "-iUDP"], timeout=10)
    errors: list[str] = []
    connections: list[Connection] = []
    if not result.ok:
        return connections, [f"lsof network collection failed: {result.stderr.strip()}"]
    for line in result.stdout.splitlines()[1:]:
        parts = L_SOF_SPLIT.split(line.strip(), maxsplit=8)
        if len(parts) < 9:
            continue
        command, pid_raw, user, _fd, _type, _device, _size, node, name = parts
        try:
            pid = int(pid_raw)
        except ValueError:
            pid = None
        local_address, local_port, remote_address, remote_port, state = _parse_name(name)
        if not remote_address or state == "LISTEN":
            continue
        metadata = processes.get(pid, {}) if processes and pid is not None else {}
        connections.append(Connection(
            process=command,
            pid=pid,
            user=user,
            protocol=node,
            local_address=local_address,
            local_port=local_port,
            remote_address=remote_address,
            remote_port=remote_port,
            state=state,
            first_seen=timestamp,
            last_seen=timestamp,
            binary_path=metadata.get("binary_path", ""),
        ))
    return connections, errors
