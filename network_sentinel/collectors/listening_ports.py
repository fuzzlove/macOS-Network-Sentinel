from __future__ import annotations

import re

from network_sentinel.storage.models import Listener
from network_sentinel.utils.command import run_command

L_SOF_SPLIT = re.compile(r"\s+")
SERVICE_GUESSES = {
    "22": "SSH / Remote Login",
    "445": "SMB",
    "548": "AFP",
    "5900": "Screen Sharing / VNC",
    "5000": "AirPlay / development service",
    "7000": "AirPlay",
}


def _split_endpoint(endpoint: str) -> tuple[str, str]:
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host.strip("[]"), port
    if ":" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host, port
    return endpoint, ""


def _exposure(address: str) -> str:
    if address in {"*", "0.0.0.0", "::", "[::]"}:
        return "All interfaces"
    if address in {"127.0.0.1", "::1", "localhost"}:
        return "Localhost only"
    return "Specific interface"


def collect_listeners() -> tuple[list[Listener], list[str]]:
    result = run_command(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=10)
    if not result.ok:
        return [], [f"lsof listener collection failed: {result.stderr.strip()}"]
    listeners: list[Listener] = []
    for line in result.stdout.splitlines()[1:]:
        parts = L_SOF_SPLIT.split(line.strip(), maxsplit=8)
        if len(parts) < 9:
            continue
        command, pid_raw, user, _fd, _type, _device, _size, node, name = parts
        endpoint = name.split(" ", 1)[0]
        local_address, port = _split_endpoint(endpoint)
        try:
            pid = int(pid_raw)
        except ValueError:
            pid = None
        listeners.append(Listener(
            process=command,
            pid=pid,
            user=user,
            protocol=node,
            local_address=local_address,
            port=port,
            service_guess=SERVICE_GUESSES.get(port, "Unknown"),
            exposure=_exposure(local_address),
        ))
    return listeners, []
