from __future__ import annotations

import platform
import socket

from network_sentinel.utils.command import run_command


def hostname() -> str:
    return socket.gethostname()


def macos_version() -> str:
    version = platform.mac_ver()[0]
    return version or "Unknown"


def code_signature_status(path: str) -> str:
    if not path:
        return "Unknown"
    result = run_command(["codesign", "-dv", "--verbose=2", path], timeout=6)
    if result.returncode == 0:
        return "Signed"
    if "code object is not signed" in result.stderr.lower():
        return "Unsigned"
    return "Unknown"
