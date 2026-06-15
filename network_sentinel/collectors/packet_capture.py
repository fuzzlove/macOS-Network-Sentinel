from __future__ import annotations

from pathlib import Path
import shutil

from network_sentinel.utils.command import run_command


def tcpdump_available() -> bool:
    return shutil.which("tcpdump") is not None


def build_tcpdump_command(output_path: str, duration_seconds: int = 60, interface: str = "any") -> list[str]:
    return ["sudo", "tcpdump", "-i", interface, "-w", output_path, "-G", str(duration_seconds), "-W", "1"]


def capture_pcap(output_path: str, duration_seconds: int = 60, interface: str = "any") -> tuple[bool, str]:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    result = run_command(build_tcpdump_command(str(path), duration_seconds, interface), timeout=duration_seconds + 20)
    if result.ok:
        return True, str(path)
    return False, result.stderr.strip() or "tcpdump failed"
