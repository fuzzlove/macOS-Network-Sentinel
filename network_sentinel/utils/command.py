from __future__ import annotations

import shlex
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Iterator

from network_sentinel.utils.timestamps import now_iso


@dataclass
class CommandResult:
    command: list[str]
    stdout: str
    stderr: str
    returncode: int
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


@dataclass
class CommandRecord:
    name: str
    command: list[str]
    start_timestamp: str
    end_timestamp: str
    duration_seconds: float
    exit_code: int
    stderr: str
    stdout: str = ""
    output_file_path: str = ""
    output_sha256: str = ""
    parser_warnings: list[str] = field(default_factory=list)

    def to_dict(self, include_stdout: bool = False) -> dict:
        data = {
            "command_name": self.name,
            "command": self.command,
            "start_timestamp": self.start_timestamp,
            "end_timestamp": self.end_timestamp,
            "duration_seconds": self.duration_seconds,
            "exit_code": self.exit_code,
            "stderr": self.stderr,
            "output_file_path": self.output_file_path,
            "sha256": self.output_sha256,
            "parser_warnings": self.parser_warnings,
        }
        if include_stdout:
            data["stdout"] = self.stdout
        return data


_ACTIVE_RECORDERS: list[list[CommandRecord]] = []


def _command_name(args: list[str]) -> str:
    if args[:2] == ["lsof", "-nP"]:
        return "lsof"
    if args[:2] == ["netstat", "-anv"]:
        return "netstat_anv"
    if args[:2] == ["netstat", "-rn"]:
        return "routes"
    if args[:2] == ["ps", "auxww"]:
        return "ps_auxww"
    if args[:2] == ["scutil", "--dns"]:
        return "scutil_dns"
    if args[:1] == ["ifconfig"]:
        return "ifconfig"
    if args and "socketfilterfw" in args[0]:
        return "firewall"
    joined = "_".join(part.strip("/").replace("/", "_").replace("-", "") for part in args[:2])
    return joined or "command"


@contextmanager
def command_recording() -> Iterator[list[CommandRecord]]:
    records: list[CommandRecord] = []
    _ACTIVE_RECORDERS.append(records)
    try:
        yield records
    finally:
        _ACTIVE_RECORDERS.remove(records)


def run_command(command: list[str] | str, timeout: int = 8) -> CommandResult:
    args = shlex.split(command) if isinstance(command, str) else command
    start_timestamp = now_iso()
    started = time.monotonic()
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        result = CommandResult(args, completed.stdout, completed.stderr, completed.returncode)
    except subprocess.TimeoutExpired as exc:
        result = CommandResult(args, exc.stdout or "", exc.stderr or "Timed out", 124, True)
    except FileNotFoundError as exc:
        result = CommandResult(args, "", str(exc), 127)
    except PermissionError as exc:
        result = CommandResult(args, "", str(exc), 126)
    end_timestamp = now_iso()
    if _ACTIVE_RECORDERS:
        _ACTIVE_RECORDERS[-1].append(CommandRecord(
            name=_command_name(args),
            command=args,
            start_timestamp=start_timestamp,
            end_timestamp=end_timestamp,
            duration_seconds=round(time.monotonic() - started, 4),
            exit_code=result.returncode,
            stderr=result.stderr,
            stdout=result.stdout,
        ))
    return result
