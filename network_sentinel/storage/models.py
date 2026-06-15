from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}


@dataclass
class Connection:
    process: str = ""
    pid: int | None = None
    user: str = ""
    protocol: str = ""
    local_address: str = ""
    local_port: str = ""
    remote_address: str = ""
    remote_port: str = ""
    state: str = ""
    first_seen: str = ""
    last_seen: str = ""
    binary_path: str = ""
    severity: str = "Informational"
    reason: str = ""
    country_asn: str = "Lookup pending"
    allowlisted: bool = False

    def key(self) -> tuple[Any, ...]:
        return (self.process, self.pid, self.protocol, self.local_address, self.local_port, self.remote_address, self.remote_port)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Listener:
    process: str = ""
    pid: int | None = None
    user: str = ""
    protocol: str = ""
    local_address: str = ""
    port: str = ""
    service_guess: str = ""
    exposure: str = ""
    severity: str = "Informational"
    reason: str = ""
    allowlisted: bool = False

    def key(self) -> tuple[Any, ...]:
        return (self.process, self.pid, self.protocol, self.local_address, self.port)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    severity: str
    title: str
    reason: str
    recommendation: str
    process: str = ""
    pid: int | None = None
    local_address: str = ""
    remote_address: str = ""
    remote_port: str = ""
    rule_id: str = ""
    description: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    scan_id: int | None = None
    timestamp: str = ""
    hostname: str = ""
    macos_version: str = ""
    mode: str = "Quick Scan"
    connections: list[Connection] = field(default_factory=list)
    listeners: list[Listener] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    dns_entries: list[dict[str, Any]] = field(default_factory=list)
    interfaces: list[dict[str, Any]] = field(default_factory=list)
    firewall: dict[str, Any] = field(default_factory=dict)
    routes: dict[str, Any] = field(default_factory=dict)
    processes: list[dict[str, Any]] = field(default_factory=list)
    process_metadata: list[dict[str, Any]] = field(default_factory=list)
    command_records: list[dict[str, Any]] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)
    baseline_comparison: dict[str, Any] = field(default_factory=dict)
    risk_score: int = 100
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "macos_version": self.macos_version,
            "mode": self.mode,
            "connections": [item.to_dict() for item in self.connections],
            "listeners": [item.to_dict() for item in self.listeners],
            "findings": [item.to_dict() for item in self.findings],
            "dns_entries": self.dns_entries,
            "interfaces": self.interfaces,
            "firewall": self.firewall,
            "routes": self.routes,
            "processes": self.processes,
            "process_metadata": self.process_metadata,
            "command_records": self.command_records,
            "settings": self.settings,
            "baseline_comparison": self.baseline_comparison,
            "risk_score": self.risk_score,
            "errors": self.errors,
        }
