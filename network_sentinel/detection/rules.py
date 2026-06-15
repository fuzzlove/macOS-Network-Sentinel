from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta
from pathlib import Path

from network_sentinel.detection.allowlist import Allowlist
from network_sentinel.storage.models import Connection, Finding, Listener

SUSPICIOUS_TOOLS = {"nc", "ncat", "socat", "bash", "zsh", "sh", "python", "python3", "perl", "ruby", "php", "osascript"}
SUSPICIOUS_LISTENERS = SUSPICIOUS_TOOLS | {"node"}
SUSPICIOUS_PATH_PARTS = ("/tmp/", "/var/tmp/", "/private/tmp/", "/Downloads/", "/.config/", "/.local/")
PERSISTENCE_PATH_PARTS = ("LaunchAgents", "LaunchDaemons", "LoginItems", "/cron", "Application Support/.")
UNCOMMON_PORTS = {"4444", "5555", "6666", "7777", "8081", "9001", "1337"}
REMOTE_SERVICES = {"22": "SSH exposed", "445": "SMB exposed", "5900": "Screen Sharing / VNC exposed", "548": "AFP exposed"}
SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".country", ".gq", ".tk"}
COMMON_DNS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"}


def is_external(address: str) -> bool:
    if not address or address in {"*", "localhost"}:
        return False
    host = address.strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." in host and not host.endswith(".local")
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def process_name(value: str) -> str:
    return Path(value).name if value else ""


def _finding(severity: str, title: str, reason: str, recommendation: str, rule_id: str, **kwargs) -> Finding:
    return Finding(
        severity=severity,
        title=title,
        reason=reason,
        recommendation=recommendation,
        rule_id=rule_id,
        description=kwargs.pop("description", title),
        evidence=kwargs.pop("evidence", reason),
        **kwargs,
    )


def _metadata_by_pid(process_metadata: list[dict] | None) -> dict[int, dict]:
    return {item["pid"]: item for item in process_metadata or [] if item.get("pid") is not None}


def _is_recent(file_modified: str, days: int) -> bool:
    if not file_modified:
        return False
    try:
        modified = datetime.fromisoformat(file_modified)
    except ValueError:
        return False
    return datetime.now(modified.tzinfo) - modified <= timedelta(days=days)


def _private_or_trusted_dns(address: str, trusted: set[str]) -> bool:
    if address in trusted or address in COMMON_DNS:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _randomish_domain(host: str) -> bool:
    if not host or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return False
    labels = host.lower().strip(".").split(".")
    longest = max(labels, key=len, default="")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        return True
    if host.count("-") >= 4:
        return True
    if len(longest) >= 24 and re.search(r"[a-z]", longest) and re.search(r"\d", longest):
        return True
    if re.search(r"[a-f0-9]{20,}", longest):
        return True
    return False


def apply_rules(
    connections: list[Connection],
    listeners: list[Listener],
    baseline_comparison: dict | None = None,
    allowlist: Allowlist | None = None,
    process_metadata: list[dict] | None = None,
    dns_entries: list[dict] | None = None,
    settings: dict | None = None,
) -> list[Finding]:
    allowlist = allowlist or Allowlist()
    settings = settings or {}
    metadata = _metadata_by_pid(process_metadata)
    recent_days = int(settings.get("recently_modified_threshold_days", 7) or 7)
    findings: list[Finding] = []

    for conn in connections:
        pname = process_name(conn.process)
        lower_path = conn.binary_path.lower()
        external = is_external(conn.remote_address)
        conn.allowlisted = allowlist.is_allowed_process(pname)
        meta = metadata.get(conn.pid or -1, {})
        signing = meta.get("code_signing_status", "Unknown")
        recent = _is_recent(meta.get("file_modified", ""), recent_days)
        if external and pname in SUSPICIOUS_TOOLS:
            findings.append(_finding("Critical", "Suspicious command process made an external connection", conn.remote_address, "Inspect the process tree and terminate only if unauthorized.", "PROC_SUSPICIOUS_TOOL_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "Critical"
            conn.reason = "External connection from command or interpreter commonly used in hands-on-keyboard activity."
        elif external and any(part.lower() in lower_path for part in SUSPICIOUS_PATH_PARTS):
            findings.append(_finding("Critical", "External connection from suspicious user-writable path", conn.binary_path, "Hash and preserve the binary, then inspect parent process and launch mechanism.", "PROC_SUSPICIOUS_PATH_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "Critical"
            conn.reason = "Binary path is in a temporary, download, or hidden user location."
        elif external and signing == "Unsigned" and recent:
            findings.append(_finding("High", "Recently modified unsigned binary made an external connection", f"{conn.process} modified {meta.get('file_modified', '')}", "Preserve the binary, review signature and parent process, and investigate destination.", "PROC_RECENT_UNSIGNED_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "High"
            conn.reason = "Unsigned executable was recently modified and is communicating externally."
        elif external and signing == "Unsigned":
            findings.append(_finding("High", "Unsigned binary made an external connection", conn.binary_path or meta.get("executable_path", ""), "Validate the binary source and preserve a hash for investigation.", "PROC_UNSIGNED_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "High"
            conn.reason = "Unsigned executable communicating externally."
        elif external and signing == "Ad-hoc":
            findings.append(_finding("High", "Ad-hoc signed binary made an external connection", conn.binary_path or meta.get("executable_path", ""), "Validate why the binary is ad-hoc signed and whether the destination is expected.", "PROC_ADHOC_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "High"
            conn.reason = "Ad-hoc signed executable communicating externally."
        elif external and signing == "Unknown" and conn.remote_port in UNCOMMON_PORTS:
            findings.append(_finding("Medium", "Unknown signing status on uncommon external connection", f"{conn.process} to port {conn.remote_port}", "Inspect process metadata and destination context.", "PROC_UNKNOWN_SIGNING_UNCOMMON_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "Medium"
            conn.reason = "Signing status is unknown and the remote port is uncommon."
        elif external and any(part.lower() in lower_path for part in PERSISTENCE_PATH_PARTS):
            findings.append(_finding("High", "Persistence-linked process made an external connection", conn.binary_path, "Send this process to Persistence Radar for launch item review.", "PROC_PERSISTENCE_PATH_EXTERNAL", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "High"
            conn.reason = "Network activity is associated with a persistence-like path."
        elif external and conn.remote_port in UNCOMMON_PORTS and not conn.allowlisted:
            findings.append(_finding("High", "Unknown process connected to uncommon remote port", f"Remote port {conn.remote_port}", "Validate the destination and process owner.", "PROC_UNCOMMON_REMOTE_PORT", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            conn.severity = "High"
            conn.reason = "Uncommon remote port used by a process that is not allowlisted."
        elif external and conn.allowlisted:
            conn.severity = "Informational"
            conn.reason = "Allowlisted process with external network activity."
        elif conn.remote_address:
            conn.severity = "Informational"
            conn.reason = "Observed network connection."
        if external and _randomish_domain(conn.remote_address):
            findings.append(_finding("Medium", "Remote host looks random or suspicious", conn.remote_address, "Validate DNS context and destination ownership.", "REMOTE_RANDOM_LOOKING_DOMAIN", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
        if external:
            try:
                ipaddress.ip_address(conn.remote_address.strip("[]"))
                findings.append(_finding("Informational", "Direct IP outbound connection observed", conn.remote_address, "Confirm whether direct IP connectivity is expected for this process.", "REMOTE_DIRECT_IP_NO_HOSTNAME", process=conn.process, pid=conn.pid, local_address=conn.local_address, remote_address=conn.remote_address, remote_port=conn.remote_port))
            except ValueError:
                pass

    for listener in listeners:
        pname = process_name(listener.process)
        listener.allowlisted = allowlist.is_allowed_process(pname)
        all_interfaces = listener.local_address in {"*", "0.0.0.0", "::", "[::]"}
        meta = metadata.get(listener.pid or -1, {})
        signing = meta.get("code_signing_status", "Unknown")
        recent = _is_recent(meta.get("file_modified", ""), recent_days)
        if all_interfaces and pname in SUSPICIOUS_LISTENERS:
            findings.append(_finding("Critical", "Suspicious tool is listening on all interfaces", f"{pname} is listening on {listener.local_address}:{listener.port}", "Inspect command line and terminate if unauthorized.", "LISTENER_SUSPICIOUS_TOOL_ALL_INTERFACES", process=listener.process, pid=listener.pid, local_address=listener.local_address, remote_port=listener.port))
            listener.severity = "Critical"
            listener.reason = "Interpreter or network utility is exposed on all interfaces."
        elif all_interfaces and signing == "Unsigned" and recent:
            findings.append(_finding("Critical", "Recently modified unsigned binary listening on all interfaces", f"{listener.process} on {listener.local_address}:{listener.port}", "Preserve the binary and validate whether the listener is authorized.", "LISTENER_RECENT_UNSIGNED_ALL_INTERFACES", process=listener.process, pid=listener.pid, local_address=listener.local_address, remote_port=listener.port))
            listener.severity = "Critical"
            listener.reason = "Recently modified unsigned executable exposed on all interfaces."
        elif all_interfaces and signing == "Unsigned" and meta.get("path_risk") == "Suspicious location":
            findings.append(_finding("Critical", "Unsigned binary from suspicious path listening on all interfaces", f"{listener.process} on {listener.local_address}:{listener.port}", "Preserve the binary and inspect the launch mechanism.", "LISTENER_UNSIGNED_ALL_INTERFACES", process=listener.process, pid=listener.pid, local_address=listener.local_address, remote_port=listener.port))
            listener.severity = "Critical"
            listener.reason = "Unsigned executable in suspicious location exposed on all interfaces."
        elif listener.allowlisted:
            listener.severity = "Informational"
            listener.reason = "Allowlisted process with local listener."
        elif listener.port in REMOTE_SERVICES:
            findings.append(_finding("Medium", REMOTE_SERVICES[listener.port], f"Local service is listening on port {listener.port}", "Confirm the service is required and restricted to trusted networks.", "LISTENER_REMOTE_SERVICE_EXPOSED", process=listener.process, pid=listener.pid, local_address=listener.local_address, remote_port=listener.port))
            listener.severity = "Medium"
            listener.reason = REMOTE_SERVICES[listener.port]
        elif all_interfaces:
            findings.append(_finding("Medium", "Process listening on all interfaces", f"{listener.process} listens on {listener.local_address}:{listener.port}", "Confirm the exposure is expected.", "LISTENER_ALL_INTERFACES", process=listener.process, pid=listener.pid, local_address=listener.local_address, remote_port=listener.port))
            listener.severity = "Medium"
            listener.reason = "Listener is reachable on all interfaces."
        else:
            listener.severity = "Informational"
            listener.reason = "Local listener observed."

    baseline_comparison = baseline_comparison or {}
    for item in baseline_comparison.get("new_listeners", []):
        findings.append(_finding("High", "New listener since baseline", f"{item.get('process')} on {item.get('local_address')}:{item.get('port')}", "Review the process and decide whether to update the baseline.", "BASELINE_NEW_LISTENER", process=item.get("process", ""), pid=item.get("pid"), local_address=item.get("local_address", ""), remote_port=item.get("port", "")))
    for item in baseline_comparison.get("changed_listeners", []):
        findings.append(_finding("High", "Changed listener exposure since baseline", f"{item.get('process')}:{item.get('port')} moved from {item.get('previous_local_address')} to {item.get('current_local_address')}", "Review why the listener exposure changed before updating the baseline.", "BASELINE_CHANGED_LISTENER", process=item.get("process", ""), pid=item.get("pid"), local_address=item.get("current_local_address", ""), remote_port=item.get("port", "")))
    for item in baseline_comparison.get("new_external_connections", []):
        findings.append(_finding("Medium", "New external connection since baseline", f"{item.get('process')} to {item.get('remote_address')}:{item.get('remote_port')}", "Validate the destination and decide whether it belongs in the baseline.", "BASELINE_NEW_EXTERNAL_CONNECTION", process=item.get("process", ""), pid=item.get("pid"), local_address=item.get("local_address", ""), remote_address=item.get("remote_address", ""), remote_port=item.get("remote_port", "")))

    trusted_dns = set(settings.get("trusted_dns_resolvers", []))
    suspicious_activity = any(item.severity in {"Critical", "High"} for item in findings)
    for entry in dns_entries or []:
        resolver = entry.get("nameserver")
        if not resolver:
            continue
        if _private_or_trusted_dns(resolver, trusted_dns):
            findings.append(_finding("Informational", "DNS resolver observed", resolver, "No action required if this resolver is expected.", "DNS_RESOLVER_SUMMARY", evidence=resolver))
        else:
            severity = "High" if suspicious_activity else "Medium"
            findings.append(_finding(severity, "Unexpected DNS resolver observed", resolver, "Confirm this resolver is approved for this host or add it to trusted DNS settings.", "DNS_UNEXPECTED_RESOLVER", evidence=resolver))

    return findings
