from __future__ import annotations

from network_sentinel.collectors.dns_cache import collect_dns_config
from network_sentinel.collectors.firewall import collect_firewall_status
from network_sentinel.collectors.interfaces import collect_interfaces
from network_sentinel.collectors.listening_ports import collect_listeners
from network_sentinel.collectors.network_connections import collect_connections
from network_sentinel.collectors.process_metadata import enrich_process_metadata
from network_sentinel.collectors.processes import collect_processes, process_index
from network_sentinel.collectors.routes import collect_routes
from network_sentinel.detection.allowlist import Allowlist, load_user_allowlist
from network_sentinel.detection.baselines import compare_baseline
from network_sentinel.detection.rules import apply_rules
from network_sentinel.detection.scoring import calculate_risk_score
from network_sentinel.detection.settings import load_settings
from network_sentinel.storage.database import SentinelDatabase
from network_sentinel.storage.models import ScanResult
from network_sentinel.utils.macos import hostname, macos_version
from network_sentinel.utils.command import command_recording, run_command
from network_sentinel.utils.timestamps import now_iso


def run_scan(
    mode: str = "Quick Scan",
    db: SentinelDatabase | None = None,
    baseline_name: str | None = None,
    allowlist_path: str | None = None,
    settings_path: str | None = None,
) -> ScanResult:
    database = db or SentinelDatabase()
    allowlist_file = allowlist_path or str(database.path.parent / "allowlist.json")
    settings_file = settings_path or str(database.path.parent / "settings.json")
    scan = ScanResult(timestamp=now_iso(), hostname=hostname(), macos_version=macos_version(), mode=mode)
    scan.settings = load_settings(settings_file)

    with command_recording() as command_records:
        processes, errors = collect_processes()
        scan.processes = processes
        scan.errors.extend(errors)
        pindex = process_index(processes)

        scan.connections, errors = collect_connections(pindex)
        scan.errors.extend(errors)
        scan.listeners, errors = collect_listeners()
        scan.errors.extend(errors)
        scan.dns_entries, errors = collect_dns_config()
        scan.errors.extend(errors)
        scan.interfaces, errors = collect_interfaces()
        scan.errors.extend(errors)
        scan.firewall, errors = collect_firewall_status()
        scan.errors.extend(errors)
        scan.routes, errors = collect_routes()
        scan.errors.extend(errors)
        run_command(["netstat", "-anv"], timeout=10)
        run_command(["ps", "auxww"], timeout=8)
        scan.process_metadata = enrich_process_metadata(scan.processes, scan.connections, scan.listeners)
    scan.command_records = [record.to_dict(include_stdout=True) for record in command_records]

    if baseline_name:
        baseline_connections, baseline_listeners = database.load_baseline(baseline_name)
        scan.baseline_comparison = compare_baseline(scan.connections, scan.listeners, baseline_connections, baseline_listeners)

    scan.findings = apply_rules(
        scan.connections,
        scan.listeners,
        scan.baseline_comparison,
        allowlist=Allowlist(load_user_allowlist(allowlist_file)),
        process_metadata=scan.process_metadata,
        dns_entries=scan.dns_entries,
        settings=scan.settings,
    )
    scan.risk_score = calculate_risk_score(scan.findings)
    database.save_scan(scan)
    return scan
