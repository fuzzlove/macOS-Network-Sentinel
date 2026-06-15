from pathlib import Path

from network_sentinel.detection.allowlist import load_user_allowlist, save_user_allowlist
from network_sentinel.detection.baselines import compare_baseline
from network_sentinel.detection.rules import apply_rules
from network_sentinel.detection.scoring import calculate_risk_score
from network_sentinel.collectors.packet_capture import build_tcpdump_command
from network_sentinel.collectors.process_metadata import parse_codesign_details
from network_sentinel.utils.command import CommandRecord
from network_sentinel.reporting.export_bundle import export_evidence_bundle
from network_sentinel.reporting.export_csv import export_csv_tables
from network_sentinel.reporting.export_html import export_html
from network_sentinel.reporting.export_json import export_json
from network_sentinel.storage.models import Connection, Listener, ScanResult


def test_rules_flag_suspicious_external_tool() -> None:
    conn = Connection(process="nc", pid=123, remote_address="8.8.8.8", remote_port="4444", binary_path="/usr/bin/nc")
    findings = apply_rules([conn], [])
    assert findings[0].severity == "Critical"
    assert conn.severity == "Critical"
    assert calculate_risk_score(findings) == 70


def test_baseline_compare_finds_new_listener() -> None:
    listener = Listener(process="python3", pid=42, protocol="TCP", local_address="0.0.0.0", port="9001")
    comparison = compare_baseline([], [listener], [], [])
    assert len(comparison["new_listeners"]) == 1


def test_report_exports(tmp_path: Path) -> None:
    scan = ScanResult(timestamp="2026-06-14T12:00:00-05:00", hostname="host", macos_version="15.0")
    scan.connections.append(Connection(process="Safari", remote_address="93.184.216.34"))
    json_path = export_json(scan, tmp_path / "scan.json")
    html_path = export_html(scan, tmp_path / "scan.html")
    assert Path(json_path).exists()
    assert Path(html_path).read_text(encoding="utf-8").startswith("<!doctype html>")


def test_csv_export_handles_empty_tables(tmp_path: Path) -> None:
    paths = export_csv_tables(ScanResult(), tmp_path / "csv")
    assert len(paths) == 3
    assert Path(paths[0]).read_text(encoding="utf-8").startswith("empty")


def test_evidence_bundle_exports_expected_files(tmp_path: Path) -> None:
    scan = ScanResult(timestamp="2026-06-14T12:00:00-05:00", hostname="host", macos_version="15.0")
    scan.errors.append("collector warning")
    bundle = Path(export_evidence_bundle(scan, tmp_path))
    assert (bundle / "scan.json").exists()
    assert (bundle / "report.html").exists()
    assert (bundle / "csv" / "connections.csv").exists()
    assert (bundle / "metadata.json").exists()
    assert (bundle / "command_manifest.json").exists()
    assert (bundle / "packet_capture_metadata.json").exists()
    assert (bundle / "collector_warnings.txt").read_text(encoding="utf-8") == "collector warning"


def test_user_allowlist_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "allowlist.json"
    save_user_allowlist({"customd", "helper"}, path)
    assert load_user_allowlist(path) == {"customd", "helper"}


def test_codesign_parsing() -> None:
    parsed = parse_codesign_details("Authority=Developer ID\nTeamIdentifier=ABCDE12345\n", 0)
    assert parsed["code_signing_status"] == "Signed"
    assert parsed["team_identifier"] == "ABCDE12345"
    unsigned = parse_codesign_details("code object is not signed at all", 1)
    assert unsigned["code_signing_status"] == "Unsigned"


def test_dns_resolver_detection() -> None:
    findings = apply_rules([], [], dns_entries=[{"nameserver": "45.83.64.1"}], settings={"trusted_dns_resolvers": []})
    assert any(item.rule_id == "DNS_UNEXPECTED_RESOLVER" for item in findings)


def test_recent_unsigned_external_detection() -> None:
    scan_time = "2026-06-14T12:00:00+00:00"
    conn = Connection(process="demo", pid=42, remote_address="93.184.216.34", remote_port="443", first_seen=scan_time)
    findings = apply_rules(
        [conn],
        [],
        process_metadata=[{"pid": 42, "code_signing_status": "Unsigned", "file_modified": scan_time}],
        settings={"recently_modified_threshold_days": 30},
    )
    assert any(item.rule_id == "PROC_RECENT_UNSIGNED_EXTERNAL" for item in findings)


def test_evidence_bundle_raw_command_manifest(tmp_path: Path) -> None:
    scan = ScanResult(timestamp="2026-06-14T12:00:00-05:00", settings={"include_raw_command_output": True})
    scan.command_records.append(CommandRecord(
        name="ps_auxww",
        command=["ps", "auxww"],
        start_timestamp="start",
        end_timestamp="end",
        duration_seconds=0.1,
        exit_code=0,
        stderr="",
        stdout="USER PID COMMAND",
    ).to_dict(include_stdout=True))
    bundle = Path(export_evidence_bundle(scan, tmp_path))
    assert (bundle / "raw_commands" / "01_ps_auxww.txt").exists()
    assert "ps_auxww" in (bundle / "command_manifest.json").read_text(encoding="utf-8")


def test_packet_capture_command_construction() -> None:
    assert build_tcpdump_command("/tmp/out.pcap", 30, "en0") == [
        "sudo",
        "tcpdump",
        "-i",
        "en0",
        "-w",
        "/tmp/out.pcap",
        "-G",
        "30",
        "-W",
        "1",
    ]
