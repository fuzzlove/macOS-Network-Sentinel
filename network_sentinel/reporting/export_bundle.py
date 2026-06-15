from __future__ import annotations

import json
import re
import hashlib
from pathlib import Path

from network_sentinel import APP_NAME, APP_VERSION, ORGANIZATION_WEBSITE, RELATED_TOOLS, SUITE_PRODUCT_NAME
from network_sentinel.reporting.export_csv import export_csv_tables
from network_sentinel.reporting.export_html import export_html
from network_sentinel.reporting.export_json import export_json
from network_sentinel.storage.models import ScanResult


def _safe_stamp(value: str) -> str:
    return value.replace(":", "").replace("-", "").replace("+", "_")


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_") or "command"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_evidence_bundle(scan: ScanResult, output_dir: str | Path) -> str:
    root = Path(output_dir) / f"network_sentinel_evidence_{_safe_stamp(scan.timestamp)}"
    root.mkdir(parents=True, exist_ok=True)

    export_json(scan, root / "scan.json")
    export_html(scan, root / "report.html")
    export_csv_tables(scan, root / "csv")
    command_manifest = []
    if scan.settings.get("include_raw_command_output", True):
        raw_dir = root / "raw_commands"
        raw_dir.mkdir(exist_ok=True)
        for index, record in enumerate(scan.command_records):
            name = _safe_name(record.get("command_name", f"command_{index}"))
            output_path = raw_dir / f"{index + 1:02d}_{name}.txt"
            raw_bytes = str(record.get("stdout", "")).encode("utf-8", errors="replace")
            output_path.write_bytes(raw_bytes)
            manifest_record = {key: value for key, value in record.items() if key != "stdout"}
            manifest_record["output_file_path"] = str(output_path.relative_to(root))
            manifest_record["sha256"] = _sha256_bytes(raw_bytes)
            command_manifest.append(manifest_record)
    else:
        command_manifest = [{key: value for key, value in record.items() if key != "stdout"} for record in scan.command_records]
    (root / "command_manifest.json").write_text(json.dumps(command_manifest, indent=2), encoding="utf-8")

    metadata = {
        "product": APP_NAME,
        "version": APP_VERSION,
        "organization": SUITE_PRODUCT_NAME,
        "website": ORGANIZATION_WEBSITE,
        "related_tools": RELATED_TOOLS,
        "scan_id": scan.scan_id,
        "timestamp": scan.timestamp,
        "hostname": scan.hostname,
        "macos_version": scan.macos_version,
        "mode": scan.mode,
        "risk_score": scan.risk_score,
        "counts": {
            "connections": len(scan.connections),
            "listeners": len(scan.listeners),
            "findings": len(scan.findings),
            "dns_entries": len(scan.dns_entries),
            "interfaces": len(scan.interfaces),
        },
    }
    (root / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (root / "collector_warnings.txt").write_text("\n".join(scan.errors) if scan.errors else "No collector warnings.", encoding="utf-8")
    (root / "baseline_comparison.json").write_text(json.dumps(scan.baseline_comparison, indent=2), encoding="utf-8")
    capture_log = Path(output_dir) / "packet_captures.json"
    if capture_log.exists():
        try:
            packet_captures = json.loads(capture_log.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            packet_captures = []
    else:
        packet_captures = scan.settings.get("packet_captures", [])
    (root / "packet_capture_metadata.json").write_text(json.dumps(packet_captures, indent=2), encoding="utf-8")

    network_config = {
        "dns_entries": scan.dns_entries,
        "interfaces": scan.interfaces,
        "firewall": scan.firewall,
        "routes": scan.routes,
    }
    (root / "network_configuration.json").write_text(json.dumps(network_config, indent=2), encoding="utf-8")
    return str(root)
