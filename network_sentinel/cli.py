from __future__ import annotations

import argparse
from pathlib import Path

from network_sentinel.app import run_scan
from network_sentinel.reporting.export_csv import export_csv_tables
from network_sentinel.reporting.export_bundle import export_evidence_bundle
from network_sentinel.reporting.export_html import export_html
from network_sentinel.reporting.export_json import export_json
from network_sentinel.storage.database import SentinelDatabase
from network_sentinel.utils.timestamps import now_iso


def _safe_stamp(value: str) -> str:
    return value.replace(":", "").replace("-", "").replace("+", "_")


def command_scan(args: argparse.Namespace) -> None:
    db = SentinelDatabase(args.database)
    scan = run_scan(args.mode, db=db, baseline_name=args.baseline)
    print(f"Scan {scan.scan_id} complete: risk score {scan.risk_score}, {len(scan.findings)} findings")


def command_baseline_create(args: argparse.Namespace) -> None:
    db = SentinelDatabase(args.database)
    scan = run_scan("Baseline Scan", db=db)
    db.create_baseline(args.name, scan)
    print(f"Baseline '{args.name}' saved from scan {scan.scan_id}")


def command_compare(args: argparse.Namespace) -> None:
    db = SentinelDatabase(args.database)
    scan = run_scan("Compare Against Baseline", db=db, baseline_name=args.baseline)
    comparison = scan.baseline_comparison
    print(f"Compared scan {scan.scan_id} to baseline '{args.baseline}'")
    print(f"New connections: {len(comparison.get('new_connections', []))}")
    print(f"New external connections: {len(comparison.get('new_external_connections', []))}")
    print(f"New listeners: {len(comparison.get('new_listeners', []))}")


def command_export(args: argparse.Namespace) -> None:
    db = SentinelDatabase(args.database)
    scan = run_scan("Quick Scan", db=db)
    output = Path(args.output)
    stamp = _safe_stamp(scan.timestamp)
    if args.format == "json":
        path = export_json(scan, output / f"network_sentinel_{stamp}.json")
        db.save_report(scan.scan_id, now_iso(), "json", path)
        print(path)
    elif args.format == "html":
        path = export_html(scan, output / f"network_sentinel_{stamp}.html")
        db.save_report(scan.scan_id, now_iso(), "html", path)
        print(path)
    elif args.format == "csv":
        paths = export_csv_tables(scan, output / f"network_sentinel_{stamp}_csv")
        for path in paths:
            db.save_report(scan.scan_id, now_iso(), "csv", path)
            print(path)
    elif args.format == "bundle":
        path = export_evidence_bundle(scan, output)
        db.save_report(scan.scan_id, now_iso(), "bundle", path)
        print(path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="network-sentinel", description="macOS Network Sentinel CLI")
    parser.add_argument("--database", default="reports/network_sentinel.sqlite3", help="SQLite database path")
    subparsers = parser.add_subparsers(required=True)

    scan = subparsers.add_parser("scan", help="Run a network scan")
    scan.add_argument("--mode", default="Quick Scan", choices=["Quick Scan", "Deep Scan", "Baseline Scan", "Compare Against Baseline"])
    scan.add_argument("--baseline", help="Optional baseline name for comparison")
    scan.set_defaults(func=command_scan)

    baseline = subparsers.add_parser("baseline", help="Manage baselines")
    baseline_sub = baseline.add_subparsers(required=True)
    create = baseline_sub.add_parser("create", help="Create or replace a baseline")
    create.add_argument("--name", required=True)
    create.set_defaults(func=command_baseline_create)

    compare = subparsers.add_parser("compare", help="Compare current scan against a baseline")
    compare.add_argument("--baseline", required=True)
    compare.set_defaults(func=command_compare)

    export = subparsers.add_parser("export", help="Run a scan and export evidence")
    export.add_argument("--format", choices=["html", "json", "csv", "bundle"], required=True)
    export.add_argument("--output", default="reports")
    export.set_defaults(func=command_export)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
