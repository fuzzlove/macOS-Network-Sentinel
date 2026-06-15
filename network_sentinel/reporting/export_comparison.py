from __future__ import annotations

import csv
import json
from pathlib import Path

from network_sentinel.storage.models import ScanResult


def export_baseline_comparison(scan: ScanResult, output_path: str | Path) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scan_id": scan.scan_id,
        "timestamp": scan.timestamp,
        "hostname": scan.hostname,
        "risk_score": scan.risk_score,
        "baseline_comparison": scan.baseline_comparison,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return str(path)


def export_comparison_table(rows: list[dict], output_path: str | Path) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = sorted({key for row in rows for key in row}) or ["empty"]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        if rows:
            writer.writerows(rows)
    return str(path)
