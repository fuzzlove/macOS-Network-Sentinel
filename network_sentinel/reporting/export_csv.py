from __future__ import annotations

import csv
from pathlib import Path

from network_sentinel.storage.models import ScanResult


def _write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = sorted({key for row in rows for key in row.keys()}) or ["empty"]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        if rows:
            writer.writerows(rows)


def export_csv_tables(scan: ScanResult, output_dir: str | Path) -> list[str]:
    directory = Path(output_dir)
    paths = [
        directory / "connections.csv",
        directory / "listeners.csv",
        directory / "findings.csv",
    ]
    _write_rows(paths[0], [item.to_dict() for item in scan.connections])
    _write_rows(paths[1], [item.to_dict() for item in scan.listeners])
    _write_rows(paths[2], [item.to_dict() for item in scan.findings])
    return [str(path) for path in paths]
