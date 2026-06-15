from __future__ import annotations

import json
from pathlib import Path

from network_sentinel.storage.models import ScanResult


def export_json(scan: ScanResult, output_path: str | Path) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(scan.to_dict(), indent=2), encoding="utf-8")
    return str(path)
