from __future__ import annotations

from PySide6.QtCore import QObject, Signal, Slot

from network_sentinel.app import run_scan
from network_sentinel.storage.database import SentinelDatabase
from network_sentinel.storage.models import ScanResult


class ScanWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, mode: str, database_path: str, baseline_name: str | None = None) -> None:
        super().__init__()
        self.mode = mode
        self.database_path = database_path
        self.baseline_name = baseline_name

    @Slot()
    def run(self) -> None:
        try:
            database = SentinelDatabase(self.database_path)
            scan = run_scan(
                self.mode,
                db=database,
                baseline_name=self.baseline_name,
                allowlist_path=str(database.path.parent / "allowlist.json"),
                settings_path=str(database.path.parent / "settings.json"),
            )
            self.finished.emit(scan)
        except Exception as exc:
            self.failed.emit(str(exc))
