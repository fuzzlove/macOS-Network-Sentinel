from __future__ import annotations

from PySide6.QtWidgets import QListWidget, QVBoxLayout, QWidget

from network_sentinel.storage.models import ScanResult


class AlertsPanel(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        self.list_widget = QListWidget()
        layout.addWidget(self.list_widget)

    def update_scan(self, scan: ScanResult | None) -> None:
        self.list_widget.clear()
        if not scan or not scan.findings:
            self.list_widget.addItem("No detections yet. Run a scan to generate findings.")
            return
        for finding in scan.findings:
            self.list_widget.addItem(f"{finding.severity}: {finding.title} - {finding.reason}")
