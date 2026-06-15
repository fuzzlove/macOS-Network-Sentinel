from __future__ import annotations

from pathlib import Path
import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget

from network_sentinel.reporting.export_comparison import export_baseline_comparison, export_comparison_table
from network_sentinel.storage.database import SentinelDatabase
from network_sentinel.storage.models import ScanResult


class HistoryPanel(QWidget):
    def __init__(self, db: SentinelDatabase) -> None:
        super().__init__()
        self.db = db
        self.scan: ScanResult | None = None
        layout = QVBoxLayout(self)
        row = QHBoxLayout()
        self.name = QLineEdit()
        self.name.setPlaceholderText("Baseline name")
        self.create_button = QPushButton("Create Baseline")
        row.addWidget(self.name)
        row.addWidget(self.create_button)
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.summary = QLabel("Run Compare Against Baseline to populate structured comparison results.")
        self.summary.setWordWrap(True)
        self.export_button = QPushButton("Export Baseline Comparison")
        self.export_button.clicked.connect(self.export_comparison)
        self.tabs = QTabWidget()
        layout.addLayout(row)
        layout.addWidget(QLabel("Baselines"))
        layout.addWidget(self.output)
        layout.addWidget(self.summary)
        layout.addWidget(self.export_button)
        layout.addWidget(self.tabs)
        self.create_button.clicked.connect(self.create_baseline)
        self.refresh()

    def set_scan(self, scan: ScanResult | None) -> None:
        self.scan = scan
        self.populate_comparison()

    def create_baseline(self) -> None:
        if not self.scan:
            self.output.setText("Run a scan before creating a baseline.")
            return
        name = self.name.text().strip() or "default"
        self.db.create_baseline(name, self.scan)
        self.refresh(f"Baseline '{name}' saved.\n\n")

    def refresh(self, prefix: str = "") -> None:
        baselines = self.db.list_baselines()
        lines = [f"{item['name']} - {item['created_at']} (scan {item['scan_id']})" for item in baselines]
        self.output.setText(prefix + ("\n".join(lines) if lines else "No baselines yet."))

    def populate_comparison(self) -> None:
        self.tabs.clear()
        if not self.scan or not self.scan.baseline_comparison:
            self.summary.setText("Run Compare Against Baseline to populate structured comparison results.")
            return
        comparison = self.scan.baseline_comparison
        total_changes = sum(len(comparison.get(key, [])) for key in [
            "new_connections",
            "removed_connections",
            "changed_connections",
            "new_listeners",
            "removed_listeners",
            "changed_listeners",
            "new_external_processes",
        ])
        top_changes = []
        for key in ("changed_listeners", "new_listeners", "new_external_connections", "removed_listeners", "removed_connections"):
            for item in comparison.get(key, [])[:5]:
                top_changes.append(f"{key}: {item}")
                if len(top_changes) == 5:
                    break
            if len(top_changes) == 5:
                break
        self.summary.setText(
            f"Current scan: {self.scan.timestamp}\n"
            f"Hostname: {self.scan.hostname}\n"
            f"Total changes: {total_changes}\n"
            f"Risk score: {self.scan.risk_score}\n"
            f"Top changes:\n" + ("\n".join(top_changes) if top_changes else "No material changes.")
        )
        tables = {
            "New Connections": ("new_connections", "No new connections were observed compared to this baseline."),
            "Removed Connections": ("removed_connections", "No removed connections were observed compared to this baseline."),
            "Changed Connections": ("changed_connections", "No changed connections were observed compared to this baseline."),
            "New Listeners": ("new_listeners", "No new listeners were observed compared to this baseline."),
            "Removed Listeners": ("removed_listeners", "No removed listeners were observed compared to this baseline."),
            "Changed Listeners": ("changed_listeners", "No changed listeners were observed compared to this baseline."),
            "New External Processes": ("new_external_processes", "No new processes communicated externally compared to this baseline."),
        }
        for title, (key, empty) in tables.items():
            self.tabs.addTab(self._table_for(comparison.get(key, []), empty), title)

    def _table_for(self, rows: list, empty_text: str) -> QWidget:
        wrapper = QWidget()
        layout = QVBoxLayout(wrapper)
        search = QLineEdit()
        search.setPlaceholderText("Search/filter comparison rows")
        button_row = QHBoxLayout()
        export_csv = QPushButton("Export Visible CSV")
        export_json = QPushButton("Export Visible JSON")
        table = QTableWidget()
        normalized = [row if isinstance(row, dict) else {"process": row} for row in rows]
        fields = sorted({field for row in normalized for field in row}) if normalized else ["Status"]
        table.setColumnCount(len(fields))
        table.setHorizontalHeaderLabels(fields)
        table.setRowCount(len(normalized) or 1)
        if normalized:
            for r, row in enumerate(normalized):
                for c, field in enumerate(fields):
                    item = QTableWidgetItem(str(row.get(field, "")))
                    if field == "severity":
                        item.setData(Qt.UserRole + 1, row.get(field, ""))
                    table.setItem(r, c, item)
        else:
            table.setItem(0, 0, QTableWidgetItem(empty_text))
        table.setSortingEnabled(True)

        def apply_filter(text: str) -> None:
            needle = text.lower().strip()
            for r in range(table.rowCount()):
                visible = not needle
                for c in range(table.columnCount()):
                    item = table.item(r, c)
                    if item and needle in item.text().lower():
                        visible = True
                        break
                table.setRowHidden(r, not visible)

        search.textChanged.connect(apply_filter)
        export_csv.clicked.connect(lambda: self._export_visible_table(table, fields, "csv"))
        export_json.clicked.connect(lambda: self._export_visible_table(table, fields, "json"))
        layout.addWidget(search)
        button_row.addWidget(export_csv)
        button_row.addWidget(export_json)
        button_row.addStretch()
        layout.addLayout(button_row)
        layout.addWidget(table)
        return wrapper

    def _visible_rows(self, table: QTableWidget, fields: list[str]) -> list[dict]:
        rows = []
        for r in range(table.rowCount()):
            if table.isRowHidden(r):
                continue
            row = {}
            for c, field in enumerate(fields):
                item = table.item(r, c)
                row[field] = item.text() if item else ""
            if row and row != {"Status": ""}:
                rows.append(row)
        return rows

    def _export_visible_table(self, table: QTableWidget, fields: list[str], report_format: str) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Choose export folder", str(Path("reports").resolve()))
        if not directory:
            return
        rows = self._visible_rows(table, fields)
        suffix = f"comparison_rows_{self.scan.scan_id if self.scan else 'unknown'}"
        if report_format == "csv":
            path = export_comparison_table(rows, Path(directory) / f"{suffix}.csv")
        else:
            path = Path(directory) / f"{suffix}.json"
            path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
        QMessageBox.information(self, "Export complete", str(path))

    def export_comparison(self) -> None:
        if not self.scan or not self.scan.baseline_comparison:
            QMessageBox.information(self, "No comparison", "Run Compare Against Baseline before exporting.")
            return
        directory = QFileDialog.getExistingDirectory(self, "Choose export folder", str(Path("reports").resolve()))
        if not directory:
            return
        path = export_baseline_comparison(self.scan, Path(directory) / f"baseline_comparison_{self.scan.scan_id}.json")
        QMessageBox.information(self, "Export complete", path)
