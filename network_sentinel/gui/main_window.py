from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from network_sentinel import APP_NAME
from network_sentinel.gui.alerts_panel import AlertsPanel
from network_sentinel.gui.connections_table import ConnectionsTable
from network_sentinel.gui.dashboard import Dashboard
from network_sentinel.gui.history_panel import HistoryPanel
from network_sentinel.gui.listeners_table import ListenersTable
from network_sentinel.gui.packet_capture_panel import PacketCapturePanel
from network_sentinel.gui.process_panel import ProcessPanel
from network_sentinel.gui.settings_panel import SettingsPanel
from network_sentinel.gui.scan_worker import ScanWorker
from network_sentinel.reporting.export_bundle import export_evidence_bundle
from network_sentinel.reporting.export_html import export_html
from network_sentinel.reporting.export_json import export_json
from network_sentinel.storage.database import SentinelDatabase
from network_sentinel.storage.models import ScanResult
from network_sentinel.utils.timestamps import now_iso
from network_sentinel.gui.app_icon import application_icon


STYLE = """
QMainWindow, QWidget { background: #101419; color: #e7edf3; font-size: 13px; }
QListWidget { background: #121820; border: 0; padding: 8px; }
QListWidget::item { padding: 10px 12px; border-radius: 6px; }
QListWidget::item:selected { background: #2563eb; color: white; }
QTableWidget { background: #151b22; alternate-background-color: #121820; gridline-color: #283440; selection-background-color: #1d4ed8; }
QHeaderView::section { background: #1c2530; color: #b8c4d0; padding: 8px; border: 0; border-right: 1px solid #2b3643; }
QLineEdit, QComboBox { background: #151b22; color: #e7edf3; border: 1px solid #344253; border-radius: 6px; padding: 7px 9px; }
QPushButton { background: #1f2937; color: #e7edf3; border: 1px solid #3b4858; border-radius: 6px; padding: 8px 12px; }
QPushButton:hover { background: #2b3645; }
QPushButton#PrimaryButton { background: #2563eb; border-color: #2563eb; color: white; font-weight: 700; padding: 10px 16px; }
QFrame#MetricCard { background: #171e26; border: 1px solid #2a3542; border-radius: 8px; padding: 10px; }
QLabel#MetricValue { font-size: 28px; font-weight: 800; color: #ffffff; }
QLabel#MetricLabel { color: #9fb0c0; }
QProgressBar { border: 1px solid #344253; border-radius: 4px; text-align: center; }
QProgressBar::chunk { background: #2563eb; }
"""


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.db = SentinelDatabase()
        self.scan_thread: QThread | None = None
        self.scan_worker: ScanWorker | None = None
        self.scan: ScanResult | None = None
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(application_icon())
        self.resize(1440, 900)
        self.setStyleSheet(STYLE)

        root = QWidget()
        root_layout = QHBoxLayout(root)
        self.nav = QListWidget()
        self.nav.setFixedWidth(220)
        for label in ["Dashboard", "Live Connections", "Listening Services", "Process Detail", "Alerts", "Baselines", "Reports", "Packet Capture", "Settings"]:
            self.nav.addItem(QListWidgetItem(label))
        self.stack = QStackedWidget()

        self.dashboard = Dashboard()
        self.connections_table = ConnectionsTable()
        self.listeners_table = ListenersTable()
        self.process_panel = ProcessPanel()
        self.alerts_panel = AlertsPanel()
        self.history_panel = HistoryPanel(self.db)
        self.reports_page = self._build_reports_page()
        self.packet_capture_panel = PacketCapturePanel()
        self.settings_panel = SettingsPanel(self.db.path.parent / "allowlist.json")

        self.stack.addWidget(self.dashboard)
        self.stack.addWidget(self._wrap_with_filter(self.connections_table, "Filter connections"))
        self.stack.addWidget(self._wrap_with_filter(self.listeners_table, "Filter listeners"))
        self.stack.addWidget(self.process_panel)
        self.stack.addWidget(self.alerts_panel)
        self.stack.addWidget(self.history_panel)
        self.stack.addWidget(self.reports_page)
        self.stack.addWidget(self.packet_capture_panel)
        self.stack.addWidget(self.settings_panel)

        root_layout.addWidget(self.nav)
        root_layout.addWidget(self.stack, 1)
        self.setCentralWidget(root)
        self._build_toolbar()
        self._build_statusbar()

        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        self.dashboard.run_button.clicked.connect(self.run_scan_clicked)
        self.connections_table.itemSelectionChanged.connect(self.show_selected_connection)

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Scan")
        toolbar.setMovable(False)
        self.mode = QComboBox()
        self.mode.addItems(["Quick Scan", "Deep Scan", "Baseline Scan", "Compare Against Baseline"])
        self.baseline = QComboBox()
        self.baseline.setMinimumWidth(180)
        self.refresh_baselines()
        run_button = QPushButton("Run Scan")
        run_button.setObjectName("PrimaryButton")
        run_button.clicked.connect(self.run_scan_clicked)
        toolbar.addWidget(QLabel("Mode "))
        toolbar.addWidget(self.mode)
        toolbar.addWidget(QLabel(" Baseline "))
        toolbar.addWidget(self.baseline)
        toolbar.addWidget(run_button)
        self.addToolBar(toolbar)

    def _build_statusbar(self) -> None:
        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setFixedWidth(180)
        self.status = QStatusBar()
        self.status.showMessage("Ready. Run a scan to populate evidence.")
        self.status.addPermanentWidget(self.progress)
        self.setStatusBar(self.status)

    def _build_reports_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel("Export local evidence for incident response."))
        row = QHBoxLayout()
        html_button = QPushButton("Export HTML")
        json_button = QPushButton("Export JSON")
        bundle_button = QPushButton("Export Evidence Bundle")
        html_button.clicked.connect(lambda: self.export_report("html"))
        json_button.clicked.connect(lambda: self.export_report("json"))
        bundle_button.clicked.connect(lambda: self.export_report("bundle"))
        row.addWidget(html_button)
        row.addWidget(json_button)
        row.addWidget(bundle_button)
        row.addStretch()
        layout.addLayout(row)
        layout.addStretch()
        return page

    def _wrap_with_filter(self, table: QWidget, placeholder: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        controls = QHBoxLayout()
        search = QLineEdit()
        search.setPlaceholderText(placeholder)
        severity = QComboBox()
        severity.addItems(["All", "Critical", "High", "Medium", "Low", "Informational"])
        hide_allowlisted = QCheckBox("Hide Allowlisted")
        sort_button = QPushButton("Severity First")
        apply = lambda: self._filter_table(table, search.text(), severity.currentText(), hide_allowlisted.isChecked())
        search.textChanged.connect(lambda _text: apply())
        severity.currentTextChanged.connect(lambda _text: apply())
        hide_allowlisted.toggled.connect(lambda _checked: apply())
        sort_button.clicked.connect(lambda _checked=False, target=table: target.sort_by_severity() if hasattr(target, "sort_by_severity") else None)
        controls.addWidget(search, 1)
        controls.addWidget(QLabel("Severity"))
        controls.addWidget(severity)
        controls.addWidget(hide_allowlisted)
        controls.addWidget(sort_button)
        layout.addLayout(controls)
        layout.addWidget(table)
        return page

    def _filter_table(self, table: QWidget, text: str, severity: str = "All", hide_allowlisted: bool = False) -> None:
        if hasattr(table, "apply_filters"):
            table.apply_filters(text, severity, hide_allowlisted)
            return
        needle = text.lower().strip()
        if not hasattr(table, "rowCount"):
            return
        for row in range(table.rowCount()):
            visible = not needle
            for col in range(table.columnCount()):
                item = table.item(row, col)
                if item and needle in item.text().lower():
                    visible = True
                    break
            table.setRowHidden(row, not visible)

    def refresh_baselines(self) -> None:
        current = self.baseline.currentText() if hasattr(self, "baseline") else ""
        self.baseline.clear()
        self.baseline.addItem("")
        for item in self.db.list_baselines():
            self.baseline.addItem(item["name"])
        if current:
            index = self.baseline.findText(current)
            if index >= 0:
                self.baseline.setCurrentIndex(index)

    def run_scan_clicked(self) -> None:
        if self.scan_thread and self.scan_thread.isRunning():
            self.status.showMessage("A scan is already running.")
            return
        baseline = self.baseline.currentText() if self.mode.currentText() == "Compare Against Baseline" else None
        if self.mode.currentText() == "Compare Against Baseline" and not baseline:
            QMessageBox.information(self, "Baseline required", "Select a baseline before comparing.")
            return
        self.progress.setRange(0, 0)
        self.status.showMessage("Running scan...")
        self.scan_thread = QThread(self)
        self.scan_worker = ScanWorker(self.mode.currentText(), str(self.db.path), baseline)
        self.scan_worker.moveToThread(self.scan_thread)
        self.scan_thread.started.connect(self.scan_worker.run)
        self.scan_worker.finished.connect(self.scan_completed)
        self.scan_worker.failed.connect(self.scan_failed)
        self.scan_worker.finished.connect(self.scan_thread.quit)
        self.scan_worker.failed.connect(self.scan_thread.quit)
        self.scan_thread.finished.connect(self.scan_worker.deleteLater)
        self.scan_thread.finished.connect(self.scan_thread.deleteLater)
        self.scan_thread.start()

    def scan_completed(self, scan: ScanResult) -> None:
        self.scan = scan
        if self.mode.currentText() == "Baseline Scan":
            self.db.create_baseline("baseline-" + str(self.scan.scan_id), self.scan)
        self.update_views()
        message = f"Scan {self.scan.scan_id} complete. Risk score {self.scan.risk_score}. Findings: {len(self.scan.findings)}."
        if self.scan.errors:
            message += f" Collector warnings: {len(self.scan.errors)}."
        self.status.showMessage(message)
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        self.refresh_baselines()
        self.scan_thread = None
        self.scan_worker = None

    def scan_failed(self, message: str) -> None:
        QMessageBox.critical(self, "Scan failed", f"The scan could not complete: {message}")
        self.status.showMessage("Scan failed.")
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.refresh_baselines()
        self.scan_thread = None
        self.scan_worker = None

    def update_views(self) -> None:
        self.dashboard.update_scan(self.scan)
        self.connections_table.load_connections(self.scan.connections if self.scan else [])
        self.listeners_table.load_listeners(self.scan.listeners if self.scan else [])
        self.alerts_panel.update_scan(self.scan)
        self.history_panel.set_scan(self.scan)
        self.history_panel.refresh()

    def show_selected_connection(self) -> None:
        self.process_panel.show_connection(self.connections_table.selected_connection(), self.scan)

    def export_report(self, report_format: str) -> None:
        if not self.scan:
            QMessageBox.information(self, "No scan", "Run a scan before exporting a report.")
            return
        directory = QFileDialog.getExistingDirectory(self, "Choose export folder", str(Path("reports").resolve()))
        if not directory:
            return
        stamp = self.scan.timestamp.replace(":", "").replace("-", "").replace("+", "_")
        if report_format == "html":
            path = export_html(self.scan, Path(directory) / f"network_sentinel_{stamp}.html")
        elif report_format == "json":
            path = export_json(self.scan, Path(directory) / f"network_sentinel_{stamp}.json")
        else:
            path = export_evidence_bundle(self.scan, directory)
        self.db.save_report(self.scan.scan_id, now_iso(), report_format, path)
        self.status.showMessage(f"Exported {report_format.upper()} report: {path}")
        QMessageBox.information(self, "Export complete", path)
