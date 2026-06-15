from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHeaderView, QTableWidget, QTableWidgetItem

from PySide6.QtGui import QColor, QBrush

from network_sentinel.gui.connections_table import SeverityItem, style_severity_item
from network_sentinel.storage.models import Listener


class ListenersTable(QTableWidget):
    HEADERS = ["Severity", "Process", "PID", "User", "Protocol", "Local Address", "Port", "Service Guess", "Exposure", "Allowlisted", "Reason"]

    def __init__(self) -> None:
        super().__init__(0, len(self.HEADERS))
        self.setHorizontalHeaderLabels(self.HEADERS)
        self.setSortingEnabled(True)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.setEditTriggers(QTableWidget.NoEditTriggers)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.horizontalHeader().setStretchLastSection(True)
        self.verticalHeader().setVisible(False)

    def load_listeners(self, listeners: list[Listener]) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(len(listeners))
        for row, listener in enumerate(listeners):
            values = [listener.severity, listener.process, listener.pid or "", listener.user, listener.protocol, listener.local_address, listener.port, listener.service_guess, listener.exposure, "Yes" if listener.allowlisted else "No", listener.reason]
            for col, value in enumerate(values):
                item = SeverityItem(str(value)) if col == 0 else QTableWidgetItem(str(value))
                item.setData(Qt.UserRole, listener)
                if col == 0:
                    style_severity_item(item, listener.severity)
                if listener.allowlisted and col != 0:
                    item.setForeground(QBrush(QColor("#9ca3af")))
                self.setItem(row, col, item)
        self.setSortingEnabled(True)
        self.sortItems(0, Qt.AscendingOrder)

    def apply_filters(self, text: str = "", severity: str = "All", hide_allowlisted: bool = False) -> None:
        needle = text.lower().strip()
        for row in range(self.rowCount()):
            listener = self.item(row, 0).data(Qt.UserRole) if self.item(row, 0) else None
            if hide_allowlisted and getattr(listener, "allowlisted", False):
                self.setRowHidden(row, True)
                continue
            if severity != "All" and getattr(listener, "severity", "") != severity:
                self.setRowHidden(row, True)
                continue
            visible = not needle
            for col in range(self.columnCount()):
                item = self.item(row, col)
                if item and needle in item.text().lower():
                    visible = True
                    break
            self.setRowHidden(row, not visible)

    def sort_by_severity(self) -> None:
        self.sortItems(0, Qt.AscendingOrder)
