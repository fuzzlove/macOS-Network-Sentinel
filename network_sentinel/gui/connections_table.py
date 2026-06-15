from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QBrush
from PySide6.QtWidgets import QHeaderView, QTableWidget, QTableWidgetItem

from network_sentinel.storage.models import Connection, SEVERITY_ORDER

SEVERITY_COLORS = {
    "Critical": ("#7f1d1d", "#ffffff"),
    "High": ("#c2410c", "#ffffff"),
    "Medium": ("#facc15", "#111827"),
    "Low": ("#166534", "#dcfce7"),
    "Informational": ("#1d4ed8", "#dbeafe"),
}


class SeverityItem(QTableWidgetItem):
    def __lt__(self, other: QTableWidgetItem) -> bool:
        left = self.data(Qt.UserRole + 1)
        right = other.data(Qt.UserRole + 1)
        if left is not None and right is not None:
            return int(left) < int(right)
        return SEVERITY_ORDER.get(self.text(), 99) < SEVERITY_ORDER.get(other.text(), 99)


def style_severity_item(item: QTableWidgetItem, severity: str) -> None:
    background, foreground = SEVERITY_COLORS.get(severity, ("#374151", "#e5e7eb"))
    item.setBackground(QBrush(QColor(background)))
    item.setForeground(QBrush(QColor(foreground)))
    item.setTextAlignment(Qt.AlignCenter)
    item.setData(Qt.UserRole + 1, SEVERITY_ORDER.get(severity, 99))


class ConnectionsTable(QTableWidget):
    HEADERS = ["Severity", "Process", "PID", "User", "Protocol", "Local Address", "Local Port", "Remote Address", "Remote Port", "State", "Country / ASN", "First Seen", "Last Seen", "Allowlisted", "Reason"]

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

    def load_connections(self, connections: list[Connection]) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(len(connections))
        for row, conn in enumerate(connections):
            values = [conn.severity, conn.process, conn.pid or "", conn.user, conn.protocol, conn.local_address, conn.local_port, conn.remote_address, conn.remote_port, conn.state, conn.country_asn, conn.first_seen, conn.last_seen, "Yes" if conn.allowlisted else "No", conn.reason]
            for col, value in enumerate(values):
                item = SeverityItem(str(value)) if col == 0 else QTableWidgetItem(str(value))
                item.setData(Qt.UserRole, conn)
                if col == 0:
                    style_severity_item(item, conn.severity)
                if conn.allowlisted and col != 0:
                    item.setForeground(QBrush(QColor("#9ca3af")))
                self.setItem(row, col, item)
        self.setSortingEnabled(True)
        self.sortItems(0, Qt.AscendingOrder)

    def apply_filters(self, text: str = "", severity: str = "All", hide_allowlisted: bool = False) -> None:
        needle = text.lower().strip()
        for row in range(self.rowCount()):
            conn = self.item(row, 0).data(Qt.UserRole) if self.item(row, 0) else None
            if hide_allowlisted and getattr(conn, "allowlisted", False):
                self.setRowHidden(row, True)
                continue
            if severity != "All" and getattr(conn, "severity", "") != severity:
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

    def selected_connection(self) -> Connection | None:
        rows = self.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.item(rows[0].row(), 0)
        return item.data(Qt.UserRole) if item else None
