from __future__ import annotations

from PySide6.QtWidgets import QFrame, QGridLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from network_sentinel.storage.models import ScanResult


class MetricCard(QFrame):
    def __init__(self, label: str) -> None:
        super().__init__()
        self.setObjectName("MetricCard")
        layout = QVBoxLayout(self)
        self.value = QLabel("0")
        self.value.setObjectName("MetricValue")
        self.label = QLabel(label)
        self.label.setObjectName("MetricLabel")
        layout.addWidget(self.value)
        layout.addWidget(self.label)


class Dashboard(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        self.cards = {
            "connections": MetricCard("Active Connections"),
            "listeners": MetricCard("Listening Ports"),
            "external": MetricCard("External IPs"),
            "suspicious": MetricCard("Suspicious Connections"),
            "new": MetricCard("New Since Baseline"),
            "dns": MetricCard("DNS Entries"),
            "interfaces": MetricCard("Local Network Interfaces"),
            "firewall": MetricCard("Firewall Status"),
        }
        grid = QGridLayout()
        for index, card in enumerate(self.cards.values()):
            grid.addWidget(card, index // 4, index % 4)
        layout.addLayout(grid)
        self.run_button = QPushButton("Run Scan")
        self.run_button.setObjectName("PrimaryButton")
        layout.addWidget(self.run_button)
        layout.addStretch()

    def update_scan(self, scan: ScanResult | None) -> None:
        if scan is None:
            return
        external_ips = {item.remote_address for item in scan.connections if item.remote_address and item.remote_address not in {"127.0.0.1", "::1", "localhost"}}
        suspicious = [item for item in scan.findings if item.severity in {"Critical", "High", "Medium"}]
        self.cards["connections"].value.setText(str(len(scan.connections)))
        self.cards["listeners"].value.setText(str(len(scan.listeners)))
        self.cards["external"].value.setText(str(len(external_ips)))
        self.cards["suspicious"].value.setText(str(len(suspicious)))
        self.cards["new"].value.setText(str(len(scan.baseline_comparison.get("new_connections", [])) + len(scan.baseline_comparison.get("new_listeners", []))))
        self.cards["dns"].value.setText(str(len(scan.dns_entries)))
        self.cards["interfaces"].value.setText(str(len(scan.interfaces)))
        self.cards["firewall"].value.setText(scan.firewall.get("global_state", "Unknown").replace("Firewall is ", ""))
