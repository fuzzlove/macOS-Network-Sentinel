from __future__ import annotations

from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from network_sentinel.storage.models import Connection, ScanResult


class ProcessPanel(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        self.content = QLabel("Select a connection to inspect process details.")
        self.content.setWordWrap(True)
        self.content.setTextInteractionFlags(self.content.textInteractionFlags())
        layout.addWidget(self.content)
        layout.addStretch()

    def show_connection(self, connection: Connection | None, scan: ScanResult | None) -> None:
        if not connection:
            self.content.setText("Select a connection to inspect process details.")
            return
        proc = next((item for item in (scan.processes if scan else []) if item.get("pid") == connection.pid), {})
        meta = next((item for item in (scan.process_metadata if scan else []) if item.get("pid") == connection.pid), {})
        path = connection.binary_path or proc.get("binary_path", "")
        related = [item for item in (scan.connections if scan else []) if item.pid == connection.pid]
        text = (
            f"Process: {connection.process}\n"
            f"PID: {connection.pid}\n"
            f"User: {connection.user}\n"
            f"Binary path: {path or meta.get('executable_path') or 'Unknown'}\n"
            f"Command line: {meta.get('command_line') or proc.get('command', 'Unknown')}\n"
            f"Parent PID: {meta.get('ppid') or proc.get('ppid', 'Unknown')}\n"
            f"Parent process: {meta.get('parent_process_name') or 'Unknown'}\n"
            f"Code signing: {meta.get('code_signing_status', 'Unknown')}\n"
            f"Team ID: {meta.get('team_identifier') or 'Unavailable'}\n"
            f"SHA-256: {meta.get('sha256') or 'Unavailable'}\n"
            f"File modified: {meta.get('file_modified') or 'Unknown'}\n"
            f"Path risk: {meta.get('path_risk') or 'Unknown'}\n"
            f"First seen: {meta.get('first_seen') or connection.first_seen or 'Unknown'}\n"
            f"Last seen: {meta.get('last_seen') or connection.last_seen or 'Unknown'}\n\n"
            f"Related connections: {len(related)}\n"
            f"Risk explanation: {connection.reason or 'No elevated risk assigned.'}\n"
            "Recommended next step: Review the process owner, binary location, destination, and whether this activity is expected."
        )
        self.content.setText(text)
