from __future__ import annotations

from pathlib import Path
import json

from PySide6.QtCore import QProcess
from PySide6.QtWidgets import QComboBox, QFileDialog, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget

from network_sentinel.collectors.packet_capture import build_tcpdump_command, tcpdump_available
from network_sentinel.utils.hashing import sha256_file
from network_sentinel.utils.timestamps import now_iso


class PacketCapturePanel(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.process: QProcess | None = None
        self.output_path = ""
        self.capture_started = ""
        self.capture_command: list[str] = []
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Optional bounded packet capture. Requires explicit confirmation and may require admin privileges."))
        self.interface = QComboBox()
        self.interface.addItems(["any", "en0", "en1", "lo0"])
        self.duration = QComboBox()
        self.duration.addItems(["30 seconds", "60 seconds", "5 minutes"])
        self.output = QLabel(str(Path("reports").resolve()))
        choose = QPushButton("Choose Output Folder")
        choose.clicked.connect(self.choose_folder)
        self.start = QPushButton("Start Capture")
        self.stop = QPushButton("Stop Capture")
        self.status = QLabel("Idle")
        self.start.clicked.connect(self.start_capture)
        self.stop.clicked.connect(self.stop_capture)
        layout.addWidget(QLabel("Interface"))
        layout.addWidget(self.interface)
        layout.addWidget(QLabel("Duration"))
        layout.addWidget(self.duration)
        layout.addWidget(self.output)
        layout.addWidget(choose)
        layout.addWidget(self.start)
        layout.addWidget(self.stop)
        layout.addWidget(self.status)
        layout.addStretch()

    def choose_folder(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Choose capture output folder", self.output.text())
        if directory:
            self.output.setText(directory)

    def _duration_seconds(self) -> int:
        text = self.duration.currentText()
        if text == "5 minutes":
            return 300
        return int(text.split()[0])

    def start_capture(self) -> None:
        if self.process and self.process.state() != QProcess.NotRunning:
            self.status.setText("Capture is already running.")
            return
        if not tcpdump_available():
            QMessageBox.warning(self, "tcpdump unavailable", "tcpdump was not found on this Mac.")
            return
        duration = self._duration_seconds()
        reply = QMessageBox.question(
            self,
            "Start packet capture",
            "This will run sudo tcpdump for a bounded duration. Admin authentication may be required. Continue?",
        )
        if reply != QMessageBox.Yes:
            return
        start = now_iso().replace(":", "").replace("-", "")
        self.output_path = str(Path(self.output.text()) / f"network_sentinel_capture_{start}.pcap")
        command = build_tcpdump_command(self.output_path, duration, self.interface.currentText())
        self.capture_started = now_iso()
        self.capture_command = command
        self.process = QProcess(self)
        self.process.finished.connect(self.capture_finished)
        self.process.start(command[0], command[1:])
        self.status.setText(f"Capture running for up to {duration} seconds.")

    def stop_capture(self) -> None:
        if self.process and self.process.state() != QProcess.NotRunning:
            self.process.terminate()
            self.status.setText("Stopping capture...")

    def capture_finished(self, *_args) -> None:
        digest = sha256_file(self.output_path)
        metadata_path = Path(self.output.text()) / "packet_captures.json"
        existing = []
        if metadata_path.exists():
            try:
                existing = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = []
        existing.append({
            "interface": self.interface.currentText(),
            "duration_seconds": self._duration_seconds(),
            "start_time": self.capture_started,
            "end_time": now_iso(),
            "pcap_path": self.output_path,
            "sha256": digest,
            "command": self.capture_command,
        })
        metadata_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
        self.status.setText(f"Capture complete: {self.output_path} SHA256={digest or 'unavailable'}")
