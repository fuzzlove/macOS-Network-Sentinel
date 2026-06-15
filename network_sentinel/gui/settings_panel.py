from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QCheckBox, QComboBox, QLabel, QPushButton, QTextEdit, QVBoxLayout, QWidget

from network_sentinel import ORGANIZATION_WEBSITE, RELATED_TOOLS, SUITE_PRODUCT_NAME
from network_sentinel.detection.allowlist import load_user_allowlist, save_user_allowlist
from network_sentinel.detection.settings import load_settings, save_settings


class SettingsPanel(QWidget):
    def __init__(self, allowlist_path: str | Path = "reports/allowlist.json") -> None:
        super().__init__()
        self.allowlist_path = Path(allowlist_path)
        self.settings_path = self.allowlist_path.parent / "settings.json"
        self.settings = load_settings(self.settings_path)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("User Allowlist"))
        self.allowlist_editor = QTextEdit()
        self.allowlist_editor.setPlaceholderText("One process name per line, for example: Safari")
        self.allowlist_editor.setPlainText("\n".join(sorted(load_user_allowlist(self.allowlist_path))))
        self.save_button = QPushButton("Save Allowlist")
        self.save_button.clicked.connect(self.save_allowlist)
        self.status = QLabel("")
        layout.addWidget(self.allowlist_editor)
        layout.addWidget(self.save_button)
        layout.addWidget(self.status)
        layout.addWidget(QLabel("Trusted DNS Resolvers"))
        self.dns_editor = QTextEdit()
        self.dns_editor.setPlaceholderText("One resolver IP per line")
        self.dns_editor.setPlainText("\n".join(self.settings.get("trusted_dns_resolvers", [])))
        layout.addWidget(self.dns_editor)
        layout.addWidget(QLabel("Recently modified threshold"))
        self.threshold = QComboBox()
        self.threshold.addItems(["24 hours", "7 days", "30 days"])
        current_days = int(self.settings.get("recently_modified_threshold_days", 7))
        self.threshold.setCurrentText("24 hours" if current_days == 1 else f"{current_days} days")
        layout.addWidget(self.threshold)
        self.raw_output = QCheckBox("Include raw command output in evidence bundle")
        self.raw_output.setChecked(bool(self.settings.get("include_raw_command_output", True)))
        layout.addWidget(self.raw_output)
        self.save_settings_button = QPushButton("Save Detection / Evidence Settings")
        self.save_settings_button.clicked.connect(self.save_detection_settings)
        layout.addWidget(self.save_settings_button)
        label = QLabel(
            f"\nOrganization\n\n{SUITE_PRODUCT_NAME}\n{ORGANIZATION_WEBSITE}\n\n"
            + "\n".join(f"- {tool}" for tool in RELATED_TOOLS)
            + "\n\nFuture integrations will share severity, evidence bundles, host profiles, and report format."
        )
        label.setWordWrap(True)
        layout.addWidget(label)
        layout.addStretch()

    def save_allowlist(self) -> None:
        processes = {line.strip() for line in self.allowlist_editor.toPlainText().splitlines() if line.strip()}
        save_user_allowlist(processes, self.allowlist_path)
        self.status.setText(f"Saved {len(processes)} allowlisted process names.")

    def save_detection_settings(self) -> None:
        threshold_text = self.threshold.currentText()
        days = 1 if threshold_text == "24 hours" else int(threshold_text.split()[0])
        settings = {
            "trusted_dns_resolvers": [line.strip() for line in self.dns_editor.toPlainText().splitlines() if line.strip()],
            "recently_modified_threshold_days": days,
            "include_raw_command_output": self.raw_output.isChecked(),
        }
        save_settings(settings, self.settings_path)
        self.settings = load_settings(self.settings_path)
        self.status.setText("Saved detection and evidence settings.")
