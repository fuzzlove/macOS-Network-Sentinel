from network_sentinel.gui.main_window import MainWindow
from network_sentinel.gui.app_icon import configure_application_icon

import sys


def main() -> None:
    from PySide6.QtWidgets import QApplication

    app = QApplication(sys.argv)
    icon = configure_application_icon(app)
    window = MainWindow()
    window.setWindowIcon(icon)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
