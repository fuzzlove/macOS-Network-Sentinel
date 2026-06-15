from __future__ import annotations

import sys

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from network_sentinel import APP_NAME
from network_sentinel.utils.resources import icon_png_path


def application_icon() -> QIcon:
    return QIcon(str(icon_png_path()))


def configure_application_icon(app: QApplication) -> QIcon:
    app.setApplicationName(APP_NAME)
    app.setDesktopFileName("macos-network-sentinel")
    icon = application_icon()
    app.setWindowIcon(icon)
    _set_macos_dock_icon(str(icon_png_path()))
    return icon


def _set_macos_dock_icon(path: str) -> None:
    if sys.platform != "darwin":
        return
    try:
        from AppKit import NSApplication, NSImage  # type: ignore

        image = NSImage.alloc().initWithContentsOfFile_(path)
        if image:
            NSApplication.sharedApplication().setApplicationIconImage_(image)
    except Exception:
        return
