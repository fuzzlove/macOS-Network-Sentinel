from __future__ import annotations

import os
import sys

from PySide6.QtWidgets import QApplication

from network_sentinel.gui.connections_table import ConnectionsTable
from network_sentinel.storage.models import Connection


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


def test_connection_table_severity_coloring_and_sorting() -> None:
    _app()
    table = ConnectionsTable()
    table.load_connections([
        Connection(process="Safari", severity="Informational", allowlisted=True),
        Connection(process="nc", severity="Critical"),
        Connection(process="unknown", severity="High"),
    ])
    assert table.item(0, 0).text() == "Critical"
    assert table.item(0, 0).background().color().name() == "#7f1d1d"
    table.apply_filters(severity="High")
    assert table.isRowHidden(0)
    visible = [row for row in range(table.rowCount()) if not table.isRowHidden(row)]
    assert len(visible) == 1
    assert table.item(visible[0], 0).text() == "High"
