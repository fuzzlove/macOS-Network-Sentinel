from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from network_sentinel.storage.models import Connection, Finding, Listener, ScanResult


class SentinelDatabase:
    def __init__(self, path: str | Path = "reports/network_sentinel.sqlite3") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    hostname TEXT,
                    macos_version TEXT,
                    mode TEXT,
                    risk_score INTEGER,
                    summary_json TEXT
                );
                CREATE TABLE IF NOT EXISTS connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS listeners (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS process_metadata (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dns_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS interfaces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    created_at TEXT NOT NULL,
                    format TEXT NOT NULL,
                    path TEXT NOT NULL
                );
                """
            )

    def save_scan(self, scan: ScanResult) -> int:
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scans(timestamp, hostname, macos_version, mode, risk_score, summary_json) VALUES (?, ?, ?, ?, ?, ?)",
                (scan.timestamp, scan.hostname, scan.macos_version, scan.mode, scan.risk_score, json.dumps(scan.to_dict())),
            )
            scan_id = int(cursor.lastrowid)
            scan.scan_id = scan_id
            self._bulk_insert(conn, "connections", scan_id, [item.to_dict() for item in scan.connections])
            self._bulk_insert(conn, "listeners", scan_id, [item.to_dict() for item in scan.listeners])
            self._bulk_insert(conn, "findings", scan_id, [item.to_dict() for item in scan.findings])
            self._bulk_insert(conn, "process_metadata", scan_id, scan.process_metadata or scan.processes)
            self._bulk_insert(conn, "dns_entries", scan_id, scan.dns_entries)
            self._bulk_insert(conn, "interfaces", scan_id, scan.interfaces)
            return scan_id

    def _bulk_insert(self, conn: sqlite3.Connection, table: str, scan_id: int, items: list[dict[str, Any]]) -> None:
        conn.executemany(
            f"INSERT INTO {table}(scan_id, payload_json) VALUES (?, ?)",
            [(scan_id, json.dumps(item)) for item in items],
        )

    def create_baseline(self, name: str, scan: ScanResult) -> None:
        payload = {
            "connections": [item.to_dict() for item in scan.connections],
            "listeners": [item.to_dict() for item in scan.listeners],
            "created_from_scan_id": scan.scan_id,
        }
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO baselines(name, created_at, scan_id, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    created_at=excluded.created_at,
                    scan_id=excluded.scan_id,
                    payload_json=excluded.payload_json
                """,
                (name, scan.timestamp, scan.scan_id, json.dumps(payload)),
            )

    def list_baselines(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT name, created_at, scan_id FROM baselines ORDER BY created_at DESC").fetchall()
        return [dict(row) for row in rows]

    def load_baseline(self, name: str) -> tuple[list[Connection], list[Listener]]:
        with self.connect() as conn:
            row = conn.execute("SELECT payload_json FROM baselines WHERE name = ?", (name,)).fetchone()
        if not row:
            raise KeyError(f"Baseline not found: {name}")
        payload = json.loads(row["payload_json"])
        connections = [Connection(**item) for item in payload.get("connections", [])]
        listeners = [Listener(**item) for item in payload.get("listeners", [])]
        return connections, listeners

    def save_report(self, scan_id: int | None, created_at: str, report_format: str, path: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO reports(scan_id, created_at, format, path) VALUES (?, ?, ?, ?)",
                (scan_id, created_at, report_format, path),
            )
