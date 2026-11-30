"""Zero-dependency SQLite persistence for scan history and baseline drift comparisons."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path.home() / ".portwatch" / "history.db"


class ScanHistoryStore:
    """Thread-safe SQLite store for saving, listing, and retrieving scan reports."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    target_input TEXT NOT NULL,
                    hosts_scanned INTEGER NOT NULL,
                    total_open_ports INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    duration_seconds REAL NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_scan(self, report: dict[str, Any]) -> int:
        """Persist a completed scan report and return its integer scan ID."""
        summary = report.get("summary", {})
        sev = summary.get("severity_counts", {})
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    timestamp_utc, target_input, hosts_scanned, total_open_ports,
                    critical_count, high_count, duration_seconds, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.get("timestamp_utc", ""),
                    report.get("target_input", ""),
                    int(summary.get("hosts_scanned", 0)),
                    int(summary.get("total_open_ports", 0)),
                    int(sev.get("Critical", 0)),
                    int(sev.get("High", 0)),
                    float(report.get("duration_seconds", 0.0)),
                    json.dumps(report),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_scans(self, limit: int = 25) -> list[dict[str, Any]]:
        """Return recent scan metadata ordered newest-first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp_utc, target_input, hosts_scanned,
                       total_open_ports, critical_count, high_count, duration_seconds
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        """Load a full saved scan report by its ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, report_json FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        if not row:
            return None
        report = json.loads(row["report_json"])
        report["scan_id"] = row["id"]
        return report
