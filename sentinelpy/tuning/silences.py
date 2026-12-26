"""
SentinelPy IDS - Silenced Alerts
Alerts the user chose to silence on the dashboard. They are kept in the alert database,
because the dashboard and the monitor are separate programs.
"""

import logging
import sqlite3
import time
from contextlib import closing
from typing import Any, Dict, List

from sentinelpy.alerts.models import AlertEvent

logger = logging.getLogger("sentinelpy.tuning")

SCOPES = ("rule", "source", "destination")


class SilenceStore:
    # An empty address means any address. NULL would defeat the UNIQUE constraint.
    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS silences (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id    TEXT NOT NULL,
        rule_name  TEXT NOT NULL,
        src_ip     TEXT NOT NULL DEFAULT '',
        dst_ip     TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        UNIQUE (rule_id, src_ip, dst_ip)
    )
    """

    def __init__(self, db_path: str, refresh_seconds: float = 2.0):
        self.db_path = db_path
        self.refresh_seconds = refresh_seconds
        self.silenced_count = 0
        self._execute(self._SCHEMA)
        self._known = self.list()
        self._loaded_at = time.monotonic()

    def _execute(self, sql: str, values=()) -> List[Dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path, timeout=5)) as conn, conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(sql, values)]

    def list(self) -> List[Dict[str, Any]]:
        return self._execute("SELECT * FROM silences ORDER BY id DESC")

    def add(self, alert: Dict[str, Any], scope: str) -> None:
        """Silences alerts like this one: from its source, to its destination, or all of its rule."""
        if scope not in SCOPES:
            raise ValueError("Unknown scope")
        src_ip = alert["src_ip"] if scope == "source" else ""
        dst_ip = alert["dst_ip"] if scope == "destination" else ""
        if scope != "rule" and not (src_ip or dst_ip):
            raise ValueError("The alert has no such address")  # would silence the whole rule
        self._execute(
            "INSERT OR IGNORE INTO silences (rule_id, rule_name, src_ip, dst_ip) VALUES (?, ?, ?, ?)",
            (alert["rule_id"], alert["rule_name"], src_ip, dst_ip))

    def remove(self, silence_id: int) -> None:
        self._execute("DELETE FROM silences WHERE id = ?", (silence_id,))

    def matches(self, alert: AlertEvent) -> bool:
        """Whether this alert is silenced. Changes made on the dashboard apply within seconds."""
        now = time.monotonic()
        if now - self._loaded_at >= self.refresh_seconds:
            self._loaded_at = now
            try:
                self._known = self.list()
            except sqlite3.Error as exc:
                logger.warning("Could not reload the silenced alerts, using the last known ones: %s", exc)
        return any(
            s["rule_id"] == alert.rule_id
            and s["src_ip"] in ("", alert.src_ip)
            and s["dst_ip"] in ("", alert.dst_ip)
            for s in self._known
        )
