"""
SentinelPy IDS - SQLite Storage Adapter
Provides persistent, indexed event storage for SOC historical querying.
"""

import sqlite3
import json
import threading
from typing import List, Dict, Any, Optional
from sentinelpy.alerts.models import AlertEvent

class DatabaseStorage:
    def __init__(self, db_path: str = "sentinelpy.db"):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE,
                    timestamp TEXT,
                    rule_id TEXT,
                    rule_name TEXT,
                    detection_type TEXT,
                    severity TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    protocol TEXT,
                    evidence_json TEXT,
                    sensor TEXT,
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    classification TEXT,
                    incident_id TEXT,
                    attacker_ip TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts (src_ip);")

            # Migration check for existing SQLite databases
            cursor.execute("PRAGMA table_info(alerts)")
            existing_cols = {row[1] for row in cursor.fetchall()}
            for col_name, col_type in (
                ("mitre_tactic", "TEXT"),
                ("mitre_technique", "TEXT"),
                ("classification", "TEXT"),
                ("incident_id", "TEXT"),
                ("attacker_ip", "TEXT"),
            ):
                if col_name not in existing_cols:
                    try:
                        cursor.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_type};")
                    except sqlite3.OperationalError:
                        pass
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts (incident_id);")

            conn.commit()
            conn.close()

    def save_alert(self, alert: AlertEvent):
        incident_id = (alert.evidence.get("incident_id") if alert.evidence else None)
        with self._lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR IGNORE INTO alerts (
                    event_id, timestamp, rule_id, rule_name,
                    detection_type, severity, src_ip, dst_ip,
                    protocol, evidence_json, sensor,
                    mitre_tactic, mitre_technique, classification, incident_id, attacker_ip
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.event_id,
                alert.timestamp,
                alert.rule_id,
                alert.rule_name,
                alert.detection_type,
                alert.severity,
                alert.src_ip,
                alert.dst_ip,
                alert.protocol,
                json.dumps(alert.evidence),
                alert.sensor,
                alert.mitre_tactic,
                alert.mitre_technique,
                alert.classification,
                incident_id,
                alert.attacker_ip
            ))
            conn.commit()
            conn.close()

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, event_id, timestamp, rule_id, rule_name,
                       detection_type, severity, src_ip, dst_ip, protocol,
                       evidence_json, sensor, mitre_tactic, mitre_technique,
                       classification, incident_id, attacker_ip
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            results = []
            for r in rows:
                item = dict(r)
                try:
                    item["evidence"] = json.loads(item["evidence_json"])
                except Exception:
                    item["evidence"] = {}
                results.append(item)
            conn.close()
            return results

    def get_recent_incidents(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                SELECT incident_id,
                       -- alerts from older versions have no attacker_ip
                       COALESCE(attacker_ip, src_ip) as attacker_ip,
                       COUNT(*) as alert_count,
                       GROUP_CONCAT(DISTINCT classification) as phases,
                       MIN(timestamp) as first_seen,
                       MAX(timestamp) as last_seen,
                       MAX(CASE 
                           WHEN severity = 'critical' THEN 4
                           WHEN severity = 'high' THEN 3
                           WHEN severity = 'medium' THEN 2
                           WHEN severity = 'low' THEN 1
                           ELSE 0 END) as max_sev_rank
                FROM alerts
                WHERE incident_id IS NOT NULL AND incident_id != ''
                GROUP BY incident_id
                ORDER BY MAX(id) DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            rank_map = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "informational"}
            results = []
            for r in rows:
                item = dict(r)
                item["severity"] = rank_map.get(item["max_sev_rank"], "informational")
                results.append(item)
            conn.close()
            return results

    def purge_older_than(self, days: int) -> int:
        """Deletes alerts recorded more than `days` days ago. Returns how many."""
        # created_at, because alerts from replayed captures carry the old capture time
        with self._lock:
            conn = self._get_connection()
            cursor = conn.execute(
                "DELETE FROM alerts WHERE created_at < datetime('now', ?)", (f"-{int(days)} days",)
            )
            conn.commit()
            conn.close()
            return cursor.rowcount

    def get_alert_count(self) -> int:
        with self._lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM alerts;")
            count = cursor.fetchone()[0]
            conn.close()
            return count
