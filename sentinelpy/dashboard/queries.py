"""
SentinelPy IDS - Dashboard Queries
Read-only views of the alert database for the web dashboard.
"""

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SEVERITIES = ("critical", "high", "medium", "low", "informational")
RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "all": None}
_BUCKET_SECONDS = (60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400, 7 * 86400, 30 * 86400)
_MAX_BUCKETS = 62

_COLUMNS = (
    "id, event_id, timestamp, rule_id, rule_name, detection_type, severity, src_ip, dst_ip, "
    "protocol, mitre_tactic, mitre_technique, classification, incident_id, attacker_ip"
)
_RANK = "CASE severity " + " ".join(
    f"WHEN '{name}' THEN {rank}" for rank, name in enumerate(SEVERITIES)
) + " ELSE 4 END"


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


@dataclass
class Filters:
    """What the visitor chose; applies to everything on the page."""
    time_range: str = "24h"
    severity: str = ""
    search: str = ""

    def where(self, now: float) -> Tuple[str, List[Any]]:
        conditions, values = ["1=1"], []
        seconds = RANGES.get(self.time_range)
        if seconds:
            conditions.append("timestamp >= ?")
            values.append(_iso(now - seconds))
        if self.severity == "serious":
            conditions.append("severity IN ('critical', 'high')")
        elif self.severity in SEVERITIES:
            conditions.append("severity = ?")
            values.append(self.severity)
        if self.search:
            escaped = self.search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            fields = ("rule_id", "rule_name", "src_ip", "dst_ip", "mitre_tactic", "incident_id")
            conditions.append("(" + " OR ".join(f"{f} LIKE ? ESCAPE '\\'" for f in fields) + ")")
            values += [f"%{escaped}%"] * len(fields)
        return " AND ".join(conditions), values


class DashboardQueries:
    def __init__(self, db_path: str):
        self._uri = Path(db_path).resolve().as_uri() + "?mode=ro"

    def _rows(self, sql: str, values=()) -> List[Dict[str, Any]]:
        with closing(sqlite3.connect(self._uri, uri=True, timeout=5)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(sql, values)]

    def overview(self, filters: Filters, tz_offset: int = 0, now: Optional[float] = None) -> Dict[str, Any]:
        now = time.time() if now is None else now
        where, values = filters.where(now)
        totals = self._rows(
            f"""SELECT COUNT(*) AS alerts, COUNT(DISTINCT src_ip) AS sources,
                       MIN(timestamp) AS first, MAX(timestamp) AS last
                FROM alerts WHERE {where}""", values)[0]
        by_severity = {name: 0 for name in SEVERITIES}
        for row in self._rows(f"SELECT severity, COUNT(*) AS n FROM alerts WHERE {where} GROUP BY 1", values):
            by_severity[row["severity"]] = row["n"]
        multi_stage = self._rows(f"SELECT COUNT(*) AS n FROM ({self._multi_stage(where)})", values)[0]["n"]
        return {
            "alerts": totals["alerts"],
            "sources": totals["sources"],
            "by_severity": by_severity,
            "multi_stage_incidents": multi_stage,
            "timeline": self._timeline(filters, where, values, totals, tz_offset, now),
            "top_rules": self._top("rule_id", where, values, "rule_name"),
            "top_sources": self._top("src_ip", where, values),
            "tactics": self._top("mitre_tactic", where, values),
        }

    @staticmethod
    def _multi_stage(where: str) -> str:
        return f"""SELECT incident_id FROM alerts
                   WHERE incident_id IN (SELECT incident_id FROM alerts WHERE {where})
                   GROUP BY incident_id HAVING COUNT(DISTINCT classification) > 1"""

    def _top(self, column: str, where: str, values: List[Any], label: str = "") -> List[Dict[str, Any]]:
        return self._rows(
            f"""SELECT {column} AS key, MAX({label or column}) AS label, COUNT(*) AS count
                FROM alerts WHERE {where} AND {column} IS NOT NULL AND {column} != ''
                GROUP BY {column} ORDER BY count DESC, key LIMIT 6""", values)

    def _timeline(self, filters, where, values, totals, tz_offset: int, now: float) -> Dict[str, Any]:
        """What happened in each time slot, with slots aligned to the visitor's time zone."""
        if not totals["alerts"]:
            return {"step": 0, "buckets": []}
        seconds = RANGES.get(filters.time_range)
        if seconds:
            start, end = now - seconds, now
        else:
            start, end = (datetime.fromisoformat(totals[k]).timestamp() for k in ("first", "last"))
        step = next(
            (s for s in _BUCKET_SECONDS if (end - start) / s + 1 <= _MAX_BUCKETS),
            int((end - start) / (_MAX_BUCKETS - 1)) + 1,
        )
        shift = -tz_offset * 60  # JavaScript counts minutes behind UTC
        first, last = (int((t + shift) // step) for t in (start, end))
        slots = {n: {"start": n * step - shift, "counts": dict.fromkeys(SEVERITIES, 0),
                     "sources": 0, "incidents": 0}
                 for n in range(first, last + 1)}
        slot = "(CAST(strftime('%s', timestamp) AS INTEGER) + ?) / ? AS slot"
        for row in self._rows(
            f"""SELECT {slot}, COUNT(DISTINCT src_ip) AS sources, COUNT(DISTINCT CASE
                    WHEN incident_id IN ({self._multi_stage(where)}) THEN incident_id END) AS incidents
                FROM alerts WHERE {where} GROUP BY 1""", [shift, step, *values, *values]):
            if row["slot"] in slots:
                slots[row["slot"]].update(sources=row["sources"], incidents=row["incidents"])
        for row in self._rows(
            f"SELECT {slot}, severity, COUNT(*) AS n FROM alerts WHERE {where} GROUP BY 1, 2", [shift, step, *values]):
            if row["slot"] in slots and row["severity"] in SEVERITIES:
                slots[row["slot"]]["counts"][row["severity"]] = row["n"]
        return {"step": step, "buckets": list(slots.values())}

    def alerts(self, filters: Filters, limit: int = 50, before: Optional[int] = None) -> List[Dict[str, Any]]:
        where, values = filters.where(time.time())
        if before:
            where += " AND id < ?"
            values.append(before)
        return self._rows(
            f"SELECT {_COLUMNS} FROM alerts WHERE {where} ORDER BY id DESC LIMIT ?",
            [*values, max(1, min(limit, 200))])

    def alert(self, alert_id: int) -> Optional[Dict[str, Any]]:
        rows = self._rows(f"SELECT {_COLUMNS}, sensor, evidence_json FROM alerts WHERE id = ?", [alert_id])
        if not rows:
            return None
        alert = rows[0]
        try:
            alert["evidence"] = json.loads(alert.pop("evidence_json"))
        except (TypeError, ValueError):
            alert["evidence"] = {}
        return alert

    def incidents(self, filters: Filters, limit: int = 20) -> List[Dict[str, Any]]:
        """
        Groups of at least two related alerts. The filters pick the incidents, but each one is
        described as a whole, including its alerts that do not match the filters.
        """
        where, values = filters.where(time.time())
        incidents = self._rows(
            # Alerts from older versions have no attacker_ip; incidents then went by src_ip
            f"""SELECT incident_id, COALESCE(attacker_ip, src_ip) AS attacker, COUNT(*) AS alerts,
                       COUNT(DISTINCT CASE WHEN attacker_ip = dst_ip THEN src_ip ELSE dst_ip END) AS targets,
                       MIN({_RANK}) AS severity, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
                FROM alerts WHERE incident_id IN (SELECT incident_id FROM alerts WHERE {where})
                GROUP BY incident_id HAVING COUNT(*) > 1 ORDER BY MAX(id) DESC LIMIT ?""", [*values, limit])
        marks = ",".join("?" * len(incidents))
        phases: Dict[str, List[str]] = {}
        for row in self._rows(
            f"""SELECT incident_id, classification FROM alerts WHERE incident_id IN ({marks})
                AND classification IS NOT NULL GROUP BY 1, 2 ORDER BY MIN(id)""",
            [i["incident_id"] for i in incidents]):
            phases.setdefault(row["incident_id"], []).append(row["classification"])
        for incident in incidents:
            incident["severity"] = SEVERITIES[incident["severity"]]
            incident["phases"] = phases.get(incident["incident_id"], [])
        return incidents

    def blocks(self) -> List[Dict[str, Any]]:
        """Active firewall blocks. The table only exists once the IPS has been used."""
        if not self._rows("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ips_blocks'"):
            return []
        rows = self._rows(
            "SELECT * FROM ips_blocks WHERE active = 1 AND expires_at > ? ORDER BY blocked_at DESC LIMIT 100",
            [_iso(time.time())])
        fields = ("ip", "reason", "rule_id", "blocked_at", "expires_at")
        return [{**{f: row[f] for f in fields}, "dry_run": bool(row.get("dry_run"))} for row in rows]
