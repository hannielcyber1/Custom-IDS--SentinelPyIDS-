"""
SentinelPy IDS - Alert Correlation & Incident Models
Defines attack classifications and multi-stage correlated incidents.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Set, Dict, Any, Optional
import datetime
import uuid

ATTACK_PHASES = {
    "RECONNAISSANCE": "Reconnaissance & Scanning",
    "INITIAL_ACCESS": "Initial Access & Web Exploits",
    "EXECUTION": "Payload Execution & Shellcode",
    "CREDENTIAL_ACCESS": "Credential Access & Brute Force",
    "COMMAND_AND_CONTROL": "Command and Control (C2)",
    "LATERAL_MOVEMENT": "Lateral Movement & Internal Pivot",
    "EXFILTRATION": "Exfiltration & File Theft",
    "DENIAL_OF_SERVICE": "Denial of Service (DoS)",
    "GENERAL_THREAT": "Suspicious Activity",
}

@dataclass
class CorrelatedAlertSummary:
    event_id: str
    rule_id: str
    rule_name: str
    severity: str
    phase: str
    timestamp: str
    target_ip: str

@dataclass
class Incident:
    incident_id: str
    attacker_ip: str
    target_ips: List[str]
    phases: List[str]
    alerts: List[CorrelatedAlertSummary]
    severity: str = "medium"
    status: str = "active"
    first_seen: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    is_multi_stage: bool = False
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["alert_count"] = len(self.alerts)
        return data

    @property
    def alert_count(self) -> int:
        return len(self.alerts)
