"""
SentinelPy IDS - Real-time Alert Correlation & Attack Classification Engine
Aggregates isolated alert events into coherent attack campaigns and multi-stage incidents.
"""

import time
import uuid
import datetime
import threading
from typing import Dict, List, Optional, Tuple, Set
from sentinelpy.alerts.models import AlertEvent
from sentinelpy.correlation.models import Incident, CorrelatedAlertSummary, ATTACK_PHASES

class AlertCorrelator:
    """Correlates individual IDS alerts into contextual multi-stage attack incidents."""

    def __init__(self, window_seconds: float = 180.0, incident_threshold: int = 2):
        self.window_seconds: float = window_seconds
        self.incident_threshold: int = incident_threshold
        self._lock = threading.Lock()
        # attacker_ip -> Incident
        self._active_incidents: Dict[str, Incident] = {}
        self._last_event_time: Dict[str, float] = {}

    def classify_attack_phase(self, alert: AlertEvent) -> str:
        """Classifies an alert into a primary Cyber Kill-Chain attack phase."""
        if alert.mitre_tactic:
            tactic = alert.mitre_tactic.upper()
            if "RECONNAISSANCE" in tactic or "DISCOVERY" in tactic:
                return "RECONNAISSANCE"
            if "CREDENTIAL" in tactic:
                return "CREDENTIAL_ACCESS"
            if "INITIAL ACCESS" in tactic:
                return "INITIAL_ACCESS"
            if "EXECUTION" in tactic:
                return "EXECUTION"
            if "COMMAND AND CONTROL" in tactic:
                return "COMMAND_AND_CONTROL"
            if "EXFILTRATION" in tactic:
                return "EXFILTRATION"
            if "IMPACT" in tactic:
                return "DENIAL_OF_SERVICE"

        rule_cat = (alert.evidence.get("rule_category") or "").lower() if alert.evidence else ""
        rule_name = alert.rule_name.lower()

        if any(w in rule_name for w in ("scan", "sweep", "nmap", "probe", "icmp echo")):
            return "RECONNAISSANCE"
        if any(w in rule_name for w in ("login", "brute force", "passw", "auth")):
            return "CREDENTIAL_ACCESS"
        if any(w in rule_name for w in ("sql injection", "sqli", "traversal", "xss", "struts", "php")):
            return "INITIAL_ACCESS"
        if any(w in rule_name for w in ("shellcode", "exploit", "overflow", "eternalblue", "shellshock")):
            return "EXECUTION"
        if any(w in rule_name for w in ("backdoor", "c2", "cnc", "metasploit", "irc", "cobalt")):
            return "COMMAND_AND_CONTROL"
        if any(w in rule_name for w in ("extraction", "exfil", "file download")):
            return "EXFILTRATION"
        if any(w in rule_name for w in ("flood", "denial", "dos")):
            return "DENIAL_OF_SERVICE"

        return "GENERAL_THREAT"

    def correlate(self, alert: AlertEvent) -> Tuple[Incident, bool]:
        """
        Correlates an alert into an active incident for the attacker IP, which for evidence
        found in a reply is the receiver. The alert must have an attacker.
        Returns: (Incident, is_new_or_escalated)
        """
        now = alert.epoch
        attacker, target = alert.attacker_ip, alert.target_ip
        phase = self.classify_attack_phase(alert)

        with self._lock:
            # Purge expired incidents
            self._purge_expired_locked(now)

            incident = self._active_incidents.get(attacker)
            is_new = False
            prev_phase_count = 0

            if incident is None:
                is_new = True
                inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
                incident = Incident(
                    incident_id=inc_id,
                    attacker_ip=attacker,
                    target_ips=[target],
                    phases=[phase],
                    alerts=[],
                    severity=alert.severity,
                    first_seen=alert.timestamp,
                    last_seen=alert.timestamp,
                )
                self._active_incidents[attacker] = incident
            else:
                prev_phase_count = len(incident.phases)
                if target not in incident.target_ips:
                    incident.target_ips.append(target)
                if phase not in incident.phases:
                    incident.phases.append(phase)
                incident.last_seen = alert.timestamp

            self._last_event_time[attacker] = now

            # Append alert summary
            summary = CorrelatedAlertSummary(
                event_id=alert.event_id,
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                severity=alert.severity,
                phase=phase,
                timestamp=alert.timestamp,
                target_ip=target
            )
            incident.alerts.append(summary)

            # Check for multi-stage escalation
            if len(incident.phases) >= 2:
                incident.is_multi_stage = True
                # Multi-stage attack automatically escalates to high or critical
                if incident.severity in ("low", "informational"):
                    incident.severity = "high"
                elif incident.severity == "medium":
                    incident.severity = "high"

            if len(incident.alerts) >= 5 and incident.severity != "critical":
                incident.severity = "critical"

            # Build human-readable SOC summary
            phase_flow = " -> ".join(incident.phases)
            target_str = f"{len(incident.target_ips)} target(s)"
            if incident.is_multi_stage:
                incident.summary = f"Multi-Stage Attack Campaign: {phase_flow} from {attacker} against {target_str} ({len(incident.alerts)} alerts)"
            else:
                incident.summary = f"Correlated {incident.phases[0]} from {attacker} against {target_str} ({len(incident.alerts)} alerts)"

            # Attach correlation metadata to alert evidence
            if alert.evidence is None:
                alert.evidence = {}
            alert.evidence["incident_id"] = incident.incident_id
            alert.evidence["attack_phase"] = phase
            alert.evidence["incident_alert_count"] = len(incident.alerts)
            alert.evidence["is_multi_stage"] = incident.is_multi_stage
            alert.classification = phase

            # Escalation triggered if new phase detected or reached threshold
            escalated = (len(incident.phases) > prev_phase_count and incident.is_multi_stage) or (len(incident.alerts) == self.incident_threshold)

            return incident, (is_new or escalated)

    def _purge_expired_locked(self, now: float) -> None:
        expired = [ip for ip, t in self._last_event_time.items() if now - t > self.window_seconds]
        for ip in expired:
            self._active_incidents.pop(ip, None)
            self._last_event_time.pop(ip, None)

    def get_active_incidents(self) -> List[Incident]:
        with self._lock:
            self._purge_expired_locked(time.time())
            return list(self._active_incidents.values())

    def get_incident_by_attacker(self, ip: str) -> Optional[Incident]:
        with self._lock:
            self._purge_expired_locked(time.time())
            return self._active_incidents.get(ip)

    def active_incident_count(self) -> int:
        with self._lock:
            self._purge_expired_locked(time.time())
            return len(self._active_incidents)
