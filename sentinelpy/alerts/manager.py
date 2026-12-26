"""
SentinelPy IDS - Alert Manager
Handles alert deduplication, severity grading, terminal visualization,
false positive suppression, MITRE ATT&CK attribution, attack classification,
and storage dispatch.
"""

import os
from typing import Dict, Any, Optional

from sentinelpy.alerts.models import AlertEvent
from sentinelpy.storage.database import DatabaseStorage
from sentinelpy.storage.jsonl_writer import JsonlWriter
from sentinelpy.alerts.email_notifier import EmailNotifier
from sentinelpy.alerts.webhook_notifier import WebhookNotifier
from sentinelpy.mitre.mapping import MitreMapper, get_default_mapper
from sentinelpy.tuning.silences import SilenceStore

# ANSI Terminal Colors
os.system("")
class TermColors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"

SEVERITY_COLORS = {
    "informational": TermColors.CYAN,
    "low": TermColors.BLUE,
    "medium": TermColors.YELLOW,
    "high": TermColors.RED,
    "critical": TermColors.RED + TermColors.BOLD
}

class AlertManager:
    def __init__(
        self,
        db_storage: DatabaseStorage,
        jsonl_writer: JsonlWriter,
        email_notifier: EmailNotifier,
        cooldown_seconds: float = 60.0,
        sensor_name: str = "sentinelpy-lab",
        webhook_notifier: Optional[WebhookNotifier] = None,
        suppression_engine: Optional[Any] = None,
        correlator: Optional[Any] = None,
        mitre_mapper: Optional[MitreMapper] = None,
        silences: Optional[SilenceStore] = None,
    ):
        self.db = db_storage
        self.writer = jsonl_writer
        self.notifier = email_notifier
        self.webhook = webhook_notifier
        self.cooldown_seconds = cooldown_seconds
        self.sensor_name = sensor_name
        self.suppression = suppression_engine
        self.silences = silences
        self.correlator = correlator
        self.mitre_mapper = mitre_mapper or get_default_mapper()
        
        # Deduplication cache: (rule_id, src_ip, dst_ip) -> last_alert_time
        self._last_alert_time: Dict[str, float] = {}

    def is_silenced(self, alert: AlertEvent) -> bool:
        """Whether the user silenced alerts like this one on the dashboard."""
        return self.silences is not None and self.silences.matches(alert)

    def emit(self, alert: AlertEvent) -> bool:
        """Processes, enriches, deduplicates, stores, and notifies on an alert."""
        # 1. Enrich with MITRE ATT&CK & Attack Classification if not already present
        if not alert.mitre_tactic or not alert.mitre_technique:
            rule_cat = (alert.evidence.get("rule_category") or "") if alert.evidence else ""
            tags = (alert.evidence.get("tags") or []) if alert.evidence else []
            mapping = self.mitre_mapper.get_mapping(
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                category=rule_cat,
                tags=tags,
            )
            alert.mitre_tactic_id = alert.mitre_tactic_id or mapping.tactic_id
            alert.mitre_tactic = alert.mitre_tactic or mapping.tactic
            alert.mitre_technique_id = alert.mitre_technique_id or mapping.technique_id
            alert.mitre_technique = alert.mitre_technique or mapping.technique

        if not alert.classification:
            if self.correlator:
                alert.classification = self.correlator.classify_attack_phase(alert)
            else:
                alert.classification = alert.mitre_tactic

        # 2. Check False Positive Suppression & Tuning
        if self.suppression:
            is_suppressed, reason = self.suppression.is_suppressed(alert)
            if is_suppressed:
                return False
        if self.is_silenced(alert):
            self.silences.silenced_count += 1
            return False

        # 3. Check cooldown to prevent alert flooding
        # Compare alert times, not the clock, so that replayed captures behave like live traffic
        now = alert.epoch
        dedup_key = f"{alert.rule_id}:{alert.src_ip}->{alert.dst_ip}"
        if abs(now - self._last_alert_time.get(dedup_key, float("-inf"))) < self.cooldown_seconds:
            return False
        if len(self._last_alert_time) >= 10000:  # bound memory
            self._last_alert_time = {
                k: t for k, t in self._last_alert_time.items() if now - t < self.cooldown_seconds
            }
        self._last_alert_time[dedup_key] = now

        # 4. Alert Correlation & Multi-Stage Attack Tracking
        incident = None
        escalated = False
        if self.correlator and alert.attacker_ip:
            incident, escalated = self.correlator.correlate(alert)

        # 5. Print formatted alert to Console
        if incident and incident.is_multi_stage and escalated:
            phase_flow = " -> ".join(incident.phases)
            print(f"{TermColors.RED}{TermColors.BOLD}[INCIDENT ESCALATION] Multi-Stage Attack Campaign: {incident.incident_id} [{phase_flow}] from {incident.attacker_ip}{TermColors.RESET}")

        color = SEVERITY_COLORS.get(alert.severity.lower(), TermColors.WHITE)
        sev_tag = f"[{alert.severity.upper()}]"
        print(f"{color}{TermColors.BOLD}[!] ALERT {sev_tag} {alert.rule_name} ({alert.rule_id}){TermColors.RESET}")
        print(f"    {TermColors.WHITE}Source:{TermColors.RESET} {alert.src_ip} -> {TermColors.WHITE}Target:{TermColors.RESET} {alert.dst_ip} ({alert.protocol.upper()})")
        if alert.attacker == "destination":
            print(f"    {TermColors.WHITE}Attacker:{TermColors.RESET} {alert.attacker_ip}")
        
        mitre_info = f"MITRE: {alert.mitre_tactic} ({alert.mitre_tactic_id}) / {alert.mitre_technique} ({alert.mitre_technique_id})"
        if alert.classification:
            mitre_info += f" | Phase: {alert.classification}"
        print(f"    {TermColors.CYAN}{mitre_info}{TermColors.RESET}")

        if alert.evidence:
            print(f"    {TermColors.WHITE}Evidence:{TermColors.RESET} {alert.evidence}")

        # 6. Persist to SQLite
        self.db.save_alert(alert)

        # 7. Stream to JSONL / Log file
        self.writer.write_alert(alert)

        # 8. Trigger Email Notification if high/medium severity or configured
        if alert.severity.lower() in ("medium", "high", "critical"):
            subject = f"[{alert.severity.upper()}] {alert.rule_name} from {alert.attacker_ip or alert.src_ip}"
            body = (
                f"SentinelPy Alert Triggered\n"
                f"===========================\n"
                f"Rule: {alert.rule_name} (ID: {alert.rule_id})\n"
                f"Type: {alert.detection_type}\n"
                f"Severity: {alert.severity.upper()}\n"
                f"Source: {alert.src_ip}\n"
                f"Destination: {alert.dst_ip}\n"
                f"Attacker: {alert.attacker_ip or 'unknown'}\n"
                f"Protocol: {alert.protocol}\n"
                f"MITRE ATT&CK: {alert.mitre_tactic} ({alert.mitre_tactic_id}) - {alert.mitre_technique} ({alert.mitre_technique_id})\n"
                f"Attack Phase: {alert.classification}\n"
                f"Timestamp: {alert.timestamp}\n"
                f"Evidence:\n{alert.evidence}\n"
            )
            self.notifier.send_notification(subject, body, alert_key=dedup_key)

        # 9. Webhook / Slack notification
        if self.webhook:
            self.webhook.send(alert)

        return True
