"""
SentinelPy IDS - Next Level Enterprise Feature Test Suite
Covers:
  1. MITRE ATT&CK Mapping
  2. False Positive Tuning & Suppression Engine
  3. Alert Correlation & Attack Classification Engine
  4. Automatic IP Reputation Enrichment & Threat Intelligence
  5. SQLite Schema & SOC Querying
"""

import os
import time
import pytest
from unittest.mock import MagicMock

from sentinelpy.alerts.models import AlertEvent
from sentinelpy.mitre.mapping import MitreMapper, get_default_mapper
from sentinelpy.mitre.models import MitreAttack
from sentinelpy.tuning.suppression import SuppressionEngine
from sentinelpy.tuning.models import TuningConfig, RuleSuppressionRule, PortWhitelistEntry
from sentinelpy.correlation.correlator import AlertCorrelator
from sentinelpy.correlation.models import Incident
from sentinelpy.enrichment.ip_reputation import IPReputationChecker, IPReputationResult, is_private_ip
from sentinelpy.alerts.manager import AlertManager
from sentinelpy.storage.database import DatabaseStorage
from sentinelpy.storage.jsonl_writer import JsonlWriter
from sentinelpy.alerts.email_notifier import EmailNotifier


# ======================================================================
# 1. MITRE ATT&CK Mapping Tests
# ======================================================================
def test_mitre_mapper_explicit_rule_ids():
    mapper = get_default_mapper()

    # Native rule mapping
    m_ssh = mapper.get_mapping("SPY-1002")
    assert m_ssh.tactic_id == "TA0007"
    assert m_ssh.tactic == "Discovery"
    assert m_ssh.technique_id == "T1046"

    # Behavioral rule mapping
    m_arp = mapper.get_mapping("SPY-B1003")
    assert m_arp.tactic_id == "TA0006"
    assert m_arp.tactic == "Credential Access"
    assert m_arp.technique_id == "T1557.002"

    # Threat intel rule mapping
    m_ti = mapper.get_mapping("SNT-THREAT-INTEL-001")
    assert m_ti.tactic_id == "TA0011"
    assert m_ti.tactic == "Command and Control"


def test_mitre_mapper_classtype_and_heuristics():
    mapper = MitreMapper()

    # Snort classtype tag match
    m_web = mapper.get_mapping(
        rule_id="SNT-CUSTOM-99",
        rule_name="Custom Web Exploit",
        tags=["classtype:web-application-attack"]
    )
    assert m_web.tactic_id == "TA0001"
    assert m_web.tactic == "Initial Access"
    assert m_web.technique_id == "T1190"

    # Keyword heuristic for brute force
    m_bf = mapper.get_mapping(
        rule_id="UNKNOWN-001",
        rule_name="SSH Brute Force Dictionary Login"
    )
    assert m_bf.tactic_id == "TA0006"
    assert m_bf.tactic == "Credential Access"

    # Keyword heuristic for exploit
    m_exp = mapper.get_mapping(
        rule_id="UNKNOWN-002",
        rule_name="Remote Kernel Overflow Exploit"
    )
    assert m_exp.tactic_id == "TA0002"
    assert m_exp.tactic == "Execution"


# ======================================================================
# 2. False Positive Tuning & Suppression Tests
# ======================================================================
def test_suppression_ip_and_subnet_whitelisting():
    engine = SuppressionEngine({
        "enabled": True,
        "min_severity": "informational",
        "ip_whitelist": [
            "10.0.0.50",          # Exact IP
            "192.168.100.0/24",   # Subnet
        ],
    })

    # Benign alert from whitelisted exact IP
    alert1 = AlertEvent(
        rule_id="SPY-1002",
        rule_name="TCP SYN to SSH",
        detection_type="signature",
        severity="low",
        src_ip="10.0.0.50",
        dst_ip="192.168.1.1",
        protocol="tcp",
    )
    suppressed, reason = engine.is_suppressed(alert1)
    assert suppressed is True
    assert "whitelist" in reason.lower()

    # Alert from whitelisted subnet
    alert2 = AlertEvent(
        rule_id="SPY-1005",
        rule_name="Web Exploit Attempt",
        detection_type="signature",
        severity="high",
        src_ip="192.168.100.42",
        dst_ip="192.168.1.1",
        protocol="tcp",
    )
    suppressed, _ = engine.is_suppressed(alert2)
    assert suppressed is True

    # Alert from non-whitelisted IP
    alert3 = AlertEvent(
        rule_id="SPY-1005",
        rule_name="Web Exploit Attempt",
        detection_type="signature",
        severity="high",
        src_ip="203.0.113.10",
        dst_ip="192.168.1.1",
        protocol="tcp",
    )
    suppressed, _ = engine.is_suppressed(alert3)
    assert suppressed is False


def test_suppression_rule_and_severity_threshold():
    engine = SuppressionEngine({
        "enabled": True,
        "min_severity": "medium",
        "rule_suppressions": [
            {
                "rule_id": "SPY-1006",
                "src_ip": "192.168.1.200",
                "comment": "Internal CI/CD build server"
            }
        ],
        "port_whitelists": [
            {"port": 8080, "protocol": "tcp", "comment": "Dev test API"}
        ]
    })

    # Alert below min_severity (low < medium)
    alert_low = AlertEvent(
        rule_id="SPY-1001",
        rule_name="ICMP Ping",
        detection_type="signature",
        severity="low",
        src_ip="198.51.100.1",
        dst_ip="192.168.1.1",
        protocol="icmp",
    )
    suppressed, reason = engine.is_suppressed(alert_low)
    assert suppressed is True
    assert "minimum threshold" in reason.lower()

    # Rule-specific suppression match
    alert_rule_supp = AlertEvent(
        rule_id="SPY-1006",
        rule_name="PE Download",
        detection_type="signature",
        severity="high",
        src_ip="192.168.1.200",
        dst_ip="192.168.1.1",
        protocol="tcp",
    )
    suppressed, reason = engine.is_suppressed(alert_rule_supp)
    assert suppressed is True
    assert "Internal CI/CD build server" in reason

    # Rule-specific suppression non-match (different source IP)
    alert_rule_nosupp = AlertEvent(
        rule_id="SPY-1006",
        rule_name="PE Download",
        detection_type="signature",
        severity="high",
        src_ip="203.0.113.99",
        dst_ip="192.168.1.1",
        protocol="tcp",
    )
    suppressed, _ = engine.is_suppressed(alert_rule_nosupp)
    assert suppressed is False

    # Port whitelist match
    alert_port = AlertEvent(
        rule_id="SPY-1007",
        rule_name="HTTP Probe",
        detection_type="signature",
        severity="high",
        src_ip="203.0.113.99",
        dst_ip="192.168.1.1",
        protocol="tcp",
        evidence={"target_port": 8080}
    )
    suppressed, reason = engine.is_suppressed(alert_port)
    assert suppressed is True
    assert "port whitelist" in reason.lower()


# ======================================================================
# 3. Alert Correlation & Attack Classification Tests
# ======================================================================
def test_correlation_multi_stage_campaign_escalation():
    correlator = AlertCorrelator(window_seconds=120.0, incident_threshold=2)

    attacker = "198.51.100.55"
    target = "192.168.1.10"

    # Step 1: Reconnaissance Alert
    alert1 = AlertEvent(
        rule_id="SPY-1002",
        rule_name="TCP Port Scan Probe",
        detection_type="signature",
        severity="low",
        src_ip=attacker,
        dst_ip=target,
        protocol="tcp",
        mitre_tactic="Reconnaissance",
    )
    inc1, is_new1 = correlator.correlate(alert1)
    assert is_new1 is True
    assert inc1.attacker_ip == attacker
    assert inc1.phases == ["RECONNAISSANCE"]
    assert inc1.is_multi_stage is False
    assert alert1.evidence["incident_id"] == inc1.incident_id

    # Step 2: Web Exploit Alert (Initial Access) -> Triggers Multi-Stage Escalation!
    alert2 = AlertEvent(
        rule_id="SPY-1005",
        rule_name="SQL Injection Attack",
        detection_type="signature",
        severity="high",
        src_ip=attacker,
        dst_ip=target,
        protocol="tcp",
        mitre_tactic="Initial Access",
    )
    inc2, escalated2 = correlator.correlate(alert2)
    assert inc2.incident_id == inc1.incident_id
    assert inc2.is_multi_stage is True
    assert "RECONNAISSANCE" in inc2.phases
    assert "INITIAL_ACCESS" in inc2.phases
    assert escalated2 is True
    assert inc2.severity in ("high", "critical")
    assert alert2.evidence["is_multi_stage"] is True
    assert "Multi-Stage Attack Campaign" in inc2.summary


def test_correlation_sliding_window_expiration():
    correlator = AlertCorrelator(window_seconds=0.05, incident_threshold=2)

    alert = AlertEvent(
        rule_id="SPY-1001",
        rule_name="Ping Sweep",
        detection_type="signature",
        severity="low",
        src_ip="203.0.113.1",
        dst_ip="192.168.1.1",
        protocol="icmp",
    )
    inc1, _ = correlator.correlate(alert)
    assert correlator.active_incident_count() == 1

    time.sleep(0.08)  # Wait for window to expire
    assert correlator.active_incident_count() == 0


# ======================================================================
# 4. Automatic IP Reputation Enrichment Tests
# ======================================================================
def test_ip_reputation_rfc1918_private_ips():
    checker = IPReputationChecker(enabled=True)

    # Check various private/loopback IPs
    for ip in ["192.168.1.1", "10.0.0.1", "172.16.5.1", "127.0.0.1", "169.254.1.1"]:
        assert is_private_ip(ip) is True
        rep = checker.enrich_ip(ip)
        assert rep.is_malicious is False
        assert rep.reputation_score == 0
        assert checker.is_blocked(ip) is False


def test_ip_reputation_manual_add_and_enrichment():
    checker = IPReputationChecker(enabled=True)
    bad_ip = "185.220.101.5"

    checker.add_ip(
        bad_ip,
        score=98,
        family="CobaltStrike C2",
        category="Botnet C2",
        source="Abuse.ch Feodo Tracker"
    )

    assert checker.blocked_count() == 1
    assert checker.is_blocked(bad_ip) is True

    rep = checker.enrich_ip(bad_ip)
    assert rep.is_malicious is True
    assert rep.reputation_score == 98
    assert rep.threat_family == "CobaltStrike C2"
    assert rep.threat_category == "Botnet C2"
    assert "Score: 98/100" in rep.display_tag


# ======================================================================
# 5. Full End-to-End AlertManager & SQLite Integration Tests
# ======================================================================
def test_alert_manager_full_pipeline(tmp_path):
    db_file = str(tmp_path / "test_soc.db")
    jsonl_file = str(tmp_path / "alerts.jsonl")
    log_file = str(tmp_path / "ids.log")

    db = DatabaseStorage(db_file)
    writer = JsonlWriter(jsonl_file, log_file)
    notifier = MagicMock()

    tuning = SuppressionEngine({
        "enabled": True,
        "min_severity": "low",
        "ip_whitelist": ["10.10.10.10"]
    })
    correlator = AlertCorrelator(window_seconds=60.0)

    mgr = AlertManager(
        db_storage=db,
        jsonl_writer=writer,
        email_notifier=notifier,
        cooldown_seconds=0.0,
        suppression_engine=tuning,
        correlator=correlator,
    )

    # 1. Suppressed alert (whitelisted IP)
    suppressed_alert = AlertEvent(
        rule_id="SPY-1002",
        rule_name="SSH Probe",
        detection_type="signature",
        severity="medium",
        src_ip="10.10.10.10",
        dst_ip="192.168.1.1",
        protocol="tcp"
    )
    assert mgr.emit(suppressed_alert) is False

    # 2. Legitimate alert 1 (Recon)
    alert1 = AlertEvent(
        rule_id="SPY-1002",
        rule_name="TCP SYN to SSH Port",
        detection_type="signature",
        severity="low",
        src_ip="198.51.100.77",
        dst_ip="192.168.1.5",
        protocol="tcp"
    )
    assert mgr.emit(alert1) is True
    assert alert1.mitre_tactic == "Discovery"
    assert alert1.mitre_tactic_id == "TA0007"
    assert alert1.classification == "RECONNAISSANCE"

    # 3. Legitimate alert 2 (Exploit) from same attacker
    alert2 = AlertEvent(
        rule_id="SPY-1007",
        rule_name="SQL Injection Web Exploit",
        detection_type="signature",
        severity="high",
        src_ip="198.51.100.77",
        dst_ip="192.168.1.5",
        protocol="tcp"
    )
    assert mgr.emit(alert2) is True
    assert alert2.mitre_tactic == "Initial Access"
    assert alert2.classification == "INITIAL_ACCESS"
    assert alert2.evidence["is_multi_stage"] is True

    # 4. Verify SQLite storage & historical querying
    recent_alerts = db.get_recent_alerts(limit=10)
    assert len(recent_alerts) == 2
    assert recent_alerts[0]["mitre_tactic"] is not None
    assert recent_alerts[0]["classification"] is not None
    assert recent_alerts[0]["incident_id"] is not None

    # 5. Verify SQLite incident aggregation
    incidents = db.get_recent_incidents()
    assert len(incidents) == 1
    assert incidents[0]["attacker_ip"] == "198.51.100.77"
    assert incidents[0]["alert_count"] == 2
    assert "RECONNAISSANCE" in incidents[0]["phases"]
    assert "INITIAL_ACCESS" in incidents[0]["phases"]
