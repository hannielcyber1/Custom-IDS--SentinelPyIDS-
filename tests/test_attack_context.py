"""Who the attacker is, which ATT&CK technique an alert gets, and keeping the blocklist up to date."""

import os
import sqlite3
import time
from unittest.mock import MagicMock

import pytest
import requests
from scapy.all import IP, TCP, Ether

from sentinelpy.alerts.manager import AlertManager
from sentinelpy.alerts.models import AlertEvent
from sentinelpy.core.packet_record import normalize_packet
from sentinelpy.correlation.correlator import AlertCorrelator
from sentinelpy.dashboard.queries import DashboardQueries, Filters
from sentinelpy.detection.signature_engine import SignatureEngine
from sentinelpy.engine import SentinelEngine
from sentinelpy.enrichment import ip_reputation
from sentinelpy.enrichment.ip_reputation import IPReputationChecker
from sentinelpy.mitre import mapping
from sentinelpy.monitoring.metrics import MetricsCollector
from sentinelpy.rules.loader import RuleCatalog
from sentinelpy.storage.database import DatabaseStorage

ATTACKER, VICTIM = "203.0.113.7", "192.168.1.10"


def make_alert(attacker="source", rule_id="T-1", **fields):
    src, dst = (VICTIM, ATTACKER) if attacker == "destination" else (ATTACKER, VICTIM)
    return AlertEvent(rule_id, f"Rule {rule_id}", "signature", "high", src, dst, "tcp",
                      attacker=attacker, **fields)


def make_manager(path):
    db = DatabaseStorage(str(path))
    return AlertManager(db, MagicMock(), MagicMock(), cooldown_seconds=0, correlator=AlertCorrelator()), db


# --- Attacker ---------------------------------------------------------------------

def test_evidence_in_a_reply_joins_the_attackers_incident(tmp_path):
    manager, db = make_manager(tmp_path / "a.db")
    manager.emit(make_alert(mitre_tactic="Initial Access", mitre_technique="x"))
    manager.emit(make_alert("destination", "T-2", mitre_tactic="Execution", mitre_technique="x"))

    [incident] = db.get_recent_incidents()
    assert (incident["attacker_ip"], incident["alert_count"]) == (ATTACKER, 2)
    [shown] = DashboardQueries(db.db_path).incidents(Filters(time_range="all"))
    assert (shown["attacker"], shown["targets"]) == (ATTACKER, 1)
    assert shown["phases"] == ["INITIAL_ACCESS", "EXECUTION"]


def test_alert_without_attacker_accuses_nobody(tmp_path):
    manager, db = make_manager(tmp_path / "a.db")
    assert manager.emit(make_alert("none"))
    [alert] = db.get_recent_alerts()
    assert alert["attacker_ip"] is None and alert["incident_id"] is None
    assert db.get_recent_incidents() == []


def test_rule_decides_who_the_attacker_is(shipped_rules):
    packet = normalize_packet(Ether() / IP(src=VICTIM, dst=ATTACKER) / TCP() / b"x")
    rules = {rule.id: rule for rule in shipped_rules.signature_rules}
    engine = SignatureEngine()
    assert engine.build_alert(rules["SNT-105"], packet).attacker_ip == ATTACKER
    assert engine.build_alert(rules["SNT-105"], packet).target_ip == VICTIM
    assert engine.build_alert(rules["SPY-1003"], packet).attacker_ip is None
    assert engine.build_alert(rules["SPY-1007"], packet).attacker_ip == VICTIM


@pytest.mark.parametrize("src, dst", [(VICTIM, ATTACKER), (ATTACKER, VICTIM)])
def test_listed_address_is_the_attacker_in_both_directions(tmp_path, src, dst):
    manager, db = make_manager(tmp_path / "a.db")
    reputation = IPReputationChecker()
    reputation.add_ip(ATTACKER)
    engine = SentinelEngine(RuleCatalog(), manager, MetricsCollector(), ip_reputation=reputation)
    engine.process_packet(Ether() / IP(src=src, dst=dst) / TCP())
    assert [a["attacker_ip"] for a in db.get_recent_alerts()] == [ATTACKER]


def test_incidents_of_older_databases_still_show(tmp_path):
    path = tmp_path / "old.db"
    manager, db = make_manager(path)
    for rule_id in ("T-1", "T-2"):
        manager.emit(make_alert(rule_id=rule_id))
    with sqlite3.connect(path) as conn:
        conn.execute("ALTER TABLE alerts DROP COLUMN attacker_ip")
    conn.close()

    db = DatabaseStorage(str(path))
    assert [i["attacker_ip"] for i in db.get_recent_incidents()] == [ATTACKER]
    [shown] = DashboardQueries(str(path)).incidents(Filters(time_range="all"))
    assert (shown["attacker"], shown["targets"]) == (ATTACKER, 1)


# --- ATT&CK -----------------------------------------------------------------------

# Copied from the technique pages on https://attack.mitre.org in December 2026
TACTIC_IDS = {
    "Reconnaissance": "TA0043", "Initial Access": "TA0001", "Execution": "TA0002", "Persistence": "TA0003",
    "Privilege Escalation": "TA0004", "Credential Access": "TA0006", "Discovery": "TA0007",
    "Collection": "TA0009", "Exfiltration": "TA0010", "Command and Control": "TA0011", "Impact": "TA0040",
}
OFFICIAL_TACTICS = {
    "T1595": {"Reconnaissance"}, "T1595.001": {"Reconnaissance"}, "T1595.002": {"Reconnaissance"},
    "T1190": {"Initial Access"}, "T1059": {"Execution"}, "T1203": {"Execution"}, "T1505.003": {"Persistence"},
    "T1068": {"Privilege Escalation"}, "T1040": {"Credential Access", "Discovery"},
    "T1110": {"Credential Access"}, "T1110.001": {"Credential Access"},
    "T1557.002": {"Credential Access", "Collection"}, "T1046": {"Discovery"},
    "T1071": {"Command and Control"}, "T1071.001": {"Command and Control"}, "T1105": {"Command and Control"},
    "T1568.002": {"Command and Control"}, "T1573.002": {"Command and Control"},
    "T1041": {"Exfiltration"}, "T1498": {"Impact"},
}


def test_techniques_are_under_their_official_tactic():
    assert mapping._TECHNIQUES.keys() == OFFICIAL_TACTICS.keys()
    for technique_id, entry in mapping._TECHNIQUES.items():
        assert entry.technique_id == technique_id
        assert entry.tactic in OFFICIAL_TACTICS[technique_id], technique_id
        assert entry.tactic_id == TACTIC_IDS[entry.tactic], technique_id


def test_live_alerts_get_a_mapping_that_fits_the_rule(tmp_path, shipped_rules):
    """Through the engine and the alert manager, because the Snort classtype once got lost in between."""
    manager, _ = make_manager(tmp_path / "a.db")
    engine = SignatureEngine()
    packet = normalize_packet(Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP() / b"x")
    techniques = {}
    for rule in shipped_rules.signature_rules:
        alert = engine.build_alert(rule, packet)
        manager.emit(alert)
        techniques[rule.id] = alert.mitre_technique_id
        if "BACKDOOR" in rule.name:
            assert alert.mitre_tactic == "Command and Control", rule.id
        if "brute force" in rule.name:
            assert alert.mitre_tactic == "Credential Access", rule.id
    assert techniques["SNT-535"] == "T1190"  # known only from its classtype, attempted-admin


# --- Blocklist updates --------------------------------------------------------------

FEED = "# Feodo Tracker\n# DstIP\n198.51.101.1\n198.51.101.2:443\n"


@pytest.fixture
def feed(monkeypatch):
    """Answers downloads with feed.text, or raises feed.error."""
    class Feed:
        text, error, urls = FEED, None, []

    feed = Feed()
    feed.urls = []

    def get(url, timeout):
        feed.urls.append(url)
        if feed.error:
            raise feed.error
        return MagicMock(text=feed.text)

    monkeypatch.setattr(ip_reputation.requests, "get", get)
    return feed


def make_checker(path, hours=24):
    return IPReputationChecker(str(path), auto_update_interval_hours=hours, blocklist_url="http://feed.test/list")


def make_old(path):
    os.utime(path, (time.time() - 25 * 3600,) * 2)


def test_blocklist_is_downloaded_in_the_background(tmp_path, feed):
    checker = make_checker(tmp_path / "lists" / "feed.txt")
    try:
        assert checker.start_auto_update()
        deadline = time.time() + 5
        while not checker.blocked_count() and time.time() < deadline:
            time.sleep(0.01)
    finally:
        checker.stop_auto_update()
    assert checker.is_blocked("198.51.101.1") and checker.is_blocked("198.51.101.2")
    assert feed.urls == ["http://feed.test/list"]


def test_only_an_old_blocklist_is_updated(tmp_path, feed):
    path = tmp_path / "feed.txt"
    make_checker(path).auto_refresh_feeds_if_needed()
    checker = make_checker(path)  # after a restart
    checker.add_ip("198.51.101.99")
    assert 23 * 3600 < checker.auto_refresh_feeds_if_needed() <= 24 * 3600
    assert len(feed.urls) == 1

    make_old(path)
    feed.text = "# DstIP\n198.51.101.3\n"
    checker.auto_refresh_feeds_if_needed()
    assert len(feed.urls) == 2
    assert checker.is_blocked("198.51.101.3")
    assert not checker.is_blocked("198.51.101.1")  # taken off the list
    assert checker.is_blocked("198.51.101.99")  # added by hand


@pytest.mark.parametrize("text, error", [
    ("", requests.ConnectionError("offline")),
    ("", None),
    ("<html><body>Please log in</body></html>", None),
])
def test_failed_update_keeps_the_old_list(tmp_path, feed, text, error):
    path = tmp_path / "feed.txt"
    checker = make_checker(path)
    checker.auto_refresh_feeds_if_needed()
    make_old(path)
    before = path.read_bytes()

    feed.text, feed.error = text, error
    assert checker.auto_refresh_feeds_if_needed() == 3600  # tries again in an hour
    assert path.read_bytes() == before
    assert checker.is_blocked("198.51.101.1")
    assert os.listdir(tmp_path) == ["feed.txt"]


def test_own_blocklist_is_never_replaced(tmp_path, feed):
    path = tmp_path / "mine.txt"
    path.write_text("198.51.101.50\n")
    make_old(path)
    checker = make_checker(path)
    assert not checker.start_auto_update()
    assert feed.urls == [] and path.read_text() == "198.51.101.50\n"
    assert checker.is_blocked("198.51.101.50")


def test_automatic_updates_can_be_turned_off(tmp_path, feed):
    assert not make_checker(tmp_path / "feed.txt", hours=0).start_auto_update()
    assert feed.urls == []
