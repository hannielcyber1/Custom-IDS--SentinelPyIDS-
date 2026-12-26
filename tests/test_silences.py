"""Silencing false alarms from the dashboard: what is silenced, and what must not be."""

import sqlite3
from unittest.mock import MagicMock

import pytest
from scapy.all import IP, TCP

from sentinelpy.alerts.manager import AlertManager
from sentinelpy.alerts.models import AlertEvent
from sentinelpy.correlation.correlator import AlertCorrelator
from sentinelpy.engine import SentinelEngine
from sentinelpy.enrichment.ip_reputation import IPReputationChecker
from sentinelpy.ips.blocker import IPSBlocker
from sentinelpy.monitoring.metrics import MetricsCollector
from sentinelpy.rules.loader import RuleCatalog
from sentinelpy.storage.database import DatabaseStorage
from sentinelpy.tuning.silences import SilenceStore

ATTACKER, HOME = "203.0.113.7", "192.168.1.10"


def alert(rule_id="R1", src=ATTACKER, dst=HOME, **fields):
    return AlertEvent(rule_id=rule_id, rule_name="Rule", detection_type="signature", severity="high",
                      src_ip=src, dst_ip=dst, protocol="tcp", **fields)


def row(rule_id="R1", src=ATTACKER, dst=HOME):
    return {"rule_id": rule_id, "rule_name": "Rule", "src_ip": src, "dst_ip": dst}


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "a.db")


@pytest.mark.parametrize("scope, other_source, other_target, swapped", [
    ("rule", True, True, True),
    ("source", False, True, False),
    ("destination", True, False, False),
])
def test_only_the_chosen_alerts_are_silenced(path, scope, other_source, other_target, swapped):
    store = SilenceStore(path, refresh_seconds=0)
    assert not store.matches(alert())
    store.add(row(), scope)
    assert store.matches(alert())
    assert store.matches(alert(src="198.51.100.1")) is other_source
    assert store.matches(alert(dst="192.168.1.99")) is other_target
    assert store.matches(alert(src=HOME, dst=ATTACKER)) is swapped
    assert not store.matches(alert(rule_id="R10"))


@pytest.mark.parametrize("scope", ["source", "destination"])
def test_missing_address_does_not_silence_the_whole_rule(path, scope):
    store = SilenceStore(path)
    with pytest.raises(ValueError):
        store.add(row(src="", dst=""), scope)
    assert store.list() == []


def test_running_monitor_follows_the_dashboard(path):
    """The dashboard is another program, so the monitor has its own store."""
    monitor, dashboard = SilenceStore(path, refresh_seconds=0), SilenceStore(path)
    dashboard.add(row(), "source")
    assert monitor.matches(alert())
    dashboard.remove(dashboard.list()[0]["id"])
    assert not monitor.matches(alert())


def test_database_is_not_read_for_every_alert(path):
    store = SilenceStore(path, refresh_seconds=60)
    store.list = MagicMock()
    for _ in range(100):
        store.matches(alert())
    store.list.assert_not_called()


def test_database_problem_keeps_the_known_silences(path, caplog):
    store = SilenceStore(path, refresh_seconds=0)
    store.add(row(), "rule")
    assert store.matches(alert())
    store.list = MagicMock(side_effect=sqlite3.OperationalError("database is locked"))
    assert store.matches(alert())
    assert "database is locked" in caplog.text


def test_silenced_alert_reaches_nobody(path):
    db, writer, email, webhook = DatabaseStorage(path), MagicMock(), MagicMock(), MagicMock()
    silences, correlator = SilenceStore(path, refresh_seconds=0), AlertCorrelator()
    manager = AlertManager(db, writer, email, cooldown_seconds=60, webhook_notifier=webhook,
                           correlator=correlator, silences=silences)
    silences.add(row(), "source")
    assert manager.emit(alert()) is False
    assert (db.get_alert_count(), silences.silenced_count) == (0, 1)
    for output in (writer.write_alert, email.send_notification, webhook.send):
        output.assert_not_called()

    # Silenced alerts must not use up the cooldown, or the first alert after an undo would be lost
    silences.remove(silences.list()[0]["id"])
    assert manager.emit(alert()) is True
    assert db.get_alert_count() == 1


@pytest.mark.parametrize("silenced_rule, blocked", [("SNT-THREAT-INTEL-001", False), ("R1", True)])
def test_silenced_threat_intel_does_not_block(path, silenced_rule, blocked):
    """Listed addresses are blocked even while the alert is on cooldown, but not once silenced."""
    reputation = IPReputationChecker()
    reputation.add_ip(ATTACKER)
    silences = SilenceStore(path)
    silences.add(row(silenced_rule), "rule")
    manager = AlertManager(DatabaseStorage(path), MagicMock(), MagicMock(), silences=SilenceStore(path))
    blocker = IPSBlocker(db_path=path, dry_run=True)
    engine = SentinelEngine(RuleCatalog(), manager, MetricsCollector(), ip_reputation=reputation, ips_blocker=blocker)
    engine.process_packet(IP(src=ATTACKER, dst=HOME) / TCP(flags="S"))
    engine.stop()
    assert blocker.is_blocked(ATTACKER) is blocked


def test_old_alerts_are_deleted_but_silences_stay(path):
    db, silences = DatabaseStorage(path), SilenceStore(path)
    silences.add(row(), "rule")
    db.purge_older_than(0)
    assert len(SilenceStore(path).list()) == 1
