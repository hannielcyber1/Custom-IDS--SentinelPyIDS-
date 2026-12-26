"""Timestamps, configuration, notifications and storage housekeeping."""

import sqlite3
import ssl
import time

import pytest
import requests
import yaml
from scapy.all import IP, TCP, Raw

from sentinelpy import cli
from sentinelpy.alerts import email_notifier, webhook_notifier
from sentinelpy.alerts.email_notifier import PASSWORD_VARIABLE, EmailNotifier
from sentinelpy.alerts.manager import AlertManager
from sentinelpy.alerts.models import AlertEvent
from sentinelpy.alerts.webhook_notifier import WebhookNotifier
from sentinelpy.correlation.correlator import AlertCorrelator
from sentinelpy.enrichment.geoip import GeoIPLookup
from sentinelpy.storage.database import DatabaseStorage
from sentinelpy.storage.jsonl_writer import JsonlWriter


def attack(when, src="203.0.113.7"):
    packet = IP(src=src, dst="192.168.1.10") / TCP(sport=4000, dport=80, flags="PA")
    packet /= Raw(b"GET /?id=1+union+select+1 HTTP/1.1\r\n\r\n")
    packet.time = when
    return packet


def alert(when="2020-01-01T00:00:00+00:00", **fields):
    values = dict(rule_id="R", rule_name="n", detection_type="t", severity="high",
                  src_ip="203.0.113.7", dst_ip="192.168.1.10", protocol="tcp", timestamp=when)
    return AlertEvent(**{**values, **fields})


# --- Timestamps ------------------------------------------------------------

def test_alerts_carry_the_time_of_the_packet(replay_alerts):
    alerts = replay_alerts([attack(1_500_000_000)])
    assert alerts and all(a["timestamp"] == "2017-07-14T02:40:00+00:00" for a in alerts)


def test_cooldown_and_correlation_use_alert_time(tmp_path):
    correlator = AlertCorrelator(window_seconds=180)
    manager = AlertManager(
        DatabaseStorage(str(tmp_path / "a.db")), JsonlWriter(str(tmp_path / "a.jsonl"), None),
        EmailNotifier({}), cooldown_seconds=60, correlator=correlator,
    )
    first, repeat, later = (alert(f"2020-01-01T00:0{m}:00+00:00") for m in (0, 0, 9))
    assert [manager.emit(a) for a in (first, repeat, later)] == [True, False, True]
    assert first.evidence["incident_id"] != later.evidence["incident_id"]


# --- Configuration ------------------------------------------------------------

@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config").mkdir()
    (tmp_path / "config/ids.yaml").write_text("a: {x: 1, y: 2}\nb: 1\n", encoding="utf-8")
    return tmp_path


def test_local_config_overrides_only_what_it_sets(project):
    (project / "config/local_ids.yaml").write_text("a: {y: 3}\nc: 4\nb:\n", encoding="utf-8")
    assert cli.load_config() == {"a": {"x": 1, "y": 3}, "b": 1, "c": 4}


def test_explicit_config_ignores_the_local_one(project):
    (project / "config/local_ids.yaml").write_text("b: 9\n", encoding="utf-8")
    (project / "other.yaml").write_text("b: 2\n", encoding="utf-8")
    assert cli.load_config("other.yaml") == {"b": 2}


def test_shipped_config_contains_no_personal_data():
    with open("config/ids.yaml", encoding="utf-8") as f:
        config = yaml.safe_load(f)
    email = config["email_alerts"]
    assert not email["enabled"]
    assert (email["sender_email"], email["sender_password"], email["admin_email"]) == ("", "", "")


# --- Notifications --------------------------------------------------------------

EMAIL = {"enabled": True, "sender_email": "a@example.com", "admin_email": "b@example.com"}


class FakeSmtp:
    logins = []

    def __init__(self, *args, **kwargs):
        pass

    def __getattr__(self, name):
        return lambda *args, **kwargs: None

    def login(self, user, password):
        self.logins.append(password)


def test_email_password_comes_from_the_environment(monkeypatch):
    monkeypatch.setenv(PASSWORD_VARIABLE, "from-env")
    monkeypatch.setattr(email_notifier.smtplib, "SMTP", FakeSmtp)
    EmailNotifier({**EMAIL, "sender_password": "from-file"}).send_notification("s", "b", sync=True)
    assert FakeSmtp.logins == ["from-env"]


@pytest.mark.parametrize("port, use_tls, encrypted", [
    (465, True, "from the start"), (587, True, "after connecting"), (25, False, None),
])
def test_email_connection_is_encrypted_and_checked(monkeypatch, port, use_tls, encrypted):
    used = []

    class Server(FakeSmtp):
        def starttls(self, context):
            used.append(("after connecting", context.verify_mode, context.check_hostname))

    def from_the_start(*args, context, **kwargs):
        used.append(("from the start", context.verify_mode, context.check_hostname))
        return FakeSmtp()
    monkeypatch.setattr(email_notifier.smtplib, "SMTP", Server)
    monkeypatch.setattr(email_notifier.smtplib, "SMTP_SSL", from_the_start)
    settings = {**EMAIL, "sender_password": "x", "smtp_port": port, "use_tls": use_tls}
    EmailNotifier(settings).send_notification("s", "b", sync=True)
    assert used == ([(encrypted, ssl.CERT_REQUIRED, True)] if encrypted else [])


def test_incomplete_email_setup_is_reported(monkeypatch, caplog):
    monkeypatch.delenv(PASSWORD_VARIABLE, raising=False)
    assert not EmailNotifier(EMAIL).enabled
    assert PASSWORD_VARIABLE in caplog.text


def test_email_failure_is_reported(monkeypatch, caplog):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError("no server")
    monkeypatch.setattr(email_notifier.smtplib, "SMTP", refuse)
    EmailNotifier({**EMAIL, "sender_password": "x"}).send_notification("s", "b", sync=True)
    assert "no server" in caplog.text


def test_webhook_failure_is_reported_without_the_secret_url(monkeypatch, caplog):
    def fail(url, **kwargs):
        raise requests.ConnectionError(f"cannot reach {url}")
    monkeypatch.setattr(webhook_notifier.requests, "post", fail)
    WebhookNotifier({"enabled": True, "url": "https://hooks.test/SECRET"}).send(alert(), sync=True)
    assert "ConnectionError" in caplog.text and "SECRET" not in caplog.text


# --- Storage -----------------------------------------------------------------------

def test_retention_goes_by_when_an_alert_was_recorded(tmp_path):
    path = str(tmp_path / "a.db")
    db = DatabaseStorage(path)
    db.save_alert(alert())  # an old capture replayed today
    db.save_alert(alert(rule_id="OLD"))
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE alerts SET created_at = datetime('now', '-40 days') WHERE rule_id = 'OLD'")
    conn.close()
    assert db.purge_older_than(30) == 1
    assert [a["rule_id"] for a in db.get_recent_alerts()] == ["R"]


# --- GeoIP -----------------------------------------------------------------------------

@pytest.mark.parametrize("watched, expected", [(["xx"], True), (["YY"], False), ([], False)])
def test_watched_country_raises_an_alert(replay, watched, expected):
    geoip = GeoIPLookup()
    geoip.set_cache_entry("203.0.113.7", {"countryCode": "XX"})
    assert ("SNT-GEO-001" in replay([attack(1.0)], geoip=geoip, alert_countries=watched)) is expected


def test_geoip_lookup_never_delays_packets(monkeypatch):
    geoip = GeoIPLookup()

    def slow(ip):
        time.sleep(0.3)
        geoip.set_cache_entry(ip, {"countryCode": "XX"})
    monkeypatch.setattr(geoip, "lookup", slow)

    start = time.perf_counter()
    assert geoip.lookup_nowait("8.8.8.8") is None
    assert time.perf_counter() - start < 0.2
    for _ in range(100):
        if geoip.lookup_nowait("8.8.8.8"):
            break
        time.sleep(0.05)
    assert geoip.lookup_nowait("8.8.8.8") == {"countryCode": "XX"}
