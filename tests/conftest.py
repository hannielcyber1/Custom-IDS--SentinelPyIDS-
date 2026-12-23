from pathlib import Path

import pytest

from sentinelpy.alerts.email_notifier import EmailNotifier
from sentinelpy.alerts.manager import AlertManager
from sentinelpy.engine import SentinelEngine
from sentinelpy.monitoring.metrics import MetricsCollector
from sentinelpy.rules.loader import RuleCatalog
from sentinelpy.storage.database import DatabaseStorage
from sentinelpy.storage.jsonl_writer import JsonlWriter
from tests.generate_test_pcaps import generate_pcaps


@pytest.fixture(scope="session", autouse=True)
def pcaps():
    """The captures are not committed, so build them when missing or outdated."""
    generator = Path(__file__).with_name("generate_test_pcaps.py")
    newest = Path(__file__).with_name("pcaps") / "dpi_tls_sni.pcap"  # written last
    if not newest.exists() or newest.stat().st_mtime < generator.stat().st_mtime:
        generate_pcaps()


@pytest.fixture(scope="session")
def shipped_rules():
    catalog = RuleCatalog()
    catalog.load_from_directory("rules/signatures", "rules/behavioral")
    return catalog


@pytest.fixture
def replay_alerts(tmp_path, shipped_rules):
    """Runs packets through the shipped rules and returns the alerts, oldest first."""
    def _replay(packets, **engine_options):
        db = DatabaseStorage(str(tmp_path / "alerts.db"))
        manager = AlertManager(
            db, JsonlWriter(str(tmp_path / "a.jsonl"), None), EmailNotifier({}), cooldown_seconds=0
        )
        engine = SentinelEngine(shipped_rules, manager, MetricsCollector(), **engine_options)
        for packet in packets:
            engine.process_packet(packet)
        engine.stop()
        return db.get_recent_alerts(10000)[::-1]
    return _replay


@pytest.fixture
def replay(replay_alerts):
    """Like replay_alerts, but returns only the IDs of the rules that alerted."""
    return lambda packets, **options: {a["rule_id"] for a in replay_alerts(packets, **options)}
