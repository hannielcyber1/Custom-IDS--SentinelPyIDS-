"""Local web dashboard: queries, HTTP behaviour and safety."""

import http.client
import json
import threading
from datetime import datetime, timezone

import pytest

from sentinelpy.alerts.models import AlertEvent
from sentinelpy.dashboard.queries import DashboardQueries, Filters
from sentinelpy.dashboard.server import DashboardServer
from sentinelpy.ips.blocker import IPSBlocker
from sentinelpy.storage.database import DatabaseStorage

NOW = datetime.now(timezone.utc).timestamp()
ALL = Filters(time_range="all")


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "my alerts #1.db")
    storage = DatabaseStorage(path)

    def add(age, severity="high", src="203.0.113.7", incident=None, phase="RECONNAISSANCE", **fields):
        storage.save_alert(AlertEvent(**{**dict(
            rule_id="R1", rule_name="Rule one", detection_type="signature", severity=severity,
            src_ip=src, dst_ip="192.168.1.10", protocol="tcp", classification=phase,
            timestamp=datetime.fromtimestamp(NOW - age, timezone.utc).isoformat(),
            evidence={"incident_id": incident} if incident else {}), **fields}))
    add(40 * 86400, "low")
    add(7200, "medium", src="198.51.100.1", incident="INC-1")
    add(60, "critical", incident="INC-2", phase="RECONNAISSANCE")
    add(30, "informational", incident="INC-2", phase="EXECUTION", rule_id="R_2",
        rule_name="<img src=x onerror=alert(1)>")
    return path


def test_overview_respects_every_filter(db):
    queries = DashboardQueries(db)

    def count(**filters):
        result = queries.overview(Filters(**filters))
        in_chart = sum(sum(b["counts"].values()) for b in result["timeline"]["buckets"])
        assert result["alerts"] == sum(result["by_severity"].values()) == in_chart
        assert result["alerts"] == len(queries.alerts(Filters(**filters)))
        return result["alerts"]

    assert count(time_range="all") == 4
    assert count(time_range="24h") == 3
    assert count(time_range="1h") == 2
    assert count(time_range="24h", severity="critical") == 1
    assert count(time_range="all", severity="serious") == 1
    assert count(time_range="24h", search="198.51") == 1
    assert count(time_range="24h", search="INC-2") == 2
    assert count(time_range="24h", search="R_") == 1  # not a wildcard
    assert count(time_range="24h", search="' OR 1=1 --") == 0


def test_incidents_show_phases_in_order(db):
    queries = DashboardQueries(db)
    # INC-1 is a single alert, so it is not listed. A filter that matches only a part
    # of INC-2 still shows all of it.
    for filters in (ALL, Filters(severity="informational")):
        [incident] = queries.incidents(filters)
        assert (incident["incident_id"], incident["severity"], incident["alerts"]) == ("INC-2", "critical", 2)
        assert incident["phases"] == ["RECONNAISSANCE", "EXECUTION"]
        assert queries.overview(filters)["multi_stage_incidents"] == 1
    assert queries.incidents(Filters(severity="medium")) == []


def test_timeline_counts_sources_and_multi_stage_incidents(db):
    def series(name, **filters):
        buckets = DashboardQueries(db).overview(Filters(**filters))["timeline"]["buckets"]
        return [b[name] for b in buckets if b[name]]
    assert series("sources", time_range="24h") == [1, 1]
    # INC-1 has only one phase. The filter picks a part of INC-2, which is multi-stage as a whole.
    assert set(series("incidents", time_range="24h")) == {1}
    assert series("incidents", time_range="24h", severity="critical") == [1]
    assert series("incidents", time_range="24h", severity="medium") == []


@pytest.mark.parametrize("time_range", ["1h", "24h", "7d", "30d", "all"])
@pytest.mark.parametrize("tz_offset", [0, -330, 480])
def test_timeline_has_a_readable_number_of_even_slots(db, time_range, tz_offset):
    timeline = DashboardQueries(db).overview(Filters(time_range=time_range), tz_offset)["timeline"]
    starts = [b["start"] for b in timeline["buckets"]]
    assert 10 <= len(starts) <= 62
    assert {b - a for a, b in zip(starts, starts[1:])} == {timeline["step"]}
    if timeline["step"] == 86400:
        assert (starts[0] - tz_offset * 60) % 86400 == 0  # local midnight


def test_older_alerts_are_paged(db):
    queries = DashboardQueries(db)
    first = queries.alerts(ALL, limit=2)
    second = queries.alerts(ALL, limit=2, before=first[-1]["id"])
    assert [a["id"] for a in first + second] == [4, 3, 2, 1]


def test_blocks_are_listed_with_their_state(db):
    queries = DashboardQueries(db)
    assert queries.blocks() == []
    IPSBlocker(db_path=db, dry_run=True).block("203.0.113.7", reason="test")
    assert [(b["ip"], b["dry_run"]) for b in queries.blocks()] == [("203.0.113.7", True)]


def test_empty_database(tmp_path):
    path = str(tmp_path / "e.db")
    DatabaseStorage(path)
    assert DashboardQueries(path).overview(ALL)["alerts"] == 0


# --- HTTP ---------------------------------------------------------------------

@pytest.fixture
def request_(db):
    server = DashboardServer(db, port=0)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()

    def _request(path, method="GET", host=None, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        headers = {name.replace("_", "-"): value for name, value in headers.items() if value}
        connection.request(method, path, body, {"Host": host or f"127.0.0.1:{server.server_port}", **headers})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response, body
    _request.server = server
    yield _request
    server.shutdown()
    server.server_close()


def test_pages_and_api_are_served(request_):
    for path in ("/", "/app.js", "/style.css"):
        assert request_(path)[0].status == 200
    _, body = request_("/api/overview?range=all&tz=0")
    assert {"alerts", "timeline", "incidents", "blocks"} <= json.loads(body).keys()
    _, body = request_("/api/alert?id=4")
    assert json.loads(body)["rule_name"] == "<img src=x onerror=alert(1)>"


def test_page_may_only_run_its_own_script(request_):
    response, body = request_("/")
    policy = response.getheader("Content-Security-Policy")
    assert "default-src 'none'" in policy and "script-src 'self'" in policy and "unsafe" not in policy
    assert b"innerHTML" not in request_("/app.js")[1]


def test_only_this_computer_can_connect(request_):
    assert request_.server.server_address[0] == "127.0.0.1"
    # A website whose name was re-pointed at 127.0.0.1 still sends its own name
    assert request_("/api/alerts", host="evil.test")[0].status == 403


@pytest.mark.parametrize("path", ["/../queries.py", "/static/app.js", "/api/unknown", "/api/alert?id=999", "/api/alert?id=x"])
def test_unknown_paths_are_not_found(request_, path):
    assert request_(path)[0].status == 404


@pytest.mark.parametrize("method", ["PUT", "DELETE", "OPTIONS"])
def test_other_methods_are_not_supported(request_, method):
    # Without an answer to OPTIONS, browsers do not let other websites send JSON here
    assert request_("/api/silence", method=method)[0].status == 501


# --- Silencing alerts -----------------------------------------------------------

@pytest.fixture
def post(request_):
    def _post(path, data, **changes):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        headers = {"Origin": f"http://127.0.0.1:{request_.server.server_port}", "Content_Type": "application/json"}
        response, body = request_(path, "POST", body=body, **{**headers, **changes})
        return response.status, body
    return _post


def test_silence_and_undo(request_, post):
    for scope, addresses in (("source", ("203.0.113.7", "")), ("destination", ("", "192.168.1.10")), ("rule", ("", ""))):
        status, body = post("/api/silence", {"alert": 3, "scope": scope})
        assert status == 200
        [silence] = json.loads(body)["silences"]
        assert (silence["rule_id"], silence["src_ip"], silence["dst_ip"]) == ("R1", *addresses)
        post("/api/silence", {"alert": 3, "scope": scope})  # a second click changes nothing
        assert json.loads(request_("/api/overview")[1])["silences"] == [silence]
        status, body = post("/api/unsilence", {"id": silence["id"]})
        assert (status, json.loads(body)) == (200, {"silences": []})


@pytest.mark.parametrize("changes", [
    {"Origin": "http://evil.test"}, {"Origin": "null"}, {"Origin": None},
    {"Content_Type": "text/plain"}, {"Content_Type": None}, {"host": "evil.test", "Origin": "http://evil.test"},
])
def test_other_websites_cannot_silence_alerts(request_, post, changes):
    assert post("/api/silence", {"alert": 3, "scope": "rule"}, **changes)[0] == 403
    assert request_.server.silences.list() == []


@pytest.mark.parametrize("data", [
    b"", b"{", b"\xff", [], {}, {"alert": 3}, {"alert": 3, "scope": "everything"}, {"alert": "x", "scope": "rule"},
    {"alert": 3, "scope": "rule", "padding": "x" * 2000},
])
def test_invalid_changes_are_refused(request_, post, data):
    assert post("/api/silence", data)[0] == 400
    assert request_.server.silences.list() == []


def test_unknown_changes_are_not_found(post):
    assert post("/api/silence", {"alert": 999, "scope": "rule"})[0] == 404
    assert post("/api/alerts", {})[0] == 404


def test_database_problem_is_reported_without_details(request_, db):
    request_.server.queries = DashboardQueries(db + ".missing")
    response, body = request_("/api/overview")
    assert response.status == 500 and json.loads(body) == {"error": "The alert database could not be read."}
