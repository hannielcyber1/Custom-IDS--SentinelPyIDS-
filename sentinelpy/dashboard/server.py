"""
SentinelPy IDS - Dashboard Server
Serves the dashboard on this computer only. All it can change is which alerts are silenced.
"""

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple
from urllib.parse import parse_qs, urlsplit

from sentinelpy.dashboard.queries import DashboardQueries, Filters
from sentinelpy.tuning.silences import SilenceStore

logger = logging.getLogger("sentinelpy.dashboard")

_STATIC = Path(__file__).with_name("static")
_PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
_MAX_BODY = 1000
_HEADERS = {
    # Alerts contain text chosen by attackers, so the page may only run its own script
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def _to_int(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except ValueError:
        return default


class _Handler(BaseHTTPRequestHandler):
    server: "DashboardServer"
    server_version = "SentinelPy"
    sys_version = ""
    timeout = 10  # for requests that never arrive completely

    def _host_is_ours(self) -> bool:
        # Refuse other host names, or a website could reach this server through DNS rebinding
        port = self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self):
        if not self._host_is_ours():
            return self._send(403, b"Forbidden", "text/plain")

        url = urlsplit(self.path)
        if url.path in _PAGES:
            name, content_type = _PAGES[url.path]
            return self._send(200, (_STATIC / name).read_bytes(), content_type)

        params = {name: values[0] for name, values in parse_qs(url.query).items()}
        try:
            result = self._api(url.path, params)
        except Exception:
            logger.exception("Dashboard request failed: %s", url.path)
            return self._send_json(500, {"error": "The alert database could not be read."})
        self._send_json(200 if result is not None else 404, result)

    def do_POST(self):
        length = _to_int(self.headers.get("Content-Length", ""), -1)
        if not 0 <= length <= _MAX_BODY:
            return self._send_json(400, {"error": "Invalid request."})
        body = self.rfile.read(length)
        # Browsers send the address of the page that makes the request, and other websites
        # cannot send JSON here without asking first, which this server never allows
        if (not self._host_is_ours()
                or self.headers.get("Origin") != f"http://{self.headers.get('Host')}"
                or self.headers.get("Content-Type") != "application/json"):
            return self._send(403, b"Forbidden", "text/plain")
        try:
            status, result = self._change(urlsplit(self.path).path, json.loads(body))
        except (ValueError, KeyError, TypeError):
            status, result = 400, {"error": "Invalid request."}
        except Exception:
            logger.exception("Dashboard request failed: %s", self.path)
            status, result = 500, {"error": "The change could not be saved."}
        self._send_json(status, result)

    def _change(self, path: str, data: Dict[str, Any]) -> Tuple[int, Any]:
        silences = self.server.silences
        if path == "/api/silence":
            alert = self.server.queries.alert(int(data["alert"]))
            if not alert:
                return 404, {"error": "This alert no longer exists."}
            silences.add(alert, data["scope"])
        elif path == "/api/unsilence":
            silences.remove(int(data["id"]))
        else:
            return 404, None
        return 200, {"silences": silences.list()}

    def _api(self, path: str, params: Dict[str, str]) -> Any:
        queries = self.server.queries
        filters = Filters(
            time_range=params.get("range", "24h"),
            severity=params.get("severity", ""),
            search=params.get("q", "").strip()[:100],
        )
        if path == "/api/overview":
            return {
                **queries.overview(filters, max(-900, min(900, _to_int(params.get("tz", "0"))))),
                "incidents": queries.incidents(filters),
                "blocks": queries.blocks(),
                "silences": self.server.silences.list(),
            }
        if path == "/api/alerts":
            return queries.alerts(filters, before=_to_int(params.get("before", "0")))
        if path == "/api/alert":
            return queries.alert(_to_int(params.get("id", "0")))
        return None

    def _send_json(self, status: int, data: Any):
        self._send(status, json.dumps(data).encode(), "application/json")

    def _send(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in _HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # one line per refresh would flood the terminal


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, address reuse would let two dashboards share a port without an error
    allow_reuse_address = False

    def __init__(self, db_path: str, port: int):
        super().__init__(("127.0.0.1", port), _Handler)
        self.queries = DashboardQueries(db_path)
        self.silences = SilenceStore(db_path)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/"
