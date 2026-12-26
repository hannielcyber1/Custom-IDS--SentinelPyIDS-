"""
SentinelPy IDS/IPS - Active Blocking Engine
Uses Windows Firewall (netsh advfirewall) to drop traffic from malicious source IPs.
Requires the process to be running as Administrator.

Blocked IPs are tracked in SQLite with an expiry time and automatically
un-blocked by a background thread when the block duration expires.

Usage:
    blocker = IPSBlocker(db_path="sentinelpy.db", block_duration_minutes=60)
    blocker.start()                     # starts background expiry thread
    blocker.block("1.2.3.4", reason="Shellcode detected")
    blocker.unblock("1.2.3.4")
    blocker.list_blocks()               # returns list of active blocks
    blocker.stop()                      # stops the expiry thread
"""

import ctypes
import ipaddress
import os
import subprocess
import sqlite3
import threading
import time
import logging
import platform
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional

logger = logging.getLogger("sentinelpy.ips")

_IS_WINDOWS = platform.system() == "Windows"

RULE_PREFIX = "SentinelPy-IPS-Block"


def _run(cmd: List[str]) -> bool:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10).returncode == 0


def _may_change_firewall() -> bool:
    if _IS_WINDOWS:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def _iptables(ip: str) -> str:
    return "ip6tables" if ":" in ip else "iptables"


def _firewall_add(ip: str) -> bool:
    """Drop traffic to and from this IP via netsh (Windows) or iptables (Linux)."""
    try:
        # Outbound matters too: an infected local host opens its C2 connections itself.
        if _IS_WINDOWS:
            ok = all(
                _run([
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={RULE_PREFIX}-{ip}",
                    f"dir={direction}",
                    "action=block",
                    f"remoteip={ip}",
                    "protocol=any",
                    "enable=yes",
                    "profile=any",
                ])
                for direction in ("in", "out")
            )
        else:
            ok = all(
                _run([_iptables(ip), "-I", chain, flag, ip, "-j", "DROP"])
                for chain, flag in (("INPUT", "-s"), ("OUTPUT", "-d"))
            )
        if not ok:
            _firewall_remove(ip)  # don't leave half a block behind
        return ok
    except Exception as exc:
        logger.error("firewall_add(%s) failed: %s", ip, exc)
        return False


def _firewall_remove(ip: str) -> bool:
    """Remove the block for this IP. True if no block is left in the firewall."""
    try:
        if _IS_WINDOWS:
            rule = f"name={RULE_PREFIX}-{ip}"
            if _run(["netsh", "advfirewall", "firewall", "delete", "rule", rule]):
                return True
            # Delete also fails when there is nothing to delete, which is fine.
            return not _run(["netsh", "advfirewall", "firewall", "show", "rule", rule])
        ok = True
        for chain, flag in (("INPUT", "-s"), ("OUTPUT", "-d")):
            spec = [chain, flag, ip, "-j", "DROP"]
            if _run([_iptables(ip), "-C", *spec]):
                ok = _run([_iptables(ip), "-D", *spec]) and ok
        return ok
    except Exception as exc:
        logger.error("firewall_remove(%s) failed: %s", ip, exc)
        return False


def detect_local_addresses() -> List[str]:
    """This machine's own addresses and its default gateway, which must never be blocked."""
    from scapy.all import conf

    found = set()
    try:
        for iface in conf.ifaces.values():
            found.add(iface.ip)
            for addresses in (getattr(iface, "ips", None) or {}).values():
                found.update(addresses)
        found.add(conf.route.route("0.0.0.0")[2])
    except Exception as exc:
        logger.warning("Could not detect all local addresses: %s", exc)
    return sorted(str(ip) for ip in found if ip)


class IPSBlocker:
    """
    Active IPS blocking engine.

    Blocks are persisted to SQLite so they survive process restarts.
    A background daemon thread periodically checks for expired blocks and removes them.
    """

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS ips_blocks (
        ip          TEXT PRIMARY KEY,
        reason      TEXT,
        rule_id     TEXT,
        blocked_at  TEXT,
        expires_at  TEXT,
        active      INTEGER DEFAULT 1,
        dry_run     INTEGER DEFAULT 0
    );
    """

    def __init__(
        self,
        db_path: str = "sentinelpy.db",
        block_duration_minutes: int = 60,
        auto_block_severities: Optional[List[str]] = None,
        enabled: bool = True,
        dry_run: bool = False,
        never_block: Optional[List[str]] = None,
    ):
        self.db_path              = db_path
        self.block_duration       = timedelta(minutes=block_duration_minutes)
        self.auto_block_severities = set(s.lower() for s in (auto_block_severities or ["critical", "high"]))
        self.enabled              = enabled
        self.dry_run              = dry_run   # if True, log but don't actually call netsh
        self.never_block          = self._parse_networks(never_block or [])
        self._lock                = threading.Lock()
        self._stop_event          = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._in_memory: Dict[str, datetime] = {}  # ip -> expires_at (fast lookup)
        self._init_db()
        self._reload_active_blocks()

    @staticmethod
    def _parse_networks(entries: List[str]) -> list:
        networks = []
        for entry in entries:
            try:
                # Interface addresses can carry a zone index (fe80::1%12)
                networks.append(ipaddress.ip_network(str(entry).strip().split("%")[0], strict=False))
            except ValueError:
                logger.warning("Ignoring invalid never_block entry: %s", entry)
        return networks

    def is_protected(self, ip: str) -> bool:
        """True for addresses that must never be firewalled (this machine, gateway, whitelist...)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True  # not an address, so nothing that could be blocked
        return (
            addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local
            or ip == "255.255.255.255"
            or any(addr in net for net in self.never_block)
        )

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self):
        with self._conn() as conn:
            conn.execute(self._SCHEMA)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(ips_blocks)")}
            if "dry_run" not in columns:
                conn.execute("ALTER TABLE ips_blocks ADD COLUMN dry_run INTEGER DEFAULT 0")
            conn.commit()

    def _reload_active_blocks(self):
        """Restore in-memory index from DB on startup."""
        try:
            with self._conn() as conn:
                rows = conn.execute(
                    "SELECT ip, expires_at, dry_run FROM ips_blocks WHERE active=1"
                ).fetchall()
            now = datetime.now(timezone.utc)
            for row in rows:
                exp = datetime.fromisoformat(row["expires_at"])
                if row["dry_run"] and not self.dry_run and exp > now:
                    continue  # only simulated earlier, so it still needs a real block
                if exp > now:
                    self._in_memory[row["ip"]] = exp
                else:
                    # Already expired — clean up
                    self._expire(row["ip"])
        except Exception as exc:
            logger.warning("Could not reload IPS blocks: %s", exc)

    # ------------------------------------------------------------------
    def start(self):
        """Start the background expiry monitor thread."""
        if self.enabled and not self.dry_run and not _may_change_firewall():
            # Otherwise every single attempt would fail, and slow the packet capture down
            self.enabled = False
            logger.error(
                "Automatic blocking is OFF, because changing the firewall needs %s rights. "
                "Alerts are still recorded.", "Administrator" if _IS_WINDOWS else "root")
            return
        self._thread = threading.Thread(
            target=self._expiry_loop, daemon=True, name="sentinelpy-ips-expiry"
        )
        self._thread.start()
        logger.info("IPS blocker started (dry_run=%s, duration=%s)", self.dry_run, self.block_duration)

    def stop(self):
        """Stop the background thread."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)

    # ------------------------------------------------------------------
    def should_block(self, severity: str) -> bool:
        return self.enabled and severity.lower() in self.auto_block_severities

    def is_blocked(self, ip: str) -> bool:
        exp = self._in_memory.get(ip)
        return exp is not None and datetime.now(timezone.utc) <= exp

    def block(self, ip: str, reason: str = "", rule_id: str = "") -> bool:
        """Block an IP. Returns True if the block was applied (or already active)."""
        if not self.enabled:
            return False
        if self.is_protected(ip):
            logger.warning("IPS: refusing to block protected address %s (%s)", ip, reason)
            return False
        if self.is_blocked(ip):
            return True  # already blocked

        now     = datetime.now(timezone.utc)
        expires = now + self.block_duration

        with self._lock:
            # Apply firewall rule
            success = True
            if not self.dry_run:
                success = _firewall_add(ip)
            else:
                logger.info("[DRY-RUN] Would block IP: %s — %s", ip, reason)

            if success or self.dry_run:
                self._in_memory[ip] = expires
                try:
                    with self._conn() as conn:
                        conn.execute(
                            """INSERT OR REPLACE INTO ips_blocks
                               (ip, reason, rule_id, blocked_at, expires_at, active, dry_run)
                               VALUES (?,?,?,?,?,1,?)""",
                            (ip, reason, rule_id, now.isoformat(), expires.isoformat(), int(self.dry_run)),
                        )
                        conn.commit()
                except Exception as exc:
                    logger.warning("DB write failed for block(%s): %s", ip, exc)

                logger.warning(
                    "IPS BLOCK: %s | reason='%s' | expires=%s", ip, reason,
                    expires.strftime("%Y-%m-%d %H:%M:%S UTC")
                )
                return True
        return False

    def _was_simulated(self, ip: str) -> bool:
        """Whether this IP's block was only a dry run (the setting may have changed since)."""
        try:
            with self._conn() as conn:
                row = conn.execute("SELECT dry_run FROM ips_blocks WHERE ip=?", (ip,)).fetchone()
            return bool(row["dry_run"]) if row else self.dry_run
        except Exception:
            return self.dry_run

    def _release(self, ip: str) -> bool:
        """Lift a block. It stays recorded as active if the firewall rule could not be removed."""
        if self._was_simulated(ip):
            logger.info("[DRY-RUN] Would unblock IP: %s", ip)
        elif not _firewall_remove(ip):
            logger.error("Could not remove the firewall block for %s (Administrator rights needed?)", ip)
            return False

        self._in_memory.pop(ip, None)
        try:
            with self._conn() as conn:
                conn.execute("UPDATE ips_blocks SET active=0 WHERE ip=?", (ip,))
                conn.commit()
        except Exception as exc:
            logger.warning("DB write failed for unblock(%s): %s", ip, exc)
        return True

    def unblock(self, ip: str) -> bool:
        """Manually remove a block."""
        with self._lock:
            return self._release(ip)

    def _expire(self, ip: str):
        """Called when a block has naturally expired."""
        if self._release(ip):
            logger.info("IPS block expired and removed for %s", ip)

    def _expiry_loop(self):
        """Background thread: checks every 60 s for expired blocks."""
        while not self._stop_event.wait(60):
            now = datetime.now(timezone.utc)
            expired = [ip for ip, exp in list(self._in_memory.items()) if now > exp]
            for ip in expired:
                self._expire(ip)

    def list_blocks(self) -> List[Dict[str, Any]]:
        """Returns all currently active blocks with metadata."""
        try:
            with self._conn() as conn:
                rows = conn.execute(
                    """SELECT ip, reason, rule_id, blocked_at, expires_at, dry_run
                       FROM ips_blocks WHERE active=1 ORDER BY blocked_at DESC"""
                ).fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []

    def clear_all(self) -> int:
        """Removes ALL active firewall blocks. Returns count removed."""
        blocks = self.list_blocks()
        count = 0
        for b in blocks:
            if self.unblock(b["ip"]):
                count += 1
        return count
