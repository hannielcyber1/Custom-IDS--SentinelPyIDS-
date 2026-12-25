"""
SentinelPy IDS - Automated Threat Intelligence & IP Reputation Enrichment Engine
Provides O(1) multi-feed threat intelligence lookups with automatic enrichment,
risk scoring, and malware family attribution.
"""

import ipaddress
import os
import re
import time
import logging
import threading
from typing import Set, Dict, Optional, Any, Tuple
from dataclasses import dataclass, asdict
import requests

logger = logging.getLogger("sentinelpy.ip_reputation")

DEFAULT_BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt"
DEFAULT_SAVE_PATH = "rules/blocklist/feodo_blocklist.txt"
_DOWNLOAD_MARK = "# Downloaded by SentinelPy"  # first line of files the automatic update may replace
_RETRY_SECONDS = 3600.0

_PRIVATE_PREFIXES = (
    "10.", "192.168.", "127.", "0.", "169.254.", "::1", "fc", "fd", "fe80"
)
_PRIVATE_172 = re.compile(r"^172\.(1[6-9]|2\d|3[01])\.")

def is_private_ip(ip: str) -> bool:
    if not ip or ip in ("0.0.0.0", "255.255.255.255"):
        return True
    for prefix in _PRIVATE_PREFIXES:
        if ip.startswith(prefix):
            return True
    if _PRIVATE_172.match(ip):
        return True
    return False

def _parse_blocklist(text: str) -> Tuple[Set[str], int]:
    """Returns the public addresses of a list with one IP or IP:port per line, and the number of bad lines."""
    addresses, bad_lines = set(), 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        address = line.split()[0].split(":")[0]
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            bad_lines += 1
            continue
        if not is_private_ip(address):
            addresses.add(address)
    return addresses, bad_lines

@dataclass(slots=True, frozen=True)
class IPReputationResult:
    ip: str
    is_malicious: bool = False
    reputation_score: int = 0  # 0 to 100 (higher = more dangerous)
    threat_family: Optional[str] = None
    threat_category: Optional[str] = None
    source: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def display_tag(self) -> str:
        if not self.is_malicious:
            return "Reputation: Clean (Score: 0)"
        return f"THREAT INTEL: {self.threat_category or 'Malicious'} [{self.threat_family or 'Unknown'}] | Score: {self.reputation_score}/100 ({self.source})"


class IPReputationChecker:
    """
    Manages threat intelligence feeds and provides real-time IP reputation enrichment.
    """

    def __init__(
        self,
        blocklist_path: Optional[str] = None,
        auto_update_interval_hours: int = 24,
        enabled: bool = True,
        blocklist_url: str = DEFAULT_BLOCKLIST_URL,
    ):
        self.enabled = enabled
        self.blocklist_path = blocklist_path or DEFAULT_SAVE_PATH
        self.blocklist_url = blocklist_url
        self.auto_update_interval_hours = auto_update_interval_hours
        self._lock = threading.Lock()
        # IP -> IPReputationResult
        self._intel_db: Dict[str, IPReputationResult] = {}
        self._feed_ips: Set[str] = set()  # the ones that came from the blocklist file
        self._stop_updates = threading.Event()

        if blocklist_path and os.path.exists(blocklist_path):
            self.load_blocklist(blocklist_path)

    # ------------------------------------------------------------------
    # Backwards compatibility methods
    # ------------------------------------------------------------------
    def is_blocked(self, ip: str) -> bool:
        """Returns True if IP is in the threat database with score >= 75."""
        if not self.enabled or not ip:
            return False
        res = self.enrich_ip(ip)
        return res.is_malicious and res.reputation_score >= 75

    def blocked_count(self) -> int:
        with self._lock:
            return len(self._intel_db)

    def add_ip(
        self,
        ip: str,
        score: int = 100,
        family: str = "Manual Blocklist",
        category: str = "Botnet C2",
        source: str = "Local Config",
    ) -> None:
        if ip:
            clean_ip = ip.strip()
            with self._lock:
                self._intel_db[clean_ip] = IPReputationResult(
                    ip=clean_ip,
                    is_malicious=True,
                    reputation_score=score,
                    threat_family=family,
                    threat_category=category,
                    source=source
                )

    def clear(self) -> None:
        with self._lock:
            self._intel_db.clear()
            self._feed_ips.clear()

    # ------------------------------------------------------------------
    # Automatic Enrichment API
    # ------------------------------------------------------------------
    def enrich_ip(self, ip: str) -> IPReputationResult:
        """
        Enriches an IP with threat intelligence, returning an IPReputationResult.
        RFC 1918 private/loopback IPs are automatically marked clean.
        """
        if not ip or is_private_ip(ip) or not self.enabled:
            return IPReputationResult(ip=ip or "", is_malicious=False, reputation_score=0)

        clean_ip = ip.strip()
        with self._lock:
            cached = self._intel_db.get(clean_ip)
            if cached is not None:
                return cached

        # Unflagged clean IP
        return IPReputationResult(ip=clean_ip, is_malicious=False, reputation_score=0)

    def load_blocklist(self, path: str, family: str = "Feodo/Abuse.ch", category: str = "Botnet C2") -> int:
        """
        Loads a local text feed in place of the one loaded before, so that addresses that were taken
        off the list are forgotten. Returns the number of known addresses.
        """
        if not os.path.exists(path):
            return 0

        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            addresses, _ = _parse_blocklist(f.read())
        with self._lock:
            for ip in self._feed_ips:
                self._intel_db.pop(ip, None)
            self._feed_ips = addresses - self._intel_db.keys()  # manual entries win
            for ip in self._feed_ips:
                self._intel_db[ip] = IPReputationResult(
                    ip=ip,
                    is_malicious=True,
                    reputation_score=95,
                    threat_family=family,
                    threat_category=category,
                    source="Feodo Tracker"
                )
            known = len(self._intel_db)
        self.blocklist_path = path
        logger.info("Loaded %d threat intel IPs from %s", len(addresses), path)
        return known

    def download_blocklist(
        self,
        url: str = DEFAULT_BLOCKLIST_URL,
        save_path: str = DEFAULT_SAVE_PATH,
        family: str = "Feodo Botnet C2",
    ) -> int:
        """
        Downloads a remote blocklist and updates the in-memory database.
        Raises an exception and keeps the old list if the download fails or is not a blocklist.
        """
        resp = requests.get(url, timeout=20)
        resp.raise_for_status()
        _, bad_lines = _parse_blocklist(resp.text)
        if bad_lines or not resp.text.strip():
            raise ValueError("the downloaded file is not a list of IP addresses")

        parent_dir = os.path.dirname(save_path)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        temporary = f"{save_path}.new"
        with open(temporary, "w", encoding="utf-8") as f:
            f.write(f"{_DOWNLOAD_MARK} from {url}\n{resp.text}")
        os.replace(temporary, save_path)  # never leaves a half-written list behind

        return self.load_blocklist(save_path, family=family)

    # ------------------------------------------------------------------
    # Automatic updates
    # ------------------------------------------------------------------
    def _seconds_until_update(self) -> float:
        """How long the list on disk stays fresh enough. Survives restarts, as it uses the file's age."""
        try:
            age = time.time() - os.path.getmtime(self.blocklist_path)
        except OSError:
            return 0.0  # no list yet
        return self.auto_update_interval_hours * 3600.0 - max(0.0, age)

    def _may_replace_list(self) -> bool:
        """A list that somebody wrote by hand must not be overwritten."""
        if not os.path.exists(self.blocklist_path):
            return True
        with open(self.blocklist_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.readline().startswith(_DOWNLOAD_MARK)

    def auto_refresh_feeds_if_needed(self) -> float:
        """Updates the list if it is too old. Returns the seconds until the next check."""
        remaining = self._seconds_until_update()
        if remaining > 0:
            return remaining
        try:
            self.download_blocklist(self.blocklist_url, self.blocklist_path)
        except Exception as e:
            logger.warning("Blocklist update failed, keeping the current list: %s", e)
            return _RETRY_SECONDS
        return self._seconds_until_update()

    def start_auto_update(self) -> bool:
        """Keeps the list up to date in the background. Returns False if it will not be updated."""
        if not self.enabled or self.auto_update_interval_hours <= 0:
            return False
        if not self._may_replace_list():
            logger.warning(
                "%s was not downloaded by SentinelPy, so it is not updated automatically. "
                "To replace it, run: python main.py update-blocklist", self.blocklist_path)
            return False

        def work():
            while not self._stop_updates.is_set():
                self._stop_updates.wait(max(1.0, self.auto_refresh_feeds_if_needed()))

        threading.Thread(target=work, daemon=True, name="sentinelpy-blocklist").start()
        return True

    def stop_auto_update(self) -> None:
        self._stop_updates.set()
