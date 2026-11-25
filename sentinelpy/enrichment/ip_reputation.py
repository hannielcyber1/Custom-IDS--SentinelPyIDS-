"""
SentinelPy IDS - Automated Threat Intelligence & IP Reputation Enrichment Engine
Provides O(1) multi-feed threat intelligence lookups with automatic enrichment,
risk scoring, and malware family attribution.
"""

import os
import re
import time
import logging
import threading
from typing import Set, Dict, Optional, Any, Union
from dataclasses import dataclass, asdict
import requests

logger = logging.getLogger("sentinelpy.ip_reputation")

DEFAULT_BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt"
TOR_EXIT_NODES_URL = "https://check.torproject.org/torbulkexitlist"
DEFAULT_SAVE_PATH = "rules/blocklist/feodo_blocklist.txt"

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
    ):
        self.enabled = enabled
        self.blocklist_path = blocklist_path or DEFAULT_SAVE_PATH
        self.auto_update_interval_hours = auto_update_interval_hours
        self._lock = threading.Lock()
        # IP -> IPReputationResult
        self._intel_db: Dict[str, IPReputationResult] = {}
        self._last_update_time: float = 0.0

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
        """Loads IPs from a local text feed with optional threat classification."""
        if not os.path.exists(path):
            return 0

        loaded = 0
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            with self._lock:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    ip = line.split()[0].split(":")[0].strip()
                    if ip and not is_private_ip(ip):
                        self._intel_db[ip] = IPReputationResult(
                            ip=ip,
                            is_malicious=True,
                            reputation_score=95,
                            threat_family=family,
                            threat_category=category,
                            source="Feodo Tracker"
                        )
                        loaded += 1
        self.blocklist_path = path
        logger.info("Loaded %d threat intel IPs from %s", loaded, path)
        return len(self._intel_db)

    def download_blocklist(
        self,
        url: str = DEFAULT_BLOCKLIST_URL,
        save_path: str = DEFAULT_SAVE_PATH,
        family: str = "Feodo Botnet C2",
    ) -> int:
        """Downloads a remote blocklist and updates the in-memory database."""
        parent_dir = os.path.dirname(save_path)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        resp = requests.get(url, timeout=20)
        resp.raise_for_status()

        with open(save_path, "w", encoding="utf-8") as f:
            f.write(resp.text)

        self._last_update_time = time.time()
        return self.load_blocklist(save_path, family=family)

    def auto_refresh_feeds_if_needed(self) -> None:
        """Checks if feeds need updating based on auto_update_interval_hours."""
        if not self.enabled or self.auto_update_interval_hours <= 0:
            return
        now = time.time()
        elapsed_hours = (now - self._last_update_time) / 3600.0
        if elapsed_hours >= self.auto_update_interval_hours:
            try:
                self.download_blocklist(DEFAULT_BLOCKLIST_URL, self.blocklist_path)
            except Exception as e:
                logger.warning("Automated feed refresh failed: %s", e)
