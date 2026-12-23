"""
SentinelPy IDS - False Positive Suppression & Tuning Engine
Evaluates alert events against IP whitelists, CIDR blocks, rule suppression rules,
and service tuning definitions to eliminate alert noise and false alarms.
"""

import ipaddress
import logging
from typing import Dict, Any, Optional, Tuple, List, Union
from sentinelpy.alerts.models import AlertEvent
from sentinelpy.tuning.models import TuningConfig, RuleSuppressionRule, PortWhitelistEntry

logger = logging.getLogger("sentinelpy.tuning")

SEVERITY_ORDER = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

class SuppressionEngine:
    """Evaluates alerts against tuning and suppression filters to prevent false positives."""

    def __init__(self, config: Optional[Union[Dict[str, Any], TuningConfig]] = None):
        self.enabled: bool = True
        self.min_severity_rank: int = 0
        self._networks: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
        self._exact_ips: set = set()
        self._rule_suppressions: List[RuleSuppressionRule] = []
        self._port_whitelists: List[PortWhitelistEntry] = []
        self.suppressed_count: int = 0

        if config is not None:
            self.load_config(config)

    def load_config(self, config: Union[Dict[str, Any], TuningConfig]) -> None:
        if isinstance(config, dict):
            cfg = config
            self.enabled = cfg.get("enabled", True)
            min_sev = (cfg.get("min_severity") or "informational").lower()
            self.min_severity_rank = SEVERITY_ORDER.get(min_sev, 0)

            # A YAML key whose entries are all commented out loads as None, hence "or []".
            # Load IP whitelists
            self._networks = []
            self._exact_ips = set()
            for entry in cfg.get("ip_whitelist") or []:
                self._add_ip_or_subnet(str(entry).strip())

            # Load rule suppressions
            self._rule_suppressions = []
            for item in cfg.get("rule_suppressions") or []:
                self._rule_suppressions.append(RuleSuppressionRule(
                    rule_id=item.get("rule_id", ""),
                    src_ip=item.get("src_ip"),
                    dst_ip=item.get("dst_ip"),
                    ports=item.get("ports"),
                    comment=item.get("comment", "")
                ))

            # Load port whitelists
            self._port_whitelists = []
            for item in cfg.get("port_whitelists") or []:
                self._port_whitelists.append(PortWhitelistEntry(
                    protocol=item.get("protocol", "any").lower(),
                    port=int(item.get("port", 0)),
                    comment=item.get("comment", "")
                ))
        elif isinstance(config, TuningConfig):
            self.enabled = config.enabled
            self.min_severity_rank = SEVERITY_ORDER.get(config.min_severity.lower(), 0)
            self._networks = []
            self._exact_ips = set()
            for ip in config.ip_whitelist:
                self._add_ip_or_subnet(ip)
            self._rule_suppressions = list(config.rule_suppressions)
            self._port_whitelists = list(config.port_whitelists)

    def _add_ip_or_subnet(self, spec: str) -> None:
        if not spec:
            return
        try:
            if "/" in spec:
                net = ipaddress.ip_network(spec, strict=False)
                self._networks.append(net)
            else:
                self._exact_ips.add(spec)
        except ValueError:
            logger.warning("Invalid IP or subnet in whitelist: %s", spec)

    def _ip_matches_whitelist(self, ip_str: str) -> bool:
        if not ip_str:
            return False
        if ip_str in self._exact_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip_str)
            for net in self._networks:
                if addr in net:
                    return True
        except ValueError:
            pass
        return False

    def is_suppressed(self, alert: AlertEvent) -> Tuple[bool, Optional[str]]:
        """
        Determines whether the alert should be suppressed.
        Returns: (True, "reason") if suppressed, otherwise (False, None).
        """
        if not self.enabled:
            return False, None

        # 1. Minimum severity threshold check
        sev_rank = SEVERITY_ORDER.get(alert.severity.lower(), 0)
        if sev_rank < self.min_severity_rank:
            self.suppressed_count += 1
            return True, f"Severity '{alert.severity}' below minimum threshold"

        # 2. Source IP whitelist
        if self._ip_matches_whitelist(alert.src_ip):
            self.suppressed_count += 1
            return True, f"Source IP '{alert.src_ip}' matches whitelist"

        # 3. Destination IP whitelist
        if self._ip_matches_whitelist(alert.dst_ip):
            self.suppressed_count += 1
            return True, f"Destination IP '{alert.dst_ip}' matches whitelist"

        # 4. Port whitelist check
        port = None
        evidence = alert.evidence or {}
        if "target_port" in evidence:
            port = evidence["target_port"]
        for p_entry in self._port_whitelists:
            if p_entry.port and port and p_entry.port == port:
                if p_entry.protocol == "any" or p_entry.protocol == alert.protocol.lower():
                    self.suppressed_count += 1
                    return True, f"Port {port}/{alert.protocol} matches port whitelist"

        # 5. Rule-specific suppression
        for r_supp in self._rule_suppressions:
            if r_supp.rule_id == alert.rule_id:
                # If specific IPs are defined, both must match if present
                src_match = (r_supp.src_ip is None) or (r_supp.src_ip == alert.src_ip)
                dst_match = (r_supp.dst_ip is None) or (r_supp.dst_ip == alert.dst_ip)
                port_match = True
                if r_supp.ports:
                    port_match = port in r_supp.ports

                if src_match and dst_match and port_match:
                    self.suppressed_count += 1
                    reason = f"Rule '{alert.rule_id}' suppression policy"
                    if r_supp.comment:
                        reason += f" ({r_supp.comment})"
                    return True, reason

        return False, None
