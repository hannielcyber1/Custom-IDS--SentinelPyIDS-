"""
SentinelPy IDS - False Positive Tuning & Suppression Models
"""

from dataclasses import dataclass, field
from typing import Optional, List, Set
import ipaddress

@dataclass
class RuleSuppressionRule:
    rule_id: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ports: Optional[List[int]] = None
    comment: str = ""

@dataclass
class PortWhitelistEntry:
    protocol: str = "any"
    port: int = 0
    comment: str = ""

@dataclass
class TuningConfig:
    enabled: bool = True
    ip_whitelist: List[str] = field(default_factory=list)
    rule_suppressions: List[RuleSuppressionRule] = field(default_factory=list)
    port_whitelists: List[PortWhitelistEntry] = field(default_factory=list)
    min_severity: str = "informational" # informational, low, medium, high, critical
    suppress_internal_scans: bool = False
