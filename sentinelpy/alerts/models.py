"""
SentinelPy IDS - Standard Alert Schema
Matches the production EVE JSON / SOC standard format.
"""

from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Literal, Optional
import datetime
import uuid
import json

@dataclass
class AlertEvent:
    rule_id: str
    rule_name: str
    detection_type: str
    severity: str
    src_ip: str
    dst_ip: str
    protocol: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    sensor: str = "sentinelpy-lab"
    status: str = "new"
    timestamp: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    event_id: str = field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:12]}")
    # MITRE ATT&CK & Classification
    mitre_tactic_id: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    classification: Optional[str] = None
    # Which address is the attacker. Replies are sent by the victim, and some alerts have no attacker.
    attacker: Literal["source", "destination", "none"] = "source"

    @property
    def attacker_ip(self) -> Optional[str]:
        return {"source": self.src_ip, "destination": self.dst_ip}.get(self.attacker)

    @property
    def target_ip(self) -> str:
        return self.src_ip if self.attacker == "destination" else self.dst_ip

    @property
    def epoch(self) -> float:
        """The timestamp in seconds, for comparing alerts."""
        return datetime.datetime.fromisoformat(self.timestamp).timestamp()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())
