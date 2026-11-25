"""
SentinelPy IDS - MITRE ATT&CK Schema Models
Represents MITRE ATT&CK Matrix tactics and techniques.
"""

from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any

@dataclass(slots=True, frozen=True)
class MitreAttack:
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    subtechnique_id: Optional[str] = None

    @property
    def tactic(self) -> str:
        return self.tactic_name

    @property
    def technique(self) -> str:
        return self.technique_name

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def display_tag(self) -> str:
        """Returns a formatted string like 'TA0043:Reconnaissance | T1046:Network Service Discovery'"""
        tech = f"{self.technique_id}"
        if self.subtechnique_id:
            tech += f".{self.subtechnique_id}"
        return f"{self.tactic_id} ({self.tactic_name}) -> {tech} ({self.technique_name})"
