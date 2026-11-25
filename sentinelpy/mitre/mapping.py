"""
SentinelPy IDS - MITRE ATT&CK Mapping Engine
Maps detection rules, categories, and Snort classtypes to standardized MITRE ATT&CK tactics and techniques.
"""

from typing import Dict, Optional, List
from sentinelpy.mitre.models import MitreAttack

# Explicit rule ID mappings
_RULE_MAPPINGS: Dict[str, MitreAttack] = {
    # Native Signature Rules
    "SPY-1001": MitreAttack("TA0043", "Reconnaissance", "T1595.001", "IP Blocks / Ping Sweep"),
    "SPY-1002": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
    "SPY-1003": MitreAttack("TA0006", "Credential Access", "T1040", "Network Sniffing"),
    "SPY-1004": MitreAttack("TA0006", "Credential Access", "T1110", "Brute Force"),
    "SPY-1005": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "SPY-1006": MitreAttack("TA0005", "Defense Evasion", "T1027", "Obfuscated Files or Information"),
    "SPY-1007": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "SPY-1008": MitreAttack("TA0011", "Command and Control", "T1071.001", "Web Protocols"),
    "SPY-1009": MitreAttack("TA0011", "Command and Control", "T1573.002", "Asymmetric Cryptography"),
    "SPY-1010": MitreAttack("TA0043", "Reconnaissance", "T1595.002", "Vulnerability Scanning"),
    "SPY-1011": MitreAttack("TA0043", "Reconnaissance", "T1595.002", "Vulnerability Scanning"),
    "SPY-1012": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "SPY-1013": MitreAttack("TA0003", "Persistence", "T1505.003", "Web Shell"),
    "SPY-1014": MitreAttack("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
    "SPY-1015": MitreAttack("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
    "SPY-1016": MitreAttack("TA0002", "Execution", "T1059", "Command and Scripting Interpreter"),

    # Behavioral Rules
    "SPY-B1001": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
    "SPY-B1002": MitreAttack("TA0043", "Reconnaissance", "T1595.001", "IP Blocks / Ping Sweep"),
    "SPY-B1003": MitreAttack("TA0040", "Impact", "T1498.001", "Direct Network Flood"),
    "SPY-B1004": MitreAttack("TA0006", "Credential Access", "T1110.001", "Password Guessing"),

    # Threat Intel & File Extraction
    "SNT-THREAT-INTEL-001": MitreAttack("TA0011", "Command and Control", "T1071", "Application Layer Protocol"),
    "SNT-EXTRACT-001": MitreAttack("TA0010", "Exfiltration", "T1041", "Exfiltration Over C2 Channel"),
}

# Category and Classtype Fallback Mappings
_CATEGORY_MAPPINGS: Dict[str, MitreAttack] = {
    "recon": MitreAttack("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
    "network_discovery": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
    "connection_monitoring": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
    "web-attack": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "web": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "exploit": MitreAttack("TA0002", "Execution", "T1203", "Exploitation for Client Execution"),
    "shellcode": MitreAttack("TA0002", "Execution", "T1055", "Process Injection"),
    "auth": MitreAttack("TA0006", "Credential Access", "T1110", "Brute Force"),
    "credential_access": MitreAttack("TA0006", "Credential Access", "T1110", "Brute Force"),
    "malware": MitreAttack("TA0011", "Command and Control", "T1071", "Application Layer Protocol"),
    "dos": MitreAttack("TA0040", "Impact", "T1498", "Network Denial of Service"),
    "protocol": MitreAttack("TA0011", "Command and Control", "T1071", "Application Layer Protocol"),
    "policy": MitreAttack("TA0005", "Defense Evasion", "T1036", "Masquerading"),
    "general": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
    "behavioral": MitreAttack("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
}

_CLASSTYPE_MAPPINGS: Dict[str, MitreAttack] = {
    "attempted-admin": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "attempted-user": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "shellcode-detect": MitreAttack("TA0002", "Execution", "T1055", "Process Injection"),
    "successful-admin": MitreAttack("TA0004", "Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
    "successful-user": MitreAttack("TA0004", "Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
    "trojan-activity": MitreAttack("TA0011", "Command and Control", "T1071", "Application Layer Protocol"),
    "web-application-attack": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "network-scan": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
    "denial-of-service": MitreAttack("TA0040", "Impact", "T1498", "Network Denial of Service"),
    "suspicious-login": MitreAttack("TA0006", "Credential Access", "T1110", "Brute Force"),
    "misc-attack": MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    "misc-activity": MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery"),
}

class MitreMapper:
    """Provides MITRE ATT&CK mapping for any SentinelPy detection rule or alert."""

    def __init__(self):
        self._rule_mappings = dict(_RULE_MAPPINGS)
        self._cat_mappings = dict(_CATEGORY_MAPPINGS)
        self._classtype_mappings = dict(_CLASSTYPE_MAPPINGS)

    def register_rule_mapping(self, rule_id: str, mapping: MitreAttack) -> None:
        self._rule_mappings[rule_id] = mapping

    def get_mapping(
        self,
        rule_id: str,
        rule_name: str = "",
        category: str = "",
        tags: Optional[List[str]] = None,
    ) -> MitreAttack:
        # 1. Exact Rule ID match
        if rule_id in self._rule_mappings:
            return self._rule_mappings[rule_id]

        # 2. Check classtype tag (for Snort imported rules)
        if tags:
            for tag in tags:
                if tag.startswith("classtype:"):
                    ctype = tag.split(":", 1)[1].strip()
                    if ctype in self._classtype_mappings:
                        return self._classtype_mappings[ctype]

        # 3. Category match
        cat_lower = category.lower()
        if cat_lower in self._cat_mappings:
            return self._cat_mappings[cat_lower]

        # 4. Keyword heuristics on rule name
        name_lower = rule_name.lower()
        if any(w in name_lower for w in ("scan", "sweep", "nmap", "probe")):
            return MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery")
        if any(w in name_lower for w in ("brute force", "login attempt", "password", "auth")):
            return MitreAttack("TA0006", "Credential Access", "T1110", "Brute Force")
        if any(w in name_lower for w in ("sql injection", "sqli", "traversal", "xss", "struts", "php")):
            return MitreAttack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application")
        if any(w in name_lower for w in ("backdoor", "c2", "cnc", "metasploit", "irc")):
            return MitreAttack("TA0011", "Command and Control", "T1071", "Application Layer Protocol")
        if any(w in name_lower for w in ("shellcode", "exploit", "overflow", "eternalblue", "shellshock")):
            return MitreAttack("TA0002", "Execution", "T1203", "Exploitation for Client Execution")
        if any(w in name_lower for w in ("flood", "denial", "dos")):
            return MitreAttack("TA0040", "Impact", "T1498", "Network Denial of Service")

        # 5. Generic fallback
        return MitreAttack("TA0043", "Reconnaissance", "T1046", "Network Service Discovery")

_default_mapper = MitreMapper()

def get_default_mapper() -> MitreMapper:
    return _default_mapper
