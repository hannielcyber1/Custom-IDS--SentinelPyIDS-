"""
SentinelPy IDS - MITRE ATT&CK Mapping Engine
Maps detection rules, categories, and Snort classtypes to standardized MITRE ATT&CK tactics and techniques.
"""

from typing import Dict, Optional, List
from sentinelpy.mitre.models import MitreAttack

# Techniques with the tactic they belong to and their official names, from https://attack.mitre.org.
# Everything below refers to techniques by ID only, so a technique cannot end up under a wrong tactic.
_TECHNIQUES: Dict[str, MitreAttack] = {
    technique_id: MitreAttack(tactic_id, tactic, technique_id, technique)
    for tactic_id, tactic, technique_id, technique in (
        ("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
        ("TA0043", "Reconnaissance", "T1595.001", "Scanning IP Blocks"),
        ("TA0043", "Reconnaissance", "T1595.002", "Vulnerability Scanning"),
        ("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
        ("TA0002", "Execution", "T1059", "Command and Scripting Interpreter"),
        ("TA0002", "Execution", "T1203", "Exploitation for Client Execution"),
        ("TA0003", "Persistence", "T1505.003", "Web Shell"),
        ("TA0004", "Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
        ("TA0006", "Credential Access", "T1040", "Network Sniffing"),
        ("TA0006", "Credential Access", "T1110", "Brute Force"),
        ("TA0006", "Credential Access", "T1110.001", "Password Guessing"),
        ("TA0006", "Credential Access", "T1557.002", "ARP Cache Poisoning"),
        ("TA0007", "Discovery", "T1046", "Network Service Discovery"),
        ("TA0011", "Command and Control", "T1071", "Application Layer Protocol"),
        ("TA0011", "Command and Control", "T1071.001", "Web Protocols"),
        ("TA0011", "Command and Control", "T1105", "Ingress Tool Transfer"),
        ("TA0011", "Command and Control", "T1568.002", "Domain Generation Algorithms"),
        ("TA0011", "Command and Control", "T1573.002", "Asymmetric Cryptography"),
        ("TA0010", "Exfiltration", "T1041", "Exfiltration Over C2 Channel"),
        ("TA0040", "Impact", "T1498", "Network Denial of Service"),
    )
}

# Explicit rule ID mappings
_RULE_MAPPINGS: Dict[str, str] = {
    # Native Signature Rules
    "SPY-1001": "T1595.001",  # ping
    "SPY-1002": "T1046",      # SYN to SSH port
    "SPY-1003": "T1040",      # plaintext credentials
    "SPY-1004": "T1110",      # HTTP admin access
    "SPY-1005": "T1040",      # Telnet, which sends passwords in plaintext
    "SPY-1006": "T1105",      # program download
    "SPY-1007": "T1190",      # SQL injection
    "SPY-1008": "T1071.001",  # C2 domain
    "SPY-1009": "T1573.002",  # malware JA3
    "SPY-1010": "T1595.002",  # sqlmap
    "SPY-1011": "T1595.002",  # Nikto
    "SPY-1012": "T1190",      # directory traversal
    "SPY-1013": "T1505.003",  # web shell
    "SPY-1014": "T1595",      # curl
    "SPY-1015": "T1595",      # exploit chain, stage 1
    "SPY-1016": "T1059",      # exploit chain, stage 2

    # Behavioral Rules
    "SPY-B1001": "T1046",      # port scan
    "SPY-B1002": "T1595.001",  # ping sweep
    "SPY-B1003": "T1557.002",  # ARP burst
    "SPY-B1004": "T1110.001",  # SSH brute force

    # Snort rules whose classtype is too general
    "SNT-382": "T1595.001",    # ping
    "SNT-384": "T1595.001",    # ping
    "SNT-469": "T1595.001",    # Nmap ping
    "SNT-687": "T1110",        # SQL Server login
    "SNT-19559": "T1110",      # SSH brute force
    "SNT-25218": "T1110",      # RDP brute force
    "SNT-30754": "T1110",      # WordPress brute force
    "SNT-35935": "T1568.002",  # DGA queries

    # Threat Intel & File Extraction
    "SNT-THREAT-INTEL-001": "T1071",
    "SNT-EXTRACT-001": "T1041",
}

# Snort classtypes. "misc-activity" says nothing about the attack, so the rule name decides.
_CLASSTYPE_MAPPINGS: Dict[str, str] = {
    "attempted-admin": "T1190",
    "attempted-user": "T1190",
    "shellcode-detect": "T1203",
    "successful-admin": "T1068",
    "successful-user": "T1068",
    "trojan-activity": "T1071",
    "web-application-attack": "T1190",
    "network-scan": "T1046",
    "denial-of-service": "T1498",
    "suspicious-login": "T1110",
    "misc-attack": "T1190",
}

# Rule categories. "general" and "policy" are left out for the same reason.
_CATEGORY_MAPPINGS: Dict[str, str] = {
    "recon": "T1595",
    "network_discovery": "T1046",
    "connection_monitoring": "T1046",
    "web-attack": "T1190",
    "web": "T1190",
    "exploit": "T1203",
    "shellcode": "T1203",
    "auth": "T1110",
    "credential_access": "T1110",
    "malware": "T1071",
    "dos": "T1498",
    "protocol": "T1071",
    "behavioral": "T1595",
}

# Words in the rule name, first match wins
_NAME_MAPPINGS = (
    (("scan", "sweep", "nmap", "probe"), "T1046"),
    (("brute force", "login attempt", "password", "auth"), "T1110"),
    (("sql injection", "sqli", "traversal", "xss", "struts", "php"), "T1190"),
    (("backdoor", "c2", "cnc", "metasploit", "irc"), "T1071"),
    (("shellcode", "exploit", "overflow", "eternalblue", "shellshock"), "T1203"),
    (("flood", "denial", "dos"), "T1498"),
)
_FALLBACK = "T1046"

class MitreMapper:
    """Provides MITRE ATT&CK mapping for any SentinelPy detection rule or alert."""

    def __init__(self):
        self._rule_mappings, self._cat_mappings, self._classtype_mappings = (
            {key: _TECHNIQUES[technique] for key, technique in table.items()}
            for table in (_RULE_MAPPINGS, _CATEGORY_MAPPINGS, _CLASSTYPE_MAPPINGS)
        )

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
        for words, technique in _NAME_MAPPINGS:
            if any(word in name_lower for word in words):
                return _TECHNIQUES[technique]

        # 5. Generic fallback
        return _TECHNIQUES[_FALLBACK]

_default_mapper = MitreMapper()

def get_default_mapper() -> MitreMapper:
    return _default_mapper
