"""
SentinelPy IDS - Snort Rule Importer
Parses Snort/Suricata .rules format and converts them to SentinelPy YAML signature rules.

Supported Snort keywords:
  msg, sid, rev, classtype, reference, content (with nocase, depth, offset, distance,
  within and negation, in Snort 2 or Snort 3 syntax), pcre, isdataat:N,relative, itype,
  icode, flags, flowbits set/isset, detection_filter

All content and pcre options of a rule must match, exactly as in Snort.

Approximated: HTTP and file buffers (http_uri, file_data, ...) are searched in the whole packet.
Imported but disabled: rules whose other conditions cannot be expressed (byte_test, dsize, ...),
because ignoring a condition would make them alert on harmless traffic.
"""

import ipaddress
import re
import logging
import yaml
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple

from pydantic import ValidationError

from sentinelpy.rules.models import SignatureRule

logger = logging.getLogger("sentinelpy.snort_importer")

# ---------------------------------------------------------------------------
# Classtype → SentinelPy severity / category mapping
# ---------------------------------------------------------------------------
CLASSTYPE_SEVERITY: Dict[str, str] = {
    "attempted-admin":        "critical",
    "attempted-user":         "high",
    "shellcode-detect":       "critical",
    "successful-admin":       "critical",
    "successful-user":        "high",
    "trojan-activity":        "high",
    "unsuccessful-user":      "medium",
    "web-application-attack": "high",
    "web-application-activity": "medium",
    "network-scan":           "medium",
    "denial-of-service":      "high",
    "non-standard-protocol":  "low",
    "protocol-command-decode":"low",
    "system-call-detect":     "medium",
    "unusual-client-port-connection": "medium",
    "policy-violation":       "low",
    "suspicious-login":       "high",
    "suspicious-filename-detect": "medium",
    "misc-activity":          "low",
    "misc-attack":            "medium",
    "default":                "medium",
}

CLASSTYPE_CATEGORY: Dict[str, str] = {
    "attempted-admin":          "exploit",
    "attempted-user":           "exploit",
    "shellcode-detect":         "shellcode",
    "successful-admin":         "exploit",
    "successful-user":          "exploit",
    "trojan-activity":          "malware",
    "unsuccessful-user":        "auth",
    "web-application-attack":   "web-attack",
    "web-application-activity": "web",
    "network-scan":             "recon",
    "denial-of-service":        "dos",
    "non-standard-protocol":    "protocol",
    "protocol-command-decode":  "protocol",
    "system-call-detect":       "exploit",
    "unusual-client-port-connection": "network",
    "policy-violation":         "policy",
    "suspicious-login":         "auth",
    "suspicious-filename-detect": "malware",
    "misc-activity":            "general",
    "misc-attack":              "general",
    "default":                  "general",
}

# Snort address/port variables. Addresses match anything; ports use these defaults.
_SNORT_VAR_RE = re.compile(r"^!?\$\w+$")
_PORT_VARIABLES: Dict[str, List[int]] = {
    "$HTTP_PORTS": [80, 8080, 8000, 8888, 3000],
}
_MAX_LISTED_PORTS = 1024

# Options that carry no matching condition of their own
_INFORMATIONAL = {
    "msg", "sid", "rev", "gid", "classtype", "reference", "metadata", "priority", "service",
    "flow", "fast_pattern", "rem", "tag", "logto", "pkt_data", "rawbytes", "soid",
}
_CONTENT_MODIFIERS = ("nocase", "offset", "depth", "distance", "within")
_BUFFER_RE = re.compile(r"^(http_\w+|file_data|raw_data)$")
_SCAPY_FLAG_ORDER = "FSRPAUEC"


class UnsupportedRule(Exception):
    """The rule cannot be converted without changing its meaning."""


# Regex to split a rule into header and options
_RULE_PATTERN = re.compile(
    r"^(?P<action>\w+)\s+"
    r"(?P<proto>\w+)\s+"
    r"(?P<src_ip>\S+)\s+"
    r"(?P<src_port>\S+)\s+"
    r"(?P<dir>->|<>)\s+"
    r"(?P<dst_ip>\S+)\s+"
    r"(?P<dst_port>\S+)\s+"
    r"\((?P<options>.+)\)\s*$",
    re.DOTALL,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_ports(spec: str) -> Tuple[Optional[List[int]], Optional[Tuple[int, int]]]:
    """
    Convert a Snort port spec to (list of ports, None), (None, range) or (None, None) for any.
    """
    spec = spec.strip()
    if spec in _PORT_VARIABLES:
        return list(_PORT_VARIABLES[spec]), None
    if spec == "any" or _SNORT_VAR_RE.match(spec):
        return None, None
    if "!" in spec:
        raise UnsupportedRule(f"negated_ports:{spec}")

    ranges: List[Tuple[int, int]] = []
    for part in spec.strip("[]").split(","):
        part = part.strip()
        if part in _PORT_VARIABLES:
            ranges.extend((p, p) for p in _PORT_VARIABLES[part])
            continue
        low, colon, high = part.partition(":")
        try:
            first = int(low) if low else 0
            last = (int(high) if high else 65535) if colon else first
        except ValueError:
            raise UnsupportedRule(f"bad_ports:{spec}") from None
        ranges.append((first, last))

    if sum(last - first + 1 for first, last in ranges) <= _MAX_LISTED_PORTS:
        return sorted({p for first, last in ranges for p in range(first, last + 1)}), None
    if len(ranges) == 1:
        return None, ranges[0]
    raise UnsupportedRule(f"too_many_ports:{spec}")


def _parse_address(spec: str) -> Optional[str]:
    """Convert a Snort address to an IP/CIDR string, or None when it matches anything."""
    if spec == "any" or _SNORT_VAR_RE.match(spec):
        return None
    try:
        ipaddress.ip_network(spec, strict=False)
    except ValueError:
        raise UnsupportedRule(f"address:{spec}") from None
    return spec


def _split_unquoted(text: str, separator: str) -> List[str]:
    """Split on a separator, ignoring separators that are inside quotes or escaped."""
    parts, current, quoted, i = [], [], False, 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            current.append(text[i:i + 2])
            i += 2
            continue
        if char == '"':
            quoted = not quoted
        if char == separator and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


def _parse_options(options_str: str) -> List[Tuple[str, str]]:
    """Split rule options into (keyword, raw value) pairs. Order matters for content modifiers."""
    pairs = []
    for option in _split_unquoted(options_str, ";"):
        # "depth:4" is standard, but "depth 4" occurs in hand-written rules
        key, value = re.match(r"([^\s:]+)\s*:?\s*(.*)", option, re.DOTALL).groups()
        pairs.append((key.strip().lower(), value.strip()))
    return pairs


def _unquote(value: str) -> Tuple[bool, str]:
    """Strip the quotes and leading "!" from a value. Returns (negated, text)."""
    negated = value.startswith("!")
    return negated, value.lstrip("!").strip().removeprefix('"').removesuffix('"')


def _parse_int(value: str) -> int:
    try:
        return int(value.strip())
    except ValueError:
        # Usually a variable set by byte_extract
        raise UnsupportedRule(f"non_numeric_value:{value}") from None


def _apply_modifier(content: Dict[str, Any], name: str, value: str) -> None:
    content[name] = True if name == "nocase" else _parse_int(value)


def _parse_content(value: str) -> Tuple[Dict[str, Any], List[str]]:
    """Parse `[!]"text"[,modifier [value]]...` into a content dict and any unknown modifiers."""
    parts = _split_unquoted(value, ",")
    if not parts:
        raise UnsupportedRule("empty_content")
    negated, text = _unquote(parts[0])
    content: Dict[str, Any] = {"pattern": re.sub(r'\\([\\";:])', r"\1", text)}
    if negated:
        content["negated"] = True
    unknown = []
    for modifier in parts[1:]:  # Snort 3 style
        name, _, argument = modifier.partition(" ")
        if name in _CONTENT_MODIFIERS:
            _apply_modifier(content, name, argument)
        elif name not in _INFORMATIONAL and not name.startswith("fast_pattern"):
            unknown.append(name)
    return content, unknown


def _clean_pcre(pcre_val: str) -> str:
    """
    Strip Snort PCRE delimiters (/pattern/flags) to a Python-compatible regex string.
    Snort flags: i (nocase), s (dotall), m (multiline), x (extended).
    """
    pcre_val = pcre_val.strip()
    if not pcre_val.startswith("/"):
        return pcre_val
    # Find the closing delimiter
    end = pcre_val.rfind("/")
    if end <= 0:
        return pcre_val
    pattern = pcre_val[1:end]
    flags_str = pcre_val[end + 1:]

    inline_flags = ""
    if "i" in flags_str:
        inline_flags += "i"
    if "s" in flags_str:
        inline_flags += "s"
    if "m" in flags_str:
        inline_flags += "m"
    if "x" in flags_str:
        inline_flags += "x"

    if inline_flags:
        return f"(?{inline_flags}){pattern}"
    return pattern


# ---------------------------------------------------------------------------
# Main Converter
# ---------------------------------------------------------------------------

class SnortImportResult:
    def __init__(self):
        self.converted: List[Dict[str, Any]] = []
        self.skipped: List[str] = []   # (reason)
        self.warnings: List[str] = []

    @property
    def converted_count(self) -> int:
        return len(self.converted)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped)


def convert_rule(raw_rule: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Parse a single Snort rule line and return (sentinelpy_rule_dict, skip_reason).
    Returns (None, reason) if the rule cannot be converted.
    Returns (rule_dict, None) on success.
    """
    raw_rule = raw_rule.strip()
    # Skip comments and blanks
    if not raw_rule or raw_rule.startswith("#"):
        return None, "comment/blank"

    m = _RULE_PATTERN.match(raw_rule)
    if not m:
        return None, "rule_parse_failed"

    # Only support alert/log/drop – skip pass/sdrop
    action = m.group("action").lower()
    if action not in ("alert", "log", "drop"):
        return None, f"unsupported_action:{action}"

    try:
        rule_dict = _convert(m)
        SignatureRule(**rule_dict)  # catches invalid regexes, hex and protocols here, not at runtime
    except UnsupportedRule as exc:
        return None, str(exc)
    except ValidationError as exc:
        return None, f"invalid_rule:{exc.errors()[0]['msg']}"
    return rule_dict, None


def _convert(m: "re.Match[str]") -> Dict[str, Any]:
    options = _parse_options(m.group("options"))

    def values(keyword: str) -> List[str]:
        return [_unquote(v)[1] for k, v in options if k == keyword]

    if not values("sid"):
        raise UnsupportedRule("no_sid")
    sid = values("sid")[0]
    name = re.sub(r'\\([\\";:])', r"\1", (values("msg") or [f"Snort-SID-{sid}"])[0])
    classtype = (values("classtype") or ["default"])[0]
    severity = CLASSTYPE_SEVERITY.get(classtype, "medium")
    category = CLASSTYPE_CATEGORY.get(classtype, "general")

    # --- Header ---
    if m.group("proto").lower() not in ("tcp", "udp", "icmp", "ip"):
        # Snort 3 service rules (http, ssl, ...) and others have no packet-level equivalent
        raise UnsupportedRule(f"protocol:{m.group('proto')}")
    match: Dict[str, Any] = {"protocol": m.group("proto").lower()}
    if m.group("dir") == "<>" and not (
        m.group("src_ip") == m.group("dst_ip") and m.group("src_port") == m.group("dst_port")
    ):
        raise UnsupportedRule("bidirectional")
    for side in ("source", "destination"):
        prefix = "src" if side == "source" else "dst"
        address = _parse_address(m.group(f"{prefix}_ip"))
        if address:
            match[f"{side}_ip"] = address
        ports, port_range = _parse_ports(m.group(f"{prefix}_port"))
        if ports and len(ports) == 1:
            match[f"{side}_port"] = ports[0]
        elif ports:
            match[f"{side}_ports"] = ports
        elif port_range:
            match[f"{side}_port_range"] = list(port_range)

    # --- Options ---
    contents: List[Dict[str, Any]] = []
    regexes: List[str] = []
    ignored: List[str] = []       # conditions that could not be expressed
    uses_buffer = False
    detection_filter = None

    for key, value in options:
        if key in _INFORMATIONAL:
            continue
        if key == "content":
            content, unknown = _parse_content(value)
            contents.append(content)
            for modifier in unknown:
                if _BUFFER_RE.match(modifier):
                    uses_buffer = True
                else:
                    ignored.append(modifier)
        elif key in _CONTENT_MODIFIERS and contents:  # Snort 2 style
            _apply_modifier(contents[-1], key, value)
        elif key == "isdataat":
            args = [a.strip() for a in value.split(",")]
            if "relative" in args and args[0].isdigit() and contents and not contents[-1].get("negated"):
                # isdataat:N,relative means a byte exists N positions after the last match
                contents[-1]["min_bytes_after"] = int(args[0])
            else:
                ignored.append(key)
        elif key == "pcre":
            negated, pattern = _unquote(value)
            if negated:
                ignored.append("negated pcre")
            else:
                regexes.append(_clean_pcre(pattern))
        elif key in ("itype", "icode"):
            if value.isdigit():
                match["icmp_type" if key == "itype" else "icmp_code"] = int(value)
            else:
                ignored.append(key)
        elif key == "flags":
            letters = value.split(",")[0].strip().upper()
            if letters and set(letters) <= set("FSRPAU"):
                match["tcp_flags"] = {"exact": "".join(sorted(letters, key=_SCAPY_FLAG_ORDER.index))}
            else:
                ignored.append(key)
        elif key == "flowbits":
            parts = [p.strip() for p in value.split(",")]
            operation, bit = parts[0].lower(), parts[1] if len(parts) > 1 else ""
            target = {"set": "flowbits_set", "isset": "flowbits_isset"}.get(operation)
            if target and bit and target not in match:
                match[target] = bit
            else:
                ignored.append(f"flowbits:{operation}")
        elif key == "detection_filter":
            args = dict(part.split(None, 1) for part in value.split(",") if len(part.split(None, 1)) == 2)
            if args.keys() >= {"track", "count", "seconds"}:
                detection_filter = {
                    "track": args["track"].strip(),
                    "count": _parse_int(args["count"]),
                    "seconds": _parse_int(args["seconds"]),
                }
            else:
                ignored.append(key)
        elif _BUFFER_RE.match(key):
            uses_buffer = True
        else:
            ignored.append(key)

    if uses_buffer:
        # Positions refer to the buffer, not the packet, so they would point at the wrong bytes
        for content in contents:
            for modifier in ("offset", "depth", "distance", "within"):
                content.pop(modifier, None)
    if contents:
        match["contents"] = contents
    if regexes:
        match["regex"] = regexes[0] if len(regexes) == 1 else regexes

    # --- Build tags ---
    revision = (values("rev") or ["N/A"])[0]
    tags: List[str] = [f"snort-sid:{sid}", f"classtype:{classtype}"]
    if values("rev"):
        tags.append(f"rev:{revision}")
    tags.extend(f"ref:{ref[:60]}" for ref in values("reference")[:2])  # cap references

    # --- Assemble rule dict ---
    description = f"Imported from Snort community rules. SID:{sid} Rev:{revision}"
    if ignored:
        description += (
            f". Disabled: unsupported condition(s) {', '.join(dict.fromkeys(ignored))}"
            " would be ignored, causing false alerts"
        )
    rule_dict: Dict[str, Any] = {
        "id":          f"SNT-{sid}",
        "name":        name,
        "enabled":     not ignored,
        "category":    category,
        "severity":    severity,
        "description": description,
        "tags":        tags,
        "match":       match,
    }
    if detection_filter:
        rule_dict["detection_filter"] = detection_filter
    if m.group("src_ip") == "$HOME_NET" and m.group("dst_ip") != "$HOME_NET":
        # Traffic leaving the protected network: the outside party is the attacker
        rule_dict["attacker"] = "destination"
    return rule_dict


def import_rules_file(rules_path: str) -> SnortImportResult:
    """
    Read a Snort .rules file and convert all rules to SentinelPy format.
    Returns an SnortImportResult with converted rules, skipped counts and warnings.
    """
    result = SnortImportResult()
    path = Path(rules_path)
    if not path.exists():
        raise FileNotFoundError(f"Rules file not found: {rules_path}")

    seen_sids: set = set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            rule_dict, skip_reason = convert_rule(line)
            if rule_dict is None:
                if skip_reason not in ("comment/blank",):
                    result.skipped.append(f"Line {lineno}: {skip_reason} → {line[:80]}")
                continue

            sid_tag = next((t for t in rule_dict["tags"] if t.startswith("snort-sid:")), None)
            sid_val = sid_tag.split(":")[1] if sid_tag else rule_dict["id"]
            if sid_val in seen_sids:
                result.warnings.append(f"Line {lineno}: Duplicate SID {sid_val} — skipping")
                continue
            seen_sids.add(sid_val)
            result.converted.append(rule_dict)
            if not rule_dict["enabled"]:
                result.warnings.append(f"Line {lineno}: {rule_dict['id']} imported but disabled (unsupported conditions)")

    return result


def save_as_yaml(result: SnortImportResult, output_path: str) -> int:
    """
    Write the converted rules to a SentinelPy YAML signature file.
    Returns the number of rules written.
    """
    if not result.converted:
        return 0

    data = {
        "schema_version": 1,
        "rules": result.converted,
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        yaml.dump(data, f, allow_unicode=True, sort_keys=False, default_flow_style=False)
    return len(result.converted)


def import_snort_rules(rules_path: str, output_path: str) -> SnortImportResult:
    """
    High-level entry point: parse, convert, and save Snort rules to YAML.
    """
    result = import_rules_file(rules_path)
    if result.converted:
        save_as_yaml(result, output_path)
    return result
