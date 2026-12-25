"""
SentinelPy IDS - Rule Schema Models
Defines Pydantic models for signature and behavioral rules.
"""

import re
from functools import cached_property, lru_cache
from typing import List, Literal, Optional, Tuple, Union, Dict, Any
from pydantic import BaseModel, Field, field_validator

_HEX_BLOCK = re.compile(r"\|([0-9A-Fa-f\s]*)\|")

@lru_cache(maxsize=None)
def pattern_to_bytes(pattern: str) -> bytes:
    """Converts Snort content notation, e.g. "BN|10 00|", to the raw bytes it stands for."""
    parts = _HEX_BLOCK.split(pattern)  # text, hex, text, hex, ..., text
    if any("|" in text for text in parts[::2]):
        raise ValueError(f"Invalid hex block in content pattern: {pattern!r}")
    return b"".join(
        bytes.fromhex(part) if i % 2 else part.encode("utf-8")
        for i, part in enumerate(parts)
    )

class ContentMatch(BaseModel):
    any_of: Optional[List[str]] = None
    exact: Optional[str] = None
    nocase: bool = True

class ContentPattern(BaseModel):
    """
    One byte pattern with Snort semantics. Text may embed hex as |0D 0A| (a literal pipe is |7C|).
    offset/depth count from the payload start, distance/within from the end of the previous match.
    """
    pattern: str
    nocase: bool = False
    negated: bool = False
    offset: Optional[int] = None
    depth: Optional[int] = None
    distance: Optional[int] = None
    within: Optional[int] = None
    min_bytes_after: Optional[int] = None

    @field_validator("pattern")
    @classmethod
    def _check_pattern(cls, value: str) -> str:
        if not pattern_to_bytes(value):
            raise ValueError("Content pattern must not be empty")
        return value

    @property
    def is_relative(self) -> bool:
        return self.distance is not None or self.within is not None

class DetectionFilter(BaseModel):
    """Only alert once more than `count` matches were seen from/to one host within `seconds`."""
    track: Literal["by_src", "by_dst"] = "by_src"
    count: int = Field(ge=1)
    seconds: int = Field(ge=1)

class TcpFlagsMatch(BaseModel):
    contains: Optional[str] = None
    exact: Optional[str] = None

class SignatureMatch(BaseModel):
    protocol: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    source_ports: Optional[List[int]] = None
    source_port_range: Optional[Tuple[int, int]] = None
    destination_port: Optional[int] = None
    destination_ports: Optional[List[int]] = None
    destination_port_range: Optional[Tuple[int, int]] = None
    ports: Optional[List[int]] = None
    tcp_flags: Optional[Union[str, TcpFlagsMatch]] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    content: Optional[Union[str, ContentMatch]] = None
    contents: Optional[List[ContentPattern]] = None  # every pattern must match, in order
    regex: Optional[Union[str, List[str]]] = None     # every regex must match
    url_decode: bool = False  # test regexes against the URL-decoded payload
    magic_bytes: Optional[str] = None
    tls_sni: Optional[Union[str, List[str]]] = None
    # --- JA3 TLS fingerprint matching ---
    ja3: Optional[str] = None
    ja3_list: Optional[List[str]] = None
    # --- HTTP protocol fields ---
    http_uri: Optional[str] = None
    http_user_agent: Optional[str] = None
    http_method: Optional[str] = None
    # --- GeoIP country filter ---
    geoip_country: Optional[Union[str, List[str]]] = None
    # --- Flowbits stateful detection ---
    flowbits_isset: Optional[str] = None
    flowbits_set: Optional[str] = None

    @field_validator("regex")
    @classmethod
    def _check_regex(cls, value):
        for pattern in [value] if isinstance(value, str) else value or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex {pattern!r}: {exc}") from exc
        return value

    @cached_property
    def inspects_payload(self) -> bool:
        return bool(
            self.content or self.contents or self.regex or self.magic_bytes or self.tls_sni
            or self.ja3 or self.ja3_list or self.http_uri or self.http_user_agent or self.http_method
        )

    @cached_property
    def needs_message_start(self) -> bool:
        """Whether the rule refers to positions or fields at the beginning of a message."""
        regexes = [self.regex] if isinstance(self.regex, str) else self.regex or []
        return bool(
            self.tls_sni or self.ja3 or self.ja3_list
            or self.http_uri or self.http_user_agent or self.http_method
            or any(c.offset is not None or c.depth is not None for c in self.contents or [])
            or any("\\A" in r or "^" in r for r in regexes)
        )

class SignatureRule(BaseModel):
    id: str
    name: str
    enabled: bool = True
    category: str = "general"
    severity: str = Field(default="medium", pattern="^(informational|low|medium|high|critical)$")
    match: SignatureMatch
    detection_filter: Optional[DetectionFilter] = None
    # Which side of a matching packet is the attacker: the one incidents name and the IPS blocks
    attacker: Literal["source", "destination", "none"] = "source"
    description: str = ""
    tags: List[str] = Field(default_factory=list)

class BehavioralScope(BaseModel):
    source: str = "source_ip"
    destination: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

class BehavioralRule(BaseModel):
    id: str
    name: str
    enabled: bool = True
    category: str = "behavioral"
    severity: str = Field(default="medium", pattern="^(informational|low|medium|high|critical)$")
    detector: str
    scope: BehavioralScope = Field(default_factory=BehavioralScope)
    window_seconds: int = 10
    threshold: Dict[str, Any] = Field(default_factory=dict)
    description: str = ""
    tags: List[str] = Field(default_factory=list)

class RuleFile(BaseModel):
    schema_version: int = 1
    rules: List[Dict[str, Any]]
