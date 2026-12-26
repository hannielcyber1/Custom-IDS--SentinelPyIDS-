"""
SentinelPy IDS/IPS - Main Engine Coordinator
Orchestrates: normalization → GeoIP enrichment → IP reputation → flow tracking →
TCP reassembly → signature detection → behavioral detection → IPS blocking →
file extraction → metrics.
"""

import time
import dataclasses
import threading
from datetime import datetime, timezone
from typing import Iterable, Optional

from sentinelpy.core.packet_record import normalize_packet, with_payload, PacketRecord
from sentinelpy.core.flow_tracker import FlowTracker
from sentinelpy.core.flowbits import FlowBitTracker
from sentinelpy.core.stream_reassembler import StreamReassembler, StreamUpdate
from sentinelpy.rules.loader import RuleCatalog
from sentinelpy.rules.models import SignatureRule
from sentinelpy.detection.signature_engine import SignatureEngine
from sentinelpy.detection.behavior_engine import BehaviorEngine
from sentinelpy.alerts.manager import AlertManager
from sentinelpy.alerts.models import AlertEvent
from sentinelpy.monitoring.metrics import MetricsCollector
from sentinelpy.enrichment.geoip import GeoIPLookup
from sentinelpy.enrichment.ip_reputation import IPReputationChecker
from sentinelpy.ips.blocker import IPSBlocker
from sentinelpy.extraction.file_extractor import FileExtractor


class SentinelEngine:
    def __init__(
        self,
        catalog: RuleCatalog,
        alert_manager: AlertManager,
        metrics: MetricsCollector,
        flow_tracker: Optional[FlowTracker] = None,
        sensor_id: str = "sentinelpy-lab",
        geoip: Optional[GeoIPLookup] = None,
        ip_reputation: Optional[IPReputationChecker] = None,
        ips_blocker: Optional[IPSBlocker] = None,
        file_extractor: Optional[FileExtractor] = None,
        reassembler: Optional[StreamReassembler] = None,
        alert_countries: Iterable[str] = (),
    ):
        self.catalog         = catalog
        self.alert_manager   = alert_manager
        self.metrics         = metrics
        self.flow_tracker    = flow_tracker or FlowTracker()
        self.flowbits        = FlowBitTracker()
        self.reassembler     = reassembler or StreamReassembler()
        self._last_cleanup   = 0.0
        self._packet_time    = 0.0  # capture time of the current packet
        self.signature_engine = SignatureEngine(sensor_id=sensor_id, flowbit_tracker=self.flowbits)
        self.behavior_engine  = BehaviorEngine(self.catalog.behavioral_rules, sensor_id=sensor_id)
        self.geoip           = geoip
        self.alert_countries = {country.upper() for country in alert_countries}
        self.ip_reputation   = ip_reputation
        self.ips_blocker     = ips_blocker
        self.file_extractor  = file_extractor
        self.sensor_id       = sensor_id

        # Background flush thread for file extractor idle flows
        self._stop_event = threading.Event()
        if file_extractor and file_extractor.enabled:
            self._flush_thread = threading.Thread(
                target=self._flush_loop, daemon=True, name="sentinelpy-file-flush"
            )
            self._flush_thread.start()
        else:
            self._flush_thread = None

    # ------------------------------------------------------------------
    def _flush_loop(self):
        """Periodically flush idle flow buffers in the file extractor."""
        while not self._stop_event.wait(10):
            if self.file_extractor:
                extractions = self.file_extractor.flush_idle()
                for meta in extractions:
                    self._emit_extraction_alert(meta)

    def _emit(self, alert: AlertEvent) -> bool:
        """Sends an alert on, dated by the traffic that caused it. True if it was not suppressed."""
        if self._packet_time:
            alert.timestamp = datetime.fromtimestamp(self._packet_time, timezone.utc).isoformat()
        return self.alert_manager.emit(alert)

    def _emit_extraction_alert(self, meta: dict):
        alert = AlertEvent(
            rule_id="SNT-EXTRACT-001",
            rule_name=f"FILE-EXTRACTION {meta['file_type']} Detected in Network Stream",
            detection_type="file-extraction",
            severity=meta["severity"],
            src_ip=meta["src_ip"],
            dst_ip=meta["dst_ip"],
            protocol=meta["protocol"],
            evidence={
                "file_path":   meta["file_path"],
                "file_type":   meta["file_type"],
                "size_bytes":  meta["size_bytes"],
                "sha256":      meta["sha256"],
                "complete":    meta["complete"],
                "flow_key":    meta["flow_key"],
                "extracted_at": meta["extracted_at"],
            },
            sensor=self.sensor_id,
        )
        if self._emit(alert):
            self.metrics.record_alert()

    # ------------------------------------------------------------------
    def _enrich_geoip(self, record: PacketRecord) -> PacketRecord:
        if not self.geoip:
            return record
        src_info = self.geoip.lookup_nowait(record.src_ip) or {}
        dst_info = self.geoip.lookup_nowait(record.dst_ip) or {}
        return dataclasses.replace(
            record,
            src_country=src_info.get("countryCode"),
            dst_country=dst_info.get("countryCode"),
            src_isp=src_info.get("isp"),
        )

    def _check_country(self, record: PacketRecord):
        """Alerts on traffic from or to the configured countries. Never blocks."""
        for country, direction in ((record.src_country, "source"), (record.dst_country, "destination")):
            if country and country.upper() in self.alert_countries:
                alert = AlertEvent(
                    rule_id="SNT-GEO-001",
                    rule_name=f"GEOIP Traffic Involving Watched Country ({country})",
                    detection_type="geoip",
                    severity="low",
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    protocol=record.protocol,
                    evidence={"country": country, "direction": direction, "target_port": record.dst_port},
                    sensor=self.sensor_id,
                    attacker=direction,
                )
                if self._emit(alert):
                    self.metrics.record_alert()

    def _check_ip_reputation(self, record: PacketRecord):
        if not self.ip_reputation or not self.ip_reputation.enabled:
            return
        for ip, direction in ((record.src_ip, "source"), (record.dst_ip, "destination")):
            rep = self.ip_reputation.enrich_ip(ip)
            if rep.is_malicious and rep.reputation_score >= 75:
                threat_fam = rep.threat_family or "Botnet C2"
                alert = AlertEvent(
                    rule_id="SNT-THREAT-INTEL-001",
                    rule_name=f"THREAT-INTEL Known Malicious IP ({threat_fam})",
                    detection_type="threat-intel",
                    severity="critical",
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    protocol=record.protocol,
                    evidence={
                        "blocked_ip": ip,
                        "direction":  direction,
                        "source":     rep.source or "Feodo/AbuseCH Blocklist",
                        "threat_family": rep.threat_family,
                        "threat_category": rep.threat_category,
                        "reputation_score": rep.reputation_score,
                        "packet_length": record.packet_length,
                    },
                    sensor=self.sensor_id,
                    attacker=direction,
                )
                if self._emit(alert):
                    self.metrics.record_alert()
                # Auto-block via IPS if enabled, also during the alert cooldown
                if (self.ips_blocker and self.ips_blocker.should_block("critical")
                        and not self.alert_manager.is_silenced(alert)):
                    # Block the listed address itself, which is not always the sender
                    self.ips_blocker.block(
                        ip,
                        reason=f"Threat Intel Malicious IP ({threat_fam})",
                        rule_id="SNT-THREAT-INTEL-001",
                    )

    def _maybe_block(self, alert: AlertEvent):
        """After an alert fires, block the attacking side of the packet if configured."""
        if not self.ips_blocker or not alert.attacker_ip:
            return
        if self.ips_blocker.should_block(alert.severity):
            self.ips_blocker.block(
                alert.attacker_ip,
                reason=alert.rule_name,
                rule_id=alert.rule_id,
            )

    def _feed_extractor(self, record: PacketRecord, update: StreamUpdate):
        """Feed newly reassembled stream data into the file extractor."""
        for meta in self.file_extractor.observe_stream(
            stream_key=update.key,
            src_ip=record.src_ip,
            dst_ip=record.dst_ip,
            data=update.data,
            restart=update.is_new_connection or update.lost_data,
        ):
            self._emit_extraction_alert(meta)

    def _inspect_signatures(self, record: PacketRecord, update: Optional[StreamUpdate]):
        """Checks the packet by itself, then together with the data that preceded it."""
        candidates = self.catalog.get_candidate_signatures(record)
        matched = update.matched_rules if update else set()
        for rule in candidates:
            if self.signature_engine.matches(rule, record):
                matched.add(rule.id)
                self._on_signature_match(rule, record)

        if not update or update.window == record.payload_bytes:
            return  # nothing beyond this packet to look at
        if update.window[:2] == b"\x17\x03":
            return  # encrypted TLS data
        stream_record = None
        for rule in candidates:
            if rule.id in matched or not rule.match.inspects_payload:
                continue
            if rule.match.needs_message_start and not update.from_message_start:
                continue
            if stream_record is None:
                stream_record = with_payload(record, update.window)
            if self.signature_engine.matches(rule, stream_record):
                matched.add(rule.id)
                self._on_signature_match(rule, stream_record)

    def _on_signature_match(self, rule: SignatureRule, record: PacketRecord):
        if not self.signature_engine.exceeds_rate(rule, record):
            return
        alert = self.signature_engine.build_alert(rule, record)
        if self.ip_reputation and self.ip_reputation.enabled:
            rep = self.ip_reputation.enrich_ip(record.src_ip)
            if rep.is_malicious:
                alert.evidence["threat_intel"] = rep.to_dict()
        if self._emit(alert):
            self.metrics.record_alert()
            # IPS: block the attacking side if severity warrants it
            self._maybe_block(alert)
        # Apply flowbits_set side-effect
        self.signature_engine.apply_flowbits(rule, record)

    def _clean_up(self, now: float):
        """Every 30 s of traffic, drop the state of connections and hosts that went quiet."""
        if 0 <= now - self._last_cleanup < 30:
            return
        self._last_cleanup = now
        self.flow_tracker.expire_idle_flows(now)
        self.reassembler.expire_idle(now, self.flow_tracker.idle_timeout)
        self.flowbits.keep_only(self.flow_tracker.flows)
        self.behavior_engine.forget_idle(now)

    # ------------------------------------------------------------------
    def process_packet(self, raw_pkt):
        """Full detection pipeline for a single raw packet."""
        t_start = time.perf_counter()
        pkt_len = len(raw_pkt)

        # 1. Normalization (includes JA3 + HTTP parsing)
        record = normalize_packet(raw_pkt)
        if record is None:
            self.metrics.record_packet(pkt_len, valid=False)
            return

        self._packet_time = record.timestamp

        # 2. GeoIP Enrichment
        record = self._enrich_geoip(record)
        self._check_country(record)

        # 3. IP Reputation / Blocklist check
        self._check_ip_reputation(record)

        # 4. Flow Tracking
        self.flow_tracker.update(record)

        self._clean_up(record.timestamp)
        if "S" in record.tcp_flags and "A" not in record.tcp_flags:
            self.flowbits.clear_flow(record.flow_key)  # new connection reusing the same ports

        # 5. TCP Reassembly & File Extraction
        update = self.reassembler.process(record)
        if update and self.file_extractor:
            self._feed_extractor(record, update)

        # 6. Signature-based Inspection
        self._inspect_signatures(record, update)

        # 7. Behavioral Anomaly Inspection
        for b_alert in self.behavior_engine.observe(record):
            if self.ip_reputation and self.ip_reputation.enabled:
                rep = self.ip_reputation.enrich_ip(record.src_ip)
                if rep.is_malicious:
                    b_alert.evidence["threat_intel"] = rep.to_dict()
            if self._emit(b_alert):
                self.metrics.record_alert()
                self._maybe_block(b_alert)

        # 8. Metrics
        latency = time.perf_counter() - t_start
        self.metrics.record_packet(pkt_len, valid=True, latency=latency)

    def stop(self):
        """Cleanly stop background threads."""
        self._stop_event.set()
        if self.file_extractor:
            for meta in self.file_extractor.flush_all():
                self._emit_extraction_alert(meta)
        if self.ips_blocker:
            self.ips_blocker.stop()
