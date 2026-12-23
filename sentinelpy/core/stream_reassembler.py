"""
SentinelPy IDS - TCP Stream Reassembler
Puts TCP segments back in order so detection sees what the receiving application sees,
even when an attack is split across packets, reordered or retransmitted.
"""

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, Optional, Set

from sentinelpy.core.packet_record import PacketRecord

_SEQ_SPACE = 2 ** 32


def _seq_distance(seq: int, reference: int) -> int:
    """Signed distance between sequence numbers, allowing for wrap-around at 2**32."""
    return (seq - reference + _SEQ_SPACE // 2) % _SEQ_SPACE - _SEQ_SPACE // 2


@dataclass
class _Stream:
    """One direction of a TCP connection."""
    flow_key: str
    last_seen: float
    next_seq: Optional[int] = None
    pending: Dict[int, bytes] = field(default_factory=dict)  # early segments, by sequence number
    pending_bytes: int = 0
    # The current message: everything sent since the other side last sent data
    window: bytes = b""
    message_length: int = 0
    message_ended: bool = False
    matched_rules: Set[str] = field(default_factory=set)


@dataclass
class StreamUpdate:
    """What one packet added to its stream."""
    key: str
    data: bytes                # bytes that became readable in order
    window: bytes              # recent part of the current message, including `data`
    from_message_start: bool   # whether `window` begins where the message begins
    lost_data: bool            # some bytes before `data` were never captured
    is_new_connection: bool
    matched_rules: Set[str]    # rules that already matched this message; shared, updated by the engine


class StreamReassembler:
    """
    Memory is bounded: per stream by `inspect_limit` and `max_pending`, overall by `max_streams`
    and `max_total_pending`. When segments go missing, reassembly skips the hole rather than stall.
    """

    def __init__(
        self,
        max_streams: int = 10000,
        inspect_limit: int = 16 * 1024,
        overlap: int = 1024,
        max_pending: int = 256 * 1024,
        max_total_pending: int = 64 * 1024 * 1024,
        max_pending_segments: int = 64,
    ):
        self.max_streams = max_streams
        self.inspect_limit = inspect_limit  # messages up to this size are inspected as a whole
        self.overlap = overlap              # beyond it, how much earlier data to look at again
        self.max_pending = max_pending
        self.max_total_pending = max_total_pending
        self.max_pending_segments = max_pending_segments
        self._streams: "OrderedDict[str, _Stream]" = OrderedDict()
        self._total_pending = 0

    def process(self, record: PacketRecord) -> Optional[StreamUpdate]:
        """Adds a TCP packet. Returns None when it brought no new readable data."""
        if record.protocol != "tcp" or record.tcp_seq is None:
            return None

        key = f"{record.src_ip}:{record.src_port}>{record.dst_ip}:{record.dst_port}"
        if "S" in record.tcp_flags:
            stream = self._open(key, record)
            stream.next_seq = (record.tcp_seq + 1) % _SEQ_SPACE
            return None if not record.payload_bytes else self._add(key, stream, record, stream.next_seq, True)

        if not record.payload_bytes:
            return None
        stream = self._streams.get(key)
        is_new = stream is None
        if is_new:  # capture started in the middle of the connection
            stream = self._open(key, record)
            stream.next_seq = record.tcp_seq
        return self._add(key, stream, record, record.tcp_seq, is_new)

    def _open(self, key: str, record: PacketRecord) -> _Stream:
        self._forget(key)
        while len(self._streams) >= self.max_streams:
            self._forget(next(iter(self._streams)))
        stream = self._streams[key] = _Stream(flow_key=record.flow_key, last_seen=record.timestamp)
        return stream

    def _forget(self, key: str) -> None:
        stream = self._streams.pop(key, None)
        if stream:
            self._total_pending -= stream.pending_bytes

    def _add(
        self, key: str, stream: _Stream, record: PacketRecord, seq: int, is_new: bool
    ) -> Optional[StreamUpdate]:
        stream.last_seen = record.timestamp
        self._streams.move_to_end(key)

        payload = record.payload_bytes
        lost_data = False
        if _seq_distance(seq, stream.next_seq) > 0:
            if seq not in stream.pending:  # on conflicting retransmissions the first copy wins
                stream.pending[seq] = payload
                stream.pending_bytes += len(payload)
                self._total_pending += len(payload)
            if (
                len(stream.pending) <= self.max_pending_segments
                and stream.pending_bytes <= self.max_pending
                and self._total_pending <= self.max_total_pending
            ):
                return None
            # The missing segment is not coming: carry on from the earliest one we have
            stream.next_seq = min(stream.pending, key=lambda s: _seq_distance(s, stream.next_seq))
            lost_data = True
            data = b""
        else:
            data = self._consume(stream, seq, payload)
        data += self._drain(stream)
        if not data:
            return None

        self._append_to_message(stream, record, data, lost_data)
        return StreamUpdate(
            key=key,
            data=data,
            window=stream.window,
            from_message_start=len(stream.window) == stream.message_length,
            lost_data=lost_data,
            is_new_connection=is_new,
            matched_rules=stream.matched_rules,
        )

    @staticmethod
    def _consume(stream: _Stream, seq: int, payload: bytes) -> bytes:
        """Returns the part of a segment that has not been read yet and moves past it."""
        fresh = payload[-_seq_distance(seq, stream.next_seq):]
        if len(payload) + _seq_distance(seq, stream.next_seq) <= 0:
            return b""  # plain retransmission
        stream.next_seq = (seq + len(payload)) % _SEQ_SPACE
        return fresh

    def _drain(self, stream: _Stream) -> bytes:
        """Reads the pending segments that have become contiguous."""
        parts = []
        while stream.pending:
            seq = min(stream.pending, key=lambda s: _seq_distance(s, stream.next_seq))
            if _seq_distance(seq, stream.next_seq) > 0:
                break
            payload = stream.pending.pop(seq)
            stream.pending_bytes -= len(payload)
            self._total_pending -= len(payload)
            parts.append(self._consume(stream, seq, payload))
        return b"".join(parts)

    def _append_to_message(self, stream: _Stream, record: PacketRecord, data: bytes, lost_data: bool) -> None:
        if stream.message_ended or lost_data:
            stream.window = b""
            stream.message_length = 0
            stream.message_ended = False
            stream.matched_rules = set()

        stream.window += data
        stream.message_length += len(data)
        if stream.message_length > self.inspect_limit:
            stream.window = stream.window[-(self.overlap + len(data)):]

        # This side is talking, so whatever the other side was saying is finished
        reverse = self._streams.get(
            f"{record.dst_ip}:{record.dst_port}>{record.src_ip}:{record.src_port}"
        )
        if reverse:
            reverse.message_ended = True

    def expire_idle(self, now: float, idle_timeout: float) -> None:
        for key in [k for k, s in self._streams.items() if now - s.last_seen > idle_timeout]:
            self._forget(key)

    def active_streams(self) -> int:
        return len(self._streams)
