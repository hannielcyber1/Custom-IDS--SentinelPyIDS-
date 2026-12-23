"""TCP reassembly, detection across packets, and file extraction from streams."""

import gzip
import hashlib
import random

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw

from sentinelpy.core.packet_record import normalize_packet
from sentinelpy.core.stream_reassembler import StreamReassembler
from sentinelpy.extraction.file_extractor import FileExtractor
from sentinelpy.extraction.http_body import HttpBodySplitter

CLIENT, SERVER = "192.168.1.10", "93.184.216.34"


class Side:
    """Builds the packets one side of a connection sends, tracking its sequence number."""

    def __init__(self, src, dst, sport, dport, seq=1000):
        self.ip, self.ports, self.seq = IP(src=src, dst=dst), (sport, dport), seq

    def packet(self, data=b"", flags="PA", seq=None):
        pkt = self.ip / TCP(sport=self.ports[0], dport=self.ports[1], flags=flags,
                            seq=(self.seq if seq is None else seq) % 2**32)
        return pkt / Raw(data) if data else pkt

    def send(self, data, size=1400):
        packets = []
        for i in range(0, len(data), size):
            packets.append(self.packet(data[i:i + size]))
            self.seq += len(data[i:i + size])
        return packets


@pytest.fixture
def client():
    return Side(CLIENT, SERVER, 50000, 80)


@pytest.fixture
def server():
    return Side(SERVER, CLIENT, 80, 50000)


def reassemble(packets, **options):
    reassembler = StreamReassembler(**options)
    updates = [reassembler.process(normalize_packet(p)) for p in packets]
    return [u for u in updates if u]


def stream_data(packets, **options):
    return b"".join(u.data for u in reassemble(packets, **options))


# --- Reassembler -----------------------------------------------------------

DATA = bytes(range(256)) * 20


@pytest.mark.parametrize("start", [0, 1000, 2**32 - 700])  # the last one wraps around
def test_segments_are_put_in_order_whatever_happens(start):
    rng = random.Random(start)
    for _ in range(20):
        side = Side(CLIENT, SERVER, 1, 80, start)
        syn = side.packet(flags="S", seq=start - 1)
        segments = side.send(DATA, size=300)
        # duplicates, overlaps and shuffling
        for _ in range(5):
            offset = rng.randrange(len(DATA) - 500)
            segments.append(side.packet(DATA[offset:offset + 500], seq=start + offset))
        rng.shuffle(segments)
        assert stream_data([syn] + segments) == DATA


def test_first_copy_wins_when_retransmission_differs(client):
    a, b, c = client.send(b"AAABBBCCC", size=3)
    fake = client.packet(b"XXX", seq=1003)
    assert stream_data([a, c, b, fake]) == b"AAABBBCCC"
    assert stream_data([a, b, fake, c]) == b"AAABBBCCC"


def test_lost_segment_does_not_stall_the_stream(client):
    packets = client.send(b"x" * 100, size=1)
    updates = reassemble([packets[0]] + packets[2:], max_pending_segments=10)
    assert sum(len(u.data) for u in updates) == 99
    assert [u.lost_data for u in updates].count(True) == 1


def test_memory_is_bounded():
    reassembler = StreamReassembler(max_streams=50, max_pending=1000, max_total_pending=5000)
    for i in range(500):
        side = Side(CLIENT, SERVER, 1000 + i, 80)
        for packet in [side.packet(b"a")] + [side.packet(b"z" * 300, seq=5000 + n * 400) for n in range(3)]:
            reassembler.process(normalize_packet(packet))
    assert reassembler.active_streams() <= 50
    assert reassembler._total_pending <= 5000 + 300
    assert reassembler._total_pending == sum(s.pending_bytes for s in reassembler._streams.values())
    reassembler.expire_idle(now=1e12, idle_timeout=1)
    assert (reassembler.active_streams(), reassembler._total_pending) == (0, 0)


def test_reply_starts_a_new_message(client, server):
    updates = reassemble(client.send(b"first") + server.send(b"reply") + client.send(b"second"))
    assert [u.window for u in updates] == [b"first", b"reply", b"second"]


def test_large_message_is_inspected_through_a_sliding_window(client):
    updates = reassemble(client.send(b"x" * 50000), inspect_limit=5000, overlap=100)
    assert updates[0].from_message_start and not updates[-1].from_message_start
    assert max(len(u.window) for u in updates) <= 5000


# --- Detection -----------------------------------------------------------------

SQLI = b"GET /i.php?id=1%20UNION%20SELECT%20password HTTP/1.1\r\nHost: shop.test\r\n\r\n"


@pytest.mark.parametrize("size", [1, 7, 20])
def test_attack_split_across_packets_alerts_once(replay_alerts, client, size):
    alerts = replay_alerts(client.send(SQLI, size=size))
    assert [a["rule_id"] for a in alerts].count("SPY-1007") == 1


def test_attack_in_reordered_packets_is_detected(replay, client):
    packets = client.send(SQLI, size=20)
    assert "SPY-1007" in replay([packets[0]] + packets[:0:-1])


def test_whole_attack_in_one_packet_alerts_once(replay_alerts, client):
    follow_up = client.send(SQLI) + client.send(b"more data of the same message")
    assert [a["rule_id"] for a in replay_alerts(follow_up)].count("SPY-1007") == 1


def test_each_request_on_a_connection_can_alert(replay_alerts, client, server):
    packets = []
    for _ in range(3):
        packets += client.send(SQLI, size=20) + server.send(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    assert [a["rule_id"] for a in replay_alerts(packets)].count("SPY-1007") == 3


def test_attack_deep_inside_a_long_upload_is_detected(replay, client):
    body = b"a=" + b"x" * 40000 + b"&id=1+union+select+1&b=" + b"y" * 4000
    assert "SPY-1007" in replay(client.send(b"POST /f HTTP/1.1\r\n\r\n" + body, size=1391))


def test_parts_from_separate_requests_are_not_combined(replay, client, server):
    packets = client.send(b"id=1 union ") + server.send(b"ok") + client.send(b"select 1")
    assert "SPY-1007" not in replay(packets)


def test_stage_two_is_tracked_across_split_packets(replay, client, server):
    packets = client.send(b"xx STAGE1_INITIALIZE xx", size=9) + server.send(b"ok")
    packets += client.send(b"xx STAGE2_EXECUTE xx", size=9)
    assert {"SPY-1015", "SPY-1016"} <= replay(packets)


def test_flowbits_do_not_leak_into_a_new_connection(replay, client):
    packets = client.send(b"STAGE1_INITIALIZE") + [client.packet(flags="S", seq=9000)]
    client.seq = 9001
    assert "SPY-1016" not in replay(packets + client.send(b"STAGE2_EXECUTE"))


def client_hello(host, padding=0):
    name = b"\x00" + len(host).to_bytes(2, "big") + host
    sni = b"\x00\x00" + (len(name) + 2).to_bytes(2, "big") + len(name).to_bytes(2, "big") + name
    pad = b"\x00\x15" + padding.to_bytes(2, "big") + bytes(padding)
    extensions = pad + sni
    body = b"\x03\x03" + b"\xaa" * 32 + b"\x00\x00\x02\x00\x9c\x01\x00"
    body += len(extensions).to_bytes(2, "big") + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def test_sni_is_found_in_a_client_hello_larger_than_one_packet(replay):
    tls = Side(CLIENT, SERVER, 50000, 443)
    assert "SPY-1008" in replay(tls.send(client_hello(b"evil-c2-server.com", padding=1700)))


def test_ja3_waits_for_the_complete_client_hello():
    hello = client_hello(b"example.com")
    tls = Side(CLIENT, SERVER, 50000, 443)
    assert normalize_packet(tls.packet(hello[:-5])).ja3 is None
    assert normalize_packet(tls.packet(hello)).ja3


def test_dns_payload_is_visible_to_rules():
    query = bytes(IP(src=CLIENT, dst="8.8.8.8") / UDP(sport=5353, dport=53) / DNS(qd=DNSQR(qname="a.test")))
    assert b"\x01a\x04test" in normalize_packet(IP(query)).payload_bytes


# --- HTTP bodies ------------------------------------------------------------------

def bodies(data, size, limit=10**6):
    splitter, result, current = HttpBodySplitter(limit), [], b""
    for i in range(0, len(data), size):
        for part, is_end in splitter.feed(data[i:i + size]):
            current += part
            if is_end:
                result.append(current)
                current = b""
    return result + ([current] if current else [])


OK = b"HTTP/1.1 200 OK\r\n"


@pytest.mark.parametrize("size", [1, 3, 10**6])
@pytest.mark.parametrize("data, expected", [
    (OK + b"Content-Length: 3\r\n\r\nabc" + OK + b"Content-Length: 2\r\n\r\nde", [b"abc", b"de"]),
    (OK + b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n"
     + OK + b"Content-Length: 1\r\n\r\nz", [b"abcde", b"z"]),
    (OK + b"\r\nuntil the end", [b"until the end"]),
    (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n" + OK + b"Content-Length: 1\r\n\r\nz", [b"z"]),
    (b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcGET / HTTP/1.1\r\n\r\n", [b"abc"]),
    (OK + b"Content-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(gzip.compress(b"hello", mtime=0))
     + gzip.compress(b"hello", mtime=0), [b"hello"]),
    (b"not http at all, just bytes", []),
])
def test_http_bodies(data, expected, size):
    assert bodies(data, size) == expected


def test_decompression_bomb_is_limited():
    bomb = gzip.compress(bytes(50_000_000))
    data = OK + b"Content-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(bomb) + bomb
    assert sum(map(len, bodies(data, 1400, limit=1000))) == 1000


# --- File extraction ----------------------------------------------------------------

PDF = b"%PDF-1.7\n" + random.Random(1).randbytes(20000)
EXE = b"MZ\x90\x00" + random.Random(2).randbytes(5000)


def response(body, extra=b""):
    return OK + b"Content-Length: %d\r\n%s\r\n" % (len(body), extra) + body


def extracted(tmp_path, replay_alerts, packets, **options):
    extractor = FileExtractor(str(tmp_path / "files"), **options)
    alerts = [a for a in replay_alerts(packets, file_extractor=extractor) if a["rule_id"] == "SNT-EXTRACT-001"]
    return extractor.get_extractions(), alerts


def test_http_downloads_are_extracted_byte_for_byte(tmp_path, replay_alerts, client, server):
    packets = client.send(b"GET /a.pdf HTTP/1.1\r\nHost: x\r\n\r\n") + server.send(response(PDF))
    packets += client.send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n") + server.send(response(b"plain text " * 50))
    packets += client.send(b"GET /b.exe HTTP/1.1\r\nHost: x\r\n\r\n") + server.send(response(EXE))
    packets[2], packets[5] = packets[5], packets[2]  # out of order

    files, alerts = extracted(tmp_path, replay_alerts, packets)
    assert [open(f["file_path"], "rb").read() for f in files] == [PDF, EXE]
    assert [f["complete"] for f in files] == [True, True]
    assert files[0]["sha256"] == hashlib.sha256(PDF).hexdigest()
    assert [(a["severity"], a["src_ip"]) for a in alerts] == [("low", SERVER), ("high", SERVER)]


def test_interrupted_download_is_saved_and_marked_incomplete(tmp_path, replay_alerts, server):
    files, _ = extracted(tmp_path, replay_alerts, server.send(response(PDF))[:5])
    assert [f["complete"] for f in files] == [False]


def test_file_over_the_size_limit_is_cut_once(tmp_path, replay_alerts, server):
    files, _ = extracted(tmp_path, replay_alerts, server.send(response(PDF)), max_file_size_bytes=3000)
    assert [(f["size_bytes"], f["complete"]) for f in files] == [(3000, False)]


def test_raw_stream_without_http_is_extracted(tmp_path, replay_alerts):
    files, _ = extracted(tmp_path, replay_alerts, Side(SERVER, CLIENT, 20, 50001).send(EXE))
    assert open(files[0]["file_path"], "rb").read() == EXE


def test_extractor_memory_is_bounded(tmp_path):
    extractor = FileExtractor(str(tmp_path), max_buffered_bytes=10000)
    for i in range(20):
        extractor.observe_stream(f"s{i}", "a", "b", EXE[:3000])
        assert extractor._buffered <= 10000
    extractor.flush_all()
    assert extractor._buffered == 0 and extractor.total_extracted() == 20
