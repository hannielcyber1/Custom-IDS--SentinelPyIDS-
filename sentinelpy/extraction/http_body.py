"""
SentinelPy IDS - HTTP Body Splitter
Cuts a reassembled HTTP/1.x stream into message bodies, removing headers, chunked framing
and gzip/deflate compression.
"""

import zlib
from typing import Iterator, Optional, Tuple

_MAX_HEADER_BYTES = 64 * 1024
_START_LINES = (b"HTTP/1.", b"GET ", b"POST ", b"PUT ", b"PATCH ", b"HEAD ", b"DELETE ", b"OPTIONS ")

# What feed() yields: (body bytes, whether the body ends here)
BodyPart = Tuple[bytes, bool]


def looks_like_http(data: bytes) -> bool:
    return data.startswith(_START_LINES)


class HttpBodySplitter:
    """Feed it one direction of a connection; it yields the bodies without any framing."""

    def __init__(self, max_body_bytes: int):
        self.max_body_bytes = max_body_bytes  # also limits decompression bombs
        self._buffer = b""
        self._state = "headers"
        self._remaining: Optional[int] = None  # None: body runs until the connection closes
        self._decoder = None
        self._body_bytes = 0

    def feed(self, data: bytes) -> Iterator[BodyPart]:
        self._buffer += data
        while self._buffer:
            handler = getattr(self, f"_read_{self._state}")
            part = handler()
            if part is None:
                return
            if part != (b"", False):
                yield part

    # Each reader returns None when it needs more data ---------------------------------

    def _read_headers(self) -> Optional[BodyPart]:
        head, separator, rest = self._buffer.partition(b"\r\n\r\n")
        if not separator:
            if len(self._buffer) > _MAX_HEADER_BYTES or not self._could_be_http():
                self._state = "ignored"
            return None
        if not looks_like_http(head):
            self._state = "ignored"
            return None
        self._buffer = rest

        lines = head.split(b"\r\n")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip().lower()

        is_response = lines[0].startswith(b"HTTP/")
        status = lines[0].split(b" ")[1:2]
        length = headers.get(b"content-length", b"")
        self._body_bytes = 0
        encoding = headers.get(b"content-encoding", b"")
        # 32 + 15 detects gzip and zlib headers by itself
        self._decoder = zlib.decompressobj(47) if encoding in (b"gzip", b"x-gzip", b"deflate") else None

        if is_response and status and (status[0].startswith(b"1") or status[0] in (b"204", b"304")):
            return b"", False  # never has a body
        if b"chunked" in headers.get(b"transfer-encoding", b""):
            self._state = "chunk_size"
        elif length.isdigit():
            self._remaining = int(length)
            self._state = "body" if self._remaining else "headers"
        elif is_response:
            self._remaining = None
            self._state = "body"
        return b"", False

    def _could_be_http(self) -> bool:
        return any(self._buffer[:len(s)] == s[:len(self._buffer)] for s in _START_LINES)

    def _read_body(self) -> BodyPart:
        if self._body_bytes == 0 and self._buffer.startswith(b"HTTP/1."):
            # The previous response answered a HEAD request: length announced, but no body sent
            self._state = "headers"
            return b"", False
        size = len(self._buffer) if self._remaining is None else self._remaining
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        finished = False
        if self._remaining is not None:
            self._remaining -= len(data)
            finished = self._remaining == 0
            if finished:
                self._state = "headers"
        return self._decode(data), finished

    def _read_chunk_size(self) -> Optional[BodyPart]:
        line, separator, rest = self._buffer.partition(b"\r\n")
        if not separator:
            if len(self._buffer) > 1024:
                self._state = "ignored"
            return None
        try:
            size = int(line.split(b";")[0], 16)
        except ValueError:
            self._state = "ignored"
            return None
        self._buffer = rest
        self._remaining = size
        self._state = "chunk_data" if size else "trailer"
        return (b"", False) if size else (b"", True)

    def _read_chunk_data(self) -> BodyPart:
        data, self._buffer = self._buffer[:self._remaining], self._buffer[self._remaining:]
        self._remaining -= len(data)
        if self._remaining == 0:
            self._state = "chunk_end"
        return self._decode(data), False

    def _read_chunk_end(self) -> Optional[BodyPart]:
        if len(self._buffer) < 2:
            return None
        self._buffer = self._buffer[2:]
        self._state = "chunk_size"
        return b"", False

    def _read_trailer(self) -> Optional[BodyPart]:
        line, separator, rest = self._buffer.partition(b"\r\n")
        if not separator:
            return None
        self._buffer = rest
        if not line:
            self._state = "headers"
        return b"", False

    def _read_ignored(self) -> None:
        self._buffer = b""  # not HTTP after all
        return None

    def _decode(self, data: bytes) -> bytes:
        room = self.max_body_bytes - self._body_bytes
        if self._decoder and data:
            try:
                data = self._decoder.decompress(data, room) if room > 0 else b""
            except zlib.error:
                self._decoder = None  # mislabelled; keep the raw bytes
        data = data[:max(0, room)]
        self._body_bytes += len(data)
        return data
