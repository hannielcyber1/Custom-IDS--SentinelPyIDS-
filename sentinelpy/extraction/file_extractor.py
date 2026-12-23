"""
SentinelPy IDS - Network File Extraction Engine
Takes reassembled TCP streams, separates files from HTTP framing, detects them by
their magic bytes, and writes them to disk.

Supports detection of:
  PDF, ZIP, EXE/DLL (PE), JPEG, PNG, GIF, DOCX/XLSX/PPTX (ZIP-based Office),
  RAR, 7-Zip, TAR.GZ, TAR.BZ2, ELF (Linux binary), Class (Java), SWF, MP3, MP4

Extracted files are saved to the configured output directory and an alert is
generated for each extraction so the SOC analyst can review them.
"""

import hashlib
import os
import re
import time
import threading
import logging
from collections import OrderedDict
from typing import Dict, Optional, Tuple, List
from dataclasses import dataclass, field

from sentinelpy.extraction.http_body import HttpBodySplitter, looks_like_http

logger = logging.getLogger("sentinelpy.extraction")

# ---------------------------------------------------------------------------
# File signature (magic bytes) database
# ---------------------------------------------------------------------------
FILE_SIGNATURES: List[Tuple[bytes, str, str]] = [
    # (magic_bytes_prefix, file_type_name, extension)
    (b"%PDF",                   "PDF Document",          "pdf"),
    (b"PK\x03\x04",            "ZIP Archive",           "zip"),
    (b"MZ",                    "PE Executable/DLL",     "exe"),
    (b"\xff\xd8\xff",          "JPEG Image",            "jpg"),
    (b"\x89PNG\r\n\x1a\n",    "PNG Image",             "png"),
    (b"GIF87a",                "GIF Image",             "gif"),
    (b"GIF89a",                "GIF Image",             "gif"),
    (b"Rar!\x1a\x07",         "RAR Archive",           "rar"),
    (b"\x1f\x8b",             "GZIP / TAR.GZ",         "gz"),
    (b"BZh",                   "BZIP2 / TAR.BZ2",      "bz2"),
    (b"7z\xbc\xaf\x27\x1c",  "7-Zip Archive",         "7z"),
    (b"\x7fELF",              "ELF Linux Binary",      "elf"),
    (b"\xca\xfe\xba\xbe",    "Java Class File",        "class"),
    (b"CWS",                   "SWF Flash",             "swf"),
    (b"FWS",                   "SWF Flash",             "swf"),
    (b"ID3",                   "MP3 Audio",             "mp3"),
    (b"\xff\xfb",             "MP3 Audio",             "mp3"),
    (b"\x00\x00\x00\x14ftyp", "MP4 Video",             "mp4"),
    (b"\x00\x00\x00\x18ftyp", "MP4 Video",             "mp4"),
    (b"RIFF",                  "WAV/AVI Media",         "riff"),
    (b"\xd0\xcf\x11\xe0",    "MS Office OLE (DOC/XLS)", "doc"),
    (b"<!DOCTYPE html",        "HTML Document",         "html"),
    (b"<html",                 "HTML Document",         "html"),
    (b"\x4d\x4d\x00\x2a",    "TIFF Image",            "tif"),
    (b"\x49\x49\x2a\x00",    "TIFF Image",            "tif"),
]

# Extracting a file is not suspicious by itself, but programs deserve attention
_SEVERITY_BY_EXTENSION = {
    "exe": "high", "elf": "high", "class": "high", "swf": "high",
    "zip": "low", "rar": "low", "7z": "low", "gz": "low", "bz2": "low", "doc": "low", "pdf": "low",
}


def detect_file_type(data: bytes) -> Optional[Tuple[str, str]]:
    """
    Inspect the first bytes of data and return (type_name, extension) or None.
    """
    for magic, name, ext in FILE_SIGNATURES:
        if data[:len(magic)] == magic:
            return name, ext
    return None


@dataclass
class _Body:
    """A message body, or a whole non-HTTP stream, that may turn out to be a file."""
    data: bytearray = field(default_factory=bytearray)
    file_type: str = ""
    extension: str = ""
    skip: bool = False  # not a file, or already written; ignore the rest


@dataclass
class _Stream:
    src_ip: str
    dst_ip: str
    started_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    head: bytes = b""                         # held back until the protocol is known
    decided: bool = False
    http: Optional[HttpBodySplitter] = None   # None for raw streams such as FTP data
    body: _Body = field(default_factory=_Body)


# ---------------------------------------------------------------------------
# File Extractor
# ---------------------------------------------------------------------------
class FileExtractor:
    """
    Recognises files in reassembled TCP streams and writes them to disk.
    Thread-safe for use with the SentinelEngine processing loop.
    """

    def __init__(
        self,
        output_dir: str = "extractions",
        max_file_size_bytes: int = 10 * 1024 * 1024,   # 10 MB per file
        min_detect_bytes: int = 32,                      # must have at least this many bytes to detect
        flow_idle_timeout: float = 30.0,                 # seconds before a stream is considered finished
        enabled: bool = True,
        max_buffered_bytes: int = 256 * 1024 * 1024,     # for all streams together
    ):
        self.output_dir         = output_dir
        self.max_file_size      = max_file_size_bytes
        self.min_detect_bytes   = min_detect_bytes
        self.flow_idle_timeout  = flow_idle_timeout
        self.enabled            = enabled
        self.max_buffered_bytes = max_buffered_bytes
        self._streams: "OrderedDict[str, _Stream]" = OrderedDict()
        self._buffered          = 0
        self._lock              = threading.Lock()
        self._extractions: List[Dict] = []  # metadata log

        if enabled:
            os.makedirs(output_dir, exist_ok=True)

    def observe_stream(
        self, stream_key: str, src_ip: str, dst_ip: str, data: bytes, restart: bool = False
    ) -> List[Dict]:
        """
        Feeds in-order bytes of one direction of a connection. `restart` means they do not
        continue the earlier bytes. Returns metadata of the files that were completed.
        """
        if not self.enabled or not data:
            return []

        with self._lock:
            extracted = self._finish_stream(stream_key) if restart else []
            stream = self._streams.setdefault(stream_key, _Stream(src_ip=src_ip, dst_ip=dst_ip))
            stream.last_seen = time.time()
            self._streams.move_to_end(stream_key)

            if not stream.decided:
                stream.head += data
                if len(stream.head) < 8:
                    return extracted
                data, stream.head, stream.decided = stream.head, b"", True
                if looks_like_http(data):
                    stream.http = HttpBodySplitter(self.max_file_size)

            parts = stream.http.feed(data) if stream.http else [(data, False)]
            for body_bytes, is_end in parts:
                extracted += self._add_to_body(stream_key, stream, body_bytes, is_end)

            while self._buffered > self.max_buffered_bytes and self._streams:
                extracted += self._finish_stream(next(iter(self._streams)))
            return extracted

    def _add_to_body(self, key: str, stream: _Stream, data: bytes, is_end: bool) -> List[Dict]:
        body = stream.body
        extracted = []
        if not body.skip:
            data = data[:self.max_file_size - len(body.data)]
            body.data += data
            self._buffered += len(data)
            if not body.file_type and (is_end or len(body.data) >= self.min_detect_bytes):
                body.file_type, body.extension = detect_file_type(bytes(body.data[:32])) or ("", "")
            if len(body.data) >= self.min_detect_bytes and not body.file_type:
                self._discard(body)  # some other content
            elif len(body.data) >= self.max_file_size:
                extracted = self._write(key, stream, complete=is_end)
                self._discard(body)
        if is_end:
            if not body.skip:
                extracted = self._write(key, stream, complete=True)
                self._discard(body)
            stream.body = _Body()
        return extracted

    def _discard(self, body: _Body) -> None:
        self._buffered -= len(body.data)
        body.data = bytearray()
        body.skip = True

    def _finish_stream(self, key: str) -> List[Dict]:
        """Forgets a stream, writing the file it was carrying. Call with the lock held."""
        stream = self._streams.pop(key, None)
        if not stream or stream.body.skip:
            return []
        # Outside HTTP nothing announces the length, so the end of the stream is the end of the file
        extracted = self._write(key, stream, complete=stream.http is None)
        self._discard(stream.body)
        return extracted

    def flush_idle(self) -> List[Dict]:
        """
        Finish all streams that have been idle for > flow_idle_timeout.
        Call periodically (e.g. every 10 s) from a background thread.
        Returns list of extraction metadata dicts.
        """
        cutoff = time.time() - self.flow_idle_timeout
        with self._lock:
            idle = [k for k, s in self._streams.items() if s.last_seen < cutoff]
            return [meta for key in idle for meta in self._finish_stream(key)]

    def flush_all(self) -> List[Dict]:
        """Finishes all streams immediately (used on shutdown)."""
        with self._lock:
            return [meta for key in list(self._streams) for meta in self._finish_stream(key)]

    def _write(self, key: str, stream: _Stream, complete: bool) -> List[Dict]:
        """Writes the current body to disk if it is a file."""
        body = stream.body
        if not body.file_type or len(body.data) < self.min_detect_bytes:
            return []

        safe_key = re.sub(r"[^\w.-]+", "_", key)
        filename = f"{int(stream.started_at)}_{len(self._extractions) + 1}_{safe_key}.{body.extension}"
        filepath = os.path.join(self.output_dir, filename)
        try:
            with open(filepath, "wb") as f:
                f.write(body.data)
        except OSError as exc:
            logger.error("Failed to write extracted file %s: %s", filepath, exc)
            return []

        metadata = {
            "file_path":  filepath,
            "file_type":  body.file_type,
            "file_ext":   body.extension,
            "size_bytes": len(body.data),
            "sha256":     hashlib.sha256(body.data).hexdigest(),
            "complete":   complete,
            "severity":   _SEVERITY_BY_EXTENSION.get(body.extension, "informational"),
            "flow_key":   key,
            "src_ip":     stream.src_ip,
            "dst_ip":     stream.dst_ip,
            "protocol":   "tcp",
            "extracted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self._extractions.append(metadata)
        logger.info(
            "FILE EXTRACTED: %s | type=%s | size=%d bytes | flow=%s",
            filepath, body.file_type, len(body.data), key
        )
        return [metadata]

    def total_extracted(self) -> int:
        return len(self._extractions)

    def get_extractions(self) -> List[Dict]:
        return list(self._extractions)

    def active_flows(self) -> int:
        with self._lock:
            return len(self._streams)
