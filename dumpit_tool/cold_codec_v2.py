"""DUMP-COLD/2 streaming L3 container and standalone reader (stdlib only).

Physical format: magic, independently compressed source segments and immutable
canonical-JSON Merkle B-tree pages, fixed-size footer with authenticated-by-hash
root location. SHA-256 checks integrity, NOT publisher authenticity. Existing
DUMP-COLD/1 is implemented independently in cold_codec.py.
"""
from __future__ import annotations

import argparse
import bz2
from collections import OrderedDict, deque
import hashlib
import io
import json
import lzma
import os
import sqlite3
import tempfile
from contextlib import contextmanager
import struct
import sys
import zlib
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator, Mapping
from .cold_codec import ColdArchiveError

MAGIC = b"DUMP-COLD/2\n"
FORMAT = "DUMP-COLD/2"
DECODER_VERSION = "0.11.0"
MIN_DECODER = "0.5.0"
BLOCK_DECODER_MIN = "0.11.0"
METADATA_BLOCK_VERSION = 1
LEVEL_DECODER_MIN = {"L3": "0.5.0", "L4": "0.6.0", "L5": "0.7.0"}
LEVEL_DECODER_SUPPORT = {
    "L3": {"0.5.0"}, "L4": {"0.6.0"},
    "L5": {"0.7.0", "0.8.0", "0.9.0", "0.10.0", BLOCK_DECODER_MIN},
}
ROOT_SCHEMAS = {"L3": "DUMP-COLD2-ROOT/1", "L4": "DUMP-COLD2-ROOT/2", "L5": "DUMP-COLD2-ROOT/3"}
FOOTER_MAGIC = b"COLD2-FOOTER\x00\x00\x00\x00"
FOOTER = struct.Struct("<16sQQ32s32s")
PAGE_ENVELOPE_MAGIC = b"COLD2PZ1"
PAGE_ENVELOPE = struct.Struct("<8sBI32s")
PAGE_METHOD_ZLIB = 1
BLOCK_ENVELOPE_MAGIC = b"COLD2BX1"
BLOCK_ENVELOPE = struct.Struct("<8sBII32s")
BLOCK_METHOD_LITERAL = 1
BLOCK_METHOD_XZ = 2
BLOCK_PAGE_ENTRY = struct.Struct("<II32s")
BLOCK_DIRECTORY_ENTRY = struct.Struct("<QQ32s")
PAGE_DIRECTORY_ENTRY = struct.Struct("<II")
MAX_UINT64 = (1 << 64) - 1
CHUNK_BYTES = 8 * 1024 * 1024
COPY_BYTES = 1024 * 1024
PAGE_FANOUT = 32
MAX_PAGE_BYTES = 512 * 1024
MAX_ROOT_BYTES = 64 * 1024
MAX_STORED_CHUNK = CHUNK_BYTES * 2
MAX_BLOCK_RAW_BYTES = 1024 * 1024
MAX_BLOCK_PAGES = 4096
MAX_BLOCK_PAYLOAD_BYTES = MAX_BLOCK_RAW_BYTES + MAX_BLOCK_PAGES * BLOCK_PAGE_ENTRY.size
MAX_BLOCK_STORED_BYTES = 2 * 1024 * 1024
MAX_BLOCK_DIRECTORY_BYTES = 64 * 1024 * 1024
MAX_PAGE_DIRECTORY_BYTES = 64 * 1024 * 1024
MAX_LOGICAL_PAGE_CACHE_BYTES = 1024 * 1024
MAX_LOGICAL_PAGE_CACHE_PAGES = 64
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
METHODS = ("literal", "zlib", "bzip2", "xz")


class Cold2Error(ColdArchiveError):
    """Invalid COLD/2 archive or unsupported read/write operation."""


def _fail(message: str):
    raise Cold2Error(message)


def _uint(value, *, maximum=MAX_UINT64):
    if type(value) is not int or not 0 <= value <= maximum:
        _fail("Invalid unsigned integer or numeric overflow")
    return value


def _sha(value):
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        _fail("Invalid SHA-256 digest")
    return value


def _json_bytes(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _no_duplicate(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            _fail("Duplicate JSON key")
        out[key] = value
    return out


def _read_json(raw):
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_no_duplicate,
                           parse_constant=lambda _: _fail("Invalid JSON constant"))
        if not isinstance(value, dict) or _json_bytes(value) != raw:
            _fail("Noncanonical COLD/2 metadata")
        return value
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise Cold2Error("Invalid COLD/2 JSON metadata") from exc


def _path(path):
    # The version-pinned COLD/1 Unicode identifier rules remain authoritative.
    from .cold_codec import _path_id
    return _path_id(path)


def _check_ref(ref):
    if not isinstance(ref, dict):
        _fail("Invalid COLD/2 metadata reference")
    physical = {"offset", "length", "sha256", "first", "last"}
    logical = {"page", "first", "last"}
    if set(ref) == physical:
        _uint(ref["offset"])
        _uint(ref["length"], maximum=MAX_PAGE_BYTES)
        if not ref["length"]:
            _fail("Empty metadata page")
        _sha(ref["sha256"])
    elif set(ref) == logical:
        _uint(ref["page"], maximum=MAX_PAGE_DIRECTORY_BYTES // PAGE_DIRECTORY_ENTRY.size - 1)
    else:
        _fail("Invalid COLD/2 metadata reference")
    for key in ("first", "last"):
        if type(ref[key]) not in (int, str):
            _fail("Invalid page key")
    if type(ref["first"]) is not type(ref["last"]) or ref["first"] > ref["last"]:
        _fail("Invalid metadata key range")
    return ref


def _encode_metadata_page(raw: bytes) -> bytes:
    """Compress one bounded page, retaining raw JSON when compression is not smaller."""
    _uint(len(raw), maximum=MAX_PAGE_BYTES)
    packed = zlib.compress(raw, level=6)
    envelope = PAGE_ENVELOPE.pack(
        PAGE_ENVELOPE_MAGIC, PAGE_METHOD_ZLIB, len(raw), hashlib.sha256(raw).digest(),
    ) + packed
    return envelope if len(envelope) < len(raw) else raw


def _decode_metadata_page(stored: bytes) -> bytes:
    """Decode a versioned page envelope with bounded output and dual hashing."""
    if not stored.startswith(PAGE_ENVELOPE_MAGIC):
        return stored
    if len(stored) <= PAGE_ENVELOPE.size:
        _fail("Truncated COLD/2 metadata page envelope")
    magic, method, raw_length, raw_digest = PAGE_ENVELOPE.unpack(
        stored[:PAGE_ENVELOPE.size],
    )
    if (magic != PAGE_ENVELOPE_MAGIC or method != PAGE_METHOD_ZLIB
            or not 1 <= raw_length <= MAX_PAGE_BYTES):
        _fail("Unsupported COLD/2 metadata page envelope")
    packed = stored[PAGE_ENVELOPE.size:]
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(packed, raw_length + 1)
    except zlib.error as exc:
        raise Cold2Error("Corrupt compressed COLD/2 metadata page") from exc
    if (len(raw) != raw_length or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail):
        _fail("Invalid compressed COLD/2 metadata page length or trailer")
    if hashlib.sha256(raw).digest() != raw_digest:
        _fail("COLD/2 metadata page raw checksum mismatch")
    return raw


def _encode_metadata_block(raw_pages):
    """Encode independent logical pages into one bounded physical block."""
    if not isinstance(raw_pages, (list, tuple)) or not 1 <= len(raw_pages) <= MAX_BLOCK_PAGES:
        _fail("Invalid metadata block page count")
    table = bytearray()
    data = bytearray()
    for raw in raw_pages:
        if type(raw) is not bytes or not 1 <= len(raw) <= MAX_PAGE_BYTES:
            _fail("Invalid logical metadata page size")
        offset = len(data)
        _uint(offset, maximum=MAX_BLOCK_RAW_BYTES)
        table.extend(BLOCK_PAGE_ENTRY.pack(offset, len(raw), hashlib.sha256(raw).digest()))
        data.extend(raw)
        if len(data) > MAX_BLOCK_RAW_BYTES:
            _fail("Metadata block exceeds raw byte limit")
    payload = bytes(table + data)
    if len(payload) > MAX_BLOCK_PAYLOAD_BYTES:
        _fail("Metadata block exceeds payload limit")
    packed = lzma.compress(payload, format=lzma.FORMAT_XZ, preset=6)
    method = BLOCK_METHOD_XZ if len(packed) < len(payload) else BLOCK_METHOD_LITERAL
    body = packed if method == BLOCK_METHOD_XZ else payload
    envelope = BLOCK_ENVELOPE.pack(
        BLOCK_ENVELOPE_MAGIC, method, len(payload), len(raw_pages), hashlib.sha256(payload).digest(),
    )
    stored = envelope + body
    if len(stored) > MAX_BLOCK_STORED_BYTES:
        _fail("Metadata block exceeds stored byte limit")
    return stored


def _decode_metadata_block(stored):
    """Decode and validate a block, returning payload, page table and data offset."""
    if not isinstance(stored, bytes) or len(stored) <= BLOCK_ENVELOPE.size:
        _fail("Truncated COLD/2 metadata block")
    if len(stored) > MAX_BLOCK_STORED_BYTES or not stored.startswith(BLOCK_ENVELOPE_MAGIC):
        _fail("Unsupported COLD/2 metadata block envelope")
    magic, method, raw_length, page_count, raw_digest = BLOCK_ENVELOPE.unpack(
        stored[:BLOCK_ENVELOPE.size],
    )
    table_bytes = page_count * BLOCK_PAGE_ENTRY.size
    if (magic != BLOCK_ENVELOPE_MAGIC or method not in {BLOCK_METHOD_LITERAL, BLOCK_METHOD_XZ}
            or not 1 <= page_count <= MAX_BLOCK_PAGES
            or raw_length <= table_bytes or raw_length > MAX_BLOCK_PAYLOAD_BYTES
            or raw_length - table_bytes > MAX_BLOCK_RAW_BYTES):
        _fail("Invalid COLD/2 metadata block header")
    body = stored[BLOCK_ENVELOPE.size:]
    try:
        if method == BLOCK_METHOD_LITERAL:
            if len(body) != raw_length:
                _fail("Literal metadata block length mismatch")
            payload = body
        else:
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256 * 1024 * 1024)
            payload = decoder.decompress(body, raw_length + 1)
            if not decoder.eof or decoder.unused_data:
                _fail("Incomplete or trailing compressed metadata block")
    except (lzma.LZMAError, EOFError, OSError, ValueError) as exc:
        raise Cold2Error("Corrupt compressed COLD/2 metadata block") from exc
    if len(payload) != raw_length or hashlib.sha256(payload).digest() != raw_digest:
        _fail("Metadata block payload length or checksum mismatch")
    data_offset = table_bytes
    entries = []
    expected_offset = 0
    for index in range(page_count):
        offset, length, digest = BLOCK_PAGE_ENTRY.unpack(
            payload[index * BLOCK_PAGE_ENTRY.size:(index + 1) * BLOCK_PAGE_ENTRY.size],
        )
        if offset != expected_offset or not 1 <= length <= MAX_PAGE_BYTES:
            _fail("Noncanonical metadata block page table")
        entries.append((offset, length, digest))
        expected_offset += length
    if expected_offset != raw_length - data_offset:
        _fail("Metadata block page table does not cover payload")
    return payload, entries, data_offset


def _logical_ref(page_id, ref):
    return {"page": page_id, "first": ref["first"], "last": ref["last"]}


class _PagedTreeWriter:
    """Sorted key-value Merkle tree, O(fanout * log(files/chunks)) metadata RAM."""

    def __init__(self, stream, kind, *, compress=False):
        self.stream = stream
        self.kind = kind
        self.compress = compress
        self.pending = [[]]
        self.last = None
        self.count = 0

    def add(self, key, value):
        if type(key) not in (str, int):
            _fail("Invalid tree key")
        if self.last is not None and key <= self.last:
            _fail("COLD/2 tree keys are not strictly increasing")
        self.last = key
        self.count += 1
        self._push(0, {"key": key, "value": value})

    def _push(self, level, item):
        while level >= len(self.pending):
            self.pending.append([])
        self.pending[level].append(item)
        if len(self.pending[level]) == PAGE_FANOUT:
            self._flush(level)

    def _flush(self, level):
        items = self.pending[level]
        if not items:
            return
        self.pending[level] = []
        if level == 0:
            data = {"kind": self.kind, "type": "leaf", "entries": items}
            first, last = items[0]["key"], items[-1]["key"]
        else:
            data = {"kind": self.kind, "type": "branch", "children": items}
            first, last = items[0]["first"], items[-1]["last"]
        raw = _json_bytes(data)
        if len(raw) > MAX_PAGE_BYTES:
            _fail("COLD/2 metadata page exceeds bounded operational size")
        stored = _encode_metadata_page(raw) if self.compress else raw
        if len(stored) > MAX_PAGE_BYTES:
            _fail("Stored COLD/2 metadata page exceeds bounded operational size")
        offset = self.stream.tell()
        _uint(offset + len(stored))
        self.stream.write(stored)
        ref = {"offset": offset, "length": len(stored), "sha256": hashlib.sha256(stored).hexdigest(),
               "first": first, "last": last}
        self._push(level + 1, ref)

    def finish(self):
        if not self.count:
            return None
        while True:
            active = [i for i, items in enumerate(self.pending) if items]
            if len(active) == 1 and active[0] > 0 and len(self.pending[active[0]]) == 1:
                return self.pending[active[0]][0]
            self._flush(min(active))


def _compress(method, data):
    if method == "literal":
        return data
    if method == "zlib":
        return zlib.compress(data, level=6)
    if method == "bzip2":
        return bz2.compress(data)
    if method == "xz":
        return lzma.compress(data, format=lzma.FORMAT_XZ, preset=6)
    _fail("Unsupported COLD/2 compression method")


def _decompress(method, data, size):
    _uint(size, maximum=CHUNK_BYTES)
    if method == "literal":
        plain = data
    elif method == "zlib":
        obj = zlib.decompressobj()
        plain = obj.decompress(data, size + 1)
        if not obj.eof or obj.unused_data or obj.unconsumed_tail:
            _fail("Incomplete, oversized or trailing compressed stream")
    elif method == "bzip2":
        obj = bz2.BZ2Decompressor()
        plain = obj.decompress(data, max_length=size + 1)
        if not obj.eof or obj.unused_data:
            _fail("Incomplete, oversized or trailing bzip2 stream")
    elif method == "xz":
        obj = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256 * 1024 * 1024)
        plain = obj.decompress(data, max_length=size + 1)
        if not obj.eof or obj.unused_data:
            _fail("Incomplete, oversized or trailing xz stream")
    else:
        _fail("Unknown segment compression method")
    if len(plain) != size:
        _fail("Segment uncompressed size differs from descriptor")
    return plain


@contextmanager
def _identity_registry():
    """Disk-backed Unicode identity uniqueness; no O(file count) Python set."""
    with tempfile.TemporaryDirectory(prefix="dumpit-cold2-identities-") as folder:
        connection = sqlite3.connect(str(Path(folder) / "identities.sqlite"))
        try:
            connection.execute("PRAGMA cache_size=-1024")
            connection.execute("PRAGMA synchronous=OFF")
            connection.execute("CREATE TABLE identities (key TEXT COLLATE BINARY PRIMARY KEY)")
            yield connection
        finally:
            connection.close()


def _register_identity(connection, identity):
    try:
        connection.execute("INSERT INTO identities (key) VALUES (?)", (identity,))
    except sqlite3.IntegrityError as exc:
        raise Cold2Error("Unicode path identity collision") from exc


def _source_stream(value):
    from .cold_payloads import Payload
    if isinstance(value, bytes):
        return io.BytesIO(value)
    if isinstance(value, Payload):
        return value.open()
    if isinstance(value, Path):
        return value.open("rb")
    _fail("COLD/2 source must be bytes, Path or Payload")


def write_cold2(
    files: Mapping[str, object] | Iterable[tuple[str, object]],
    stream: BinaryIO, *, method: str = "zlib", level: str = "L3",
    observer=None, instructions: bytes = b"", structure=None, graph=None, context=None,
) -> dict[str, object]:
    """Write streamed COLD/2 without size/count limits tied to total source data.

    The iterable must be in canonical path order. Mapping keys are sorted for
    deterministic compatibility. Original bytes are hashed as they are written.
    L4 requires a disk-backed structure spool bound to the same source bytes.
    """
    if method not in METHODS or level not in LEVEL_DECODER_MIN:
        _fail("Unsupported COLD/2 level or compression method")
    if level == "L3" and (structure is not None or graph is not None or context is not None):
        _fail("L3 does not accept structural, graph or context indexes")
    if level == "L4" and (structure is None or graph is not None or context is not None):
        _fail("L4 requires only a paginated structural index")
    if level == "L5" and (structure is None or graph is None):
        _fail("L5 requires paginated structural and graph indexes")
    if level != "L5" and context is not None:
        _fail("Context index requires L5")
    if type(instructions) is not bytes or len(instructions) > MAX_ROOT_BYTES // 2:
        _fail("Invalid bounded COLD/2 instructions")
    if not hasattr(stream, "tell") or not hasattr(stream, "write"):
        _fail("Seekable output stream is required")
    if observer is not None:
        observer.checkpoint()
        observer.phase_started("archive_serialization", unit_name="bytes")
    stream.write(MAGIC)
    compress_metadata = level == "L5"
    source_tree = _PagedTreeWriter(stream, "sources", compress=compress_metadata)
    file_count = segment_count = total_size = compressed_size = 0
    with _identity_registry() as identities:
        pairs = ((k, files[k]) for k in sorted(files)) if isinstance(files, Mapping) else iter(files)
        for raw_path, source in pairs:
            if observer is not None:
                observer.checkpoint()
            path, identity = _path(raw_path)
            _register_identity(identities, identity)
            segments = _PagedTreeWriter(stream, "segments", compress=compress_metadata)
            size = 0
            digest = hashlib.sha256()
            with _source_stream(source) as handle:
                original_stat = os.fstat(handle.fileno()) if isinstance(source, Path) else None
                while True:
                    if observer is not None:
                        observer.checkpoint()
                    chunk = handle.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    if type(chunk) is not bytes or len(chunk) > CHUNK_BYTES:
                        _fail("Source stream returned an invalid chunk")
                    index = segments.count
                    digest.update(chunk)
                    packed = _compress(method, chunk)
                    if len(packed) > MAX_STORED_CHUNK:
                        _fail("Compressed segment exceeds operational limit")
                    offset = stream.tell()
                    _uint(offset + len(packed))
                    stream.write(packed)
                    segments.add(index, {
                        "source_offset": size, "size": len(chunk), "offset": offset,
                        "stored_bytes": len(packed), "method": method,
                        "sha256": hashlib.sha256(chunk).hexdigest(),
                    })
                    size = _uint(size + len(chunk))
                    compressed_size += len(packed)
                    segment_count += 1
                    if observer is not None:
                        observer.progress("archive_serialization", total_size + size, None,
                                          "bytes", path)
                if original_stat is not None:
                    final_stat = os.fstat(handle.fileno())
                    path_stat = source.stat()
                    if any((final_stat.st_size != original_stat.st_size,
                            final_stat.st_mtime_ns != original_stat.st_mtime_ns,
                            path_stat.st_size != original_stat.st_size,
                            path_stat.st_mtime_ns != original_stat.st_mtime_ns,
                            getattr(path_stat, "st_ino", None) != getattr(original_stat, "st_ino", None))):
                        _fail(f"Source changed during COLD/2 export: {path}")
            # Sources with immutable precomputed identities must not change after discovery.
            if hasattr(source, "size") and (source.size != size or source.sha256 != digest.hexdigest()):
                _fail(f"Payload changed while exporting: {path}")
            if structure is not None:
                structure.check_source(path, size, digest.hexdigest())
            source_tree.add(path, {"size": size, "sha256": digest.hexdigest(),
                                   "segments": segments.finish(), "segment_count": segments.count})
            file_count += 1
            total_size = _uint(total_size + size)
    decoder_min = "0.9.0" if level == "L5" else LEVEL_DECODER_MIN[level]
    root = {"format": FORMAT, "schema": ROOT_SCHEMAS[level], "level": level,
            "decoder_min": decoder_min, "source_files": file_count,
            "source_bytes": total_size, "segment_count": segment_count,
            "source_index": source_tree.finish(),
            "instructions": instructions.decode("utf-8", "strict")}
    structure_descriptor = None
    graph_descriptor = None
    if structure is not None:
        structure_descriptor = structure.write_to(stream, compress=compress_metadata)
        root["structure_index"] = structure_descriptor
    if graph is not None:
        graph_descriptor = graph.write_to(stream, compress=compress_metadata)
        root["graph_index"] = graph_descriptor
        root["decoder_min"] = graph_descriptor["decoder_min"]
    if context is not None:
        root["context_index"] = context.write_to(
            stream, structure_descriptor, graph_descriptor, compress=compress_metadata,
        )
    raw_root = _json_bytes(root)
    if len(raw_root) > MAX_ROOT_BYTES:
        _fail("Root exceeds bounded operational size")
    root_offset = stream.tell()
    _uint(root_offset + len(raw_root) + FOOTER.size)
    stream.write(raw_root)
    prefix = struct.pack("<16sQQ32s", FOOTER_MAGIC, root_offset, len(raw_root),
                         hashlib.sha256(raw_root).digest())
    stream.write(prefix + hashlib.sha256(prefix).digest())
    if observer is not None:
        observer.set_metric("compressed_segment_count", segment_count)
        observer.set_metric("compressed_bytes", compressed_size)
        observer.phase_completed("archive_serialization", total_size, total_size, "bytes")
    return {"format": FORMAT, "decoder": DECODER_VERSION,
            "archive_bytes": stream.tell(), "files": file_count,
            "segments": segment_count, "source_bytes": total_size,
            "method": method}


class Reader:
    """Validated on-demand Merkle tree reader; no global in-RAM catalog."""

    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self._chunk_cache_key = None
        self._chunk_cache_value = None
        self._file_cache_path = None
        self._file_cache_value = None
        self._segment_cache_desc = None
        self._segment_cache_value = None
        self._block_cache_key = None
        self._block_cache_value = None
        self._logical_page_cache = OrderedDict()
        self._logical_page_cache_bytes = 0
        self._metadata_page_count = None
        self._metadata_block_count = None
        self._block_directory_offset = None
        self._page_directory_offset = None
        try:
            stream.seek(0, io.SEEK_END)
            self.size = stream.tell()
            stream.seek(0)
        except (OSError, AttributeError) as exc:
            raise Cold2Error("Seekable archive stream required") from exc
        if self.size < len(MAGIC) + FOOTER.size or self.read_at(0, len(MAGIC)) != MAGIC:
            _fail("Invalid COLD/2 magic")
        footer_pos = self.size - FOOTER.size
        footer = self.read_at(footer_pos, FOOTER.size)
        magic, offset, length, digest, check = FOOTER.unpack(footer)
        if magic != FOOTER_MAGIC or hashlib.sha256(footer[:-32]).digest() != check:
            _fail("Invalid COLD/2 footer")
        _uint(length, maximum=MAX_ROOT_BYTES)
        if offset < len(MAGIC) or not length or offset + length != footer_pos:
            _fail("Invalid COLD/2 root position")
        self.root_offset = offset
        self.footer_offset = footer_pos
        raw = self.read_at(offset, length)
        if hashlib.sha256(raw).digest() != digest:
            _fail("Root directory checksum mismatch")
        root = _read_json(raw)
        self.root = root
        expected = {"format", "schema", "level", "decoder_min", "source_files",
                    "source_bytes", "segment_count", "source_index", "instructions"}
        optional = set(root) - expected
        if (not set(root) >= expected
                or not optional <= {"structure_index", "graph_index", "context_index", "metadata_blocks"}
                or root["format"] != FORMAT):
            _fail("Unknown COLD/2 root schema")
        level = root["level"]
        if level not in LEVEL_DECODER_MIN or root["schema"] != ROOT_SCHEMAS[level]:
            _fail("Unknown COLD/2 root schema")
        if root["decoder_min"] not in LEVEL_DECODER_SUPPORT[level]:
            _fail("Unsupported COLD/2 level or decoder")
        structure_present = "structure_index" in root
        graph_present = "graph_index" in root
        context_present = "context_index" in root
        blocks_present = "metadata_blocks" in root
        if ((level in {"L4", "L5"}) != structure_present
                or (level == "L5") != graph_present
                or level != "L5" and context_present
                or context_present and root["decoder_min"] not in {"0.8.0", "0.9.0", "0.10.0", BLOCK_DECODER_MIN}
                or (root["decoder_min"] == BLOCK_DECODER_MIN) != blocks_present
                or blocks_present and level != "L5"
                or level == "L3" and optional
                or level == "L4" and graph_present):
            _fail("COLD/2 level and metadata directories are inconsistent")
        for name in ("source_files", "source_bytes", "segment_count"):
            _uint(root[name])
        if type(root["instructions"]) is not str or len(raw) > MAX_ROOT_BYTES:
            _fail("Invalid COLD/2 instructions")
        if root["source_index"] is not None:
            _check_ref(root["source_index"])
        elif root["source_files"]:
            _fail("Missing COLD/2 file directory")
        if blocks_present:
            self._load_metadata_blocks(root["metadata_blocks"])
        if "structure_index" in root:
            from .cold_structure_v2 import validate_descriptor
            try:
                validate_descriptor(self, root["structure_index"])
            except (ValueError, TypeError, KeyError) as exc:
                raise Cold2Error("Invalid COLD/2 L4 root descriptor") from exc
        if "graph_index" in root:
            from .cold_graph_v2 import validate_descriptor as validate_graph_descriptor
            try:
                validate_graph_descriptor(self, root["graph_index"])
            except (ValueError, TypeError, KeyError) as exc:
                raise Cold2Error("Invalid COLD/2 L5 graph root descriptor") from exc
        if "context_index" in root:
            from .cold_context_v2 import validate_descriptor as validate_context_descriptor
            try:
                validate_context_descriptor(self, root["context_index"])
            except (ValueError, TypeError, KeyError) as exc:
                raise Cold2Error("Invalid COLD/2 L5 context root descriptor") from exc
        self.root = root

    def read_at(self, offset, length):
        _uint(offset)
        _uint(length)
        if offset + length > self.size:
            _fail("Read outside COLD/2 archive")
        self.stream.seek(offset)
        data = self.stream.read(length)
        if len(data) != length:
            _fail("Truncated COLD/2 archive")
        return data

    def _directory(self, descriptor, entry_size, maximum):
        if not isinstance(descriptor, dict) or set(descriptor) != {"offset", "length", "sha256"}:
            _fail("Invalid COLD/2 binary directory descriptor")
        offset = _uint(descriptor["offset"])
        length = _uint(descriptor["length"], maximum=maximum)
        _sha(descriptor["sha256"])
        if (not length or length % entry_size or offset < len(MAGIC)
                or offset + length > self.root_offset):
            _fail("Invalid COLD/2 binary directory bounds")
        digest = hashlib.sha256()
        for position in range(offset, offset + length, COPY_BYTES):
            digest.update(self.read_at(position, min(COPY_BYTES, offset + length - position)))
        if digest.hexdigest() != descriptor["sha256"]:
            _fail("COLD/2 binary directory checksum mismatch")
        return offset, length

    def _load_metadata_blocks(self, descriptor):
        if (not isinstance(descriptor, dict)
                or set(descriptor) != {"version", "metadata_start", "block_directory", "page_directory"}
                or _uint(descriptor["version"]) != METADATA_BLOCK_VERSION):
            _fail("Unsupported COLD/2 metadata block directory")
        metadata_start = _uint(descriptor["metadata_start"])
        if not len(MAGIC) <= metadata_start < self.root_offset:
            _fail("Invalid COLD/2 metadata block origin")
        block_offset, block_length = self._directory(
            descriptor["block_directory"], BLOCK_DIRECTORY_ENTRY.size, MAX_BLOCK_DIRECTORY_BYTES,
        )
        page_offset, page_length = self._directory(
            descriptor["page_directory"], PAGE_DIRECTORY_ENTRY.size, MAX_PAGE_DIRECTORY_BYTES,
        )
        if (block_offset < metadata_start
                or block_offset + block_length != page_offset
                or page_offset + page_length != self.root_offset):
            _fail("Noncanonical COLD/2 metadata block layout")
        self._metadata_block_count = block_length // BLOCK_DIRECTORY_ENTRY.size
        self._metadata_page_count = page_length // PAGE_DIRECTORY_ENTRY.size
        self._block_directory_offset = block_offset
        self._page_directory_offset = page_offset
        position = metadata_start
        for block_id in range(self._metadata_block_count):
            entry = self.read_at(
                block_offset + block_id * BLOCK_DIRECTORY_ENTRY.size, BLOCK_DIRECTORY_ENTRY.size,
            )
            offset, length, _digest = BLOCK_DIRECTORY_ENTRY.unpack(entry)
            if (offset != position or length <= BLOCK_ENVELOPE.size
                    or length > MAX_BLOCK_STORED_BYTES):
                _fail("Noncontiguous or invalid COLD/2 metadata block directory")
            position = offset + length
        if position != block_offset:
            _fail("COLD/2 metadata blocks do not cover their declared region")

    def _block_entry(self, block_id):
        if self._metadata_block_count is None or not 0 <= block_id < self._metadata_block_count:
            _fail("Invalid COLD/2 metadata block reference")
        entry = self.read_at(
            self._block_directory_offset + block_id * BLOCK_DIRECTORY_ENTRY.size,
            BLOCK_DIRECTORY_ENTRY.size,
        )
        return BLOCK_DIRECTORY_ENTRY.unpack(entry)

    def _clear_logical_page_cache(self):
        self._logical_page_cache.clear()
        self._logical_page_cache_bytes = 0

    def _cache_logical_page(self, page_id, raw):
        if len(raw) > MAX_LOGICAL_PAGE_CACHE_BYTES:
            return
        self._logical_page_cache[page_id] = raw
        self._logical_page_cache_bytes += len(raw)
        self._logical_page_cache.move_to_end(page_id)
        while (len(self._logical_page_cache) > MAX_LOGICAL_PAGE_CACHE_PAGES
                or self._logical_page_cache_bytes > MAX_LOGICAL_PAGE_CACHE_BYTES):
            _key, evicted = self._logical_page_cache.popitem(last=False)
            self._logical_page_cache_bytes -= len(evicted)

    def _logical_page(self, ref):
        if self._metadata_page_count is None or ref["page"] >= self._metadata_page_count:
            _fail("Logical metadata page outside COLD/2 page directory")
        cached = self._logical_page_cache.get(ref["page"])
        if cached is not None:
            self._logical_page_cache.move_to_end(ref["page"])
            return cached
        mapping = self.read_at(
            self._page_directory_offset + ref["page"] * PAGE_DIRECTORY_ENTRY.size,
            PAGE_DIRECTORY_ENTRY.size,
        )
        block_id, page_index = PAGE_DIRECTORY_ENTRY.unpack(mapping)
        offset, length, stored_digest = self._block_entry(block_id)
        if self._block_cache_key != block_id:
            self._block_cache_key = None
            self._block_cache_value = None
            stored = self.read_at(offset, length)
            if hashlib.sha256(stored).digest() != stored_digest:
                _fail("COLD/2 metadata block checksum mismatch")
            self._block_cache_value = _decode_metadata_block(stored)
            self._block_cache_key = block_id
        payload, entries, data_offset = self._block_cache_value
        if page_index >= len(entries):
            _fail("Logical metadata page outside its physical block")
        page_offset, page_length, raw_digest = entries[page_index]
        start = data_offset + page_offset
        raw = payload[start:start + page_length]
        if hashlib.sha256(raw).digest() != raw_digest:
            _fail("COLD/2 logical metadata page checksum mismatch")
        self._cache_logical_page(ref["page"], raw)
        return raw

    def _physical_payload_end(self):
        descriptor = self.root.get("metadata_blocks")
        return descriptor["metadata_start"] if descriptor is not None else self.root_offset

    def _physical_page(self, ref):
        if ref["offset"] < len(MAGIC) or ref["offset"] + ref["length"] > self._physical_payload_end():
            _fail("Metadata reference outside COLD/2 payload")
        stored = self.read_at(ref["offset"], ref["length"])
        if hashlib.sha256(stored).hexdigest() != ref["sha256"]:
            _fail("COLD/2 metadata page checksum mismatch")
        return _decode_metadata_page(stored)

    def _page(self, ref, kind):
        _check_ref(ref)
        raw = self._logical_page(ref) if "page" in ref else self._physical_page(ref)
        page = _read_json(raw)
        if page.get("kind") != kind or page.get("type") not in ("leaf", "branch"):
            _fail("Invalid metadata page type")
        entries = page.get("entries") if page["type"] == "leaf" else page.get("children")
        if set(page) != ({"kind", "type", "entries"} if page["type"] == "leaf" else {"kind", "type", "children"}):
            _fail("Invalid metadata page fields")
        if type(entries) is not list or not 1 <= len(entries) <= PAGE_FANOUT:
            _fail("Invalid metadata fanout")
        if page["type"] == "leaf":
            keys = []
            for entry in entries:
                if type(entry) is not dict or set(entry) != {"key", "value"}:
                    _fail("Invalid tree leaf entry")
                keys.append(entry["key"])
        else:
            keys = []
            for entry in entries:
                _check_ref(entry)
                keys.append(entry["first"])
        if any(type(x) is not type(ref["first"]) for x in keys) or any(keys[i] >= keys[i + 1] for i in range(len(keys) - 1)):
            _fail("Invalid metadata page key ordering")
        if (keys[0] != ref["first"] or
                (entries[-1]["key"] if page["type"] == "leaf" else entries[-1]["last"]) != ref["last"]):
            _fail("Metadata page boundary mismatch")
        if page["type"] == "branch":
            if any(entries[i]["last"] >= entries[i + 1]["first"] for i in range(len(entries) - 1)):
                _fail("Overlapping metadata page ranges")
        return page

    def _iter_tree(self, ref, kind):
        if ref is None:
            return
        stack = [(ref, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > 64:
                _fail("Metadata tree depth exceeds operational bound")
            page = self._page(current, kind)
            if page["type"] == "leaf":
                yield from ((x["key"], x["value"]) for x in page["entries"])
            else:
                for child in reversed(page["children"]):
                    stack.append((child, depth + 1))

    def _iter_range(self, ref, kind, first, last):
        """Yield only tree entries inside an inclusive logical key range."""
        if ref is None or first > last:
            return
        stack = [(ref, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > 64:
                _fail("Metadata tree depth exceeds operational bound")
            if current["last"] < first or current["first"] > last:
                continue
            page = self._page(current, kind)
            if page["type"] == "leaf":
                for entry in page["entries"]:
                    if first <= entry["key"] <= last:
                        yield entry["key"], entry["value"]
            else:
                for child in reversed(page["children"]):
                    if child["last"] >= first and child["first"] <= last:
                        stack.append((child, depth + 1))

    def _find(self, ref, kind, key):
        depth = 0
        while ref is not None:
            if depth > 64:
                _fail("Metadata tree depth exceeds operational bound")
            depth += 1
            page = self._page(ref, kind)
            if page["type"] == "leaf":
                for entry in page["entries"]:
                    if entry["key"] == key:
                        return entry["value"]
                return None
            ref = next((child for child in page["children"]
                        if child["first"] <= key <= child["last"]), None)
        return None

    def files(self):
        for path, desc in self._iter_tree(self.root["source_index"], "sources"):
            _path(path)
            self._file_desc(desc)
            yield path, desc

    def _file_desc(self, desc):
        if type(desc) is not dict or set(desc) != {"size", "sha256", "segments", "segment_count"}:
            _fail("Invalid file descriptor")
        _uint(desc["size"]); _sha(desc["sha256"]); _uint(desc["segment_count"])
        if desc["segments"] is not None:
            _check_ref(desc["segments"])
        if (desc["segments"] is None) != (desc["segment_count"] == 0):
            _fail("File segment directory mismatch")
        if not desc["segment_count"] and (desc["size"] != 0 or desc["sha256"] != EMPTY_SHA):
            _fail("Invalid empty file")
        return desc

    def file(self, path):
        if isinstance(path, str) and path == self._file_cache_path:
            return self._file_cache_value
        normalized, _ = _path(path)
        desc = self._find(self.root["source_index"], "sources", normalized)
        if desc is None:
            _fail(f"COLD/2 file not found: {path}")
        validated = self._file_desc(desc)
        self._file_cache_path = path
        self._file_cache_value = validated
        self._segment_cache_desc = None
        self._segment_cache_value = None
        return validated

    def _segments(self, desc):
        count = size = 0
        for index, record in self._iter_tree(desc["segments"], "segments"):
            if type(index) is not int or index != count:
                _fail("Missing or unordered file segments")
            if type(record) is not dict or set(record) != {"source_offset", "size", "offset", "stored_bytes", "method", "sha256"}:
                _fail("Invalid segment descriptor")
            _uint(record["source_offset"]); _uint(record["size"], maximum=CHUNK_BYTES)
            _uint(record["offset"]); _uint(record["stored_bytes"], maximum=MAX_STORED_CHUNK)
            if not record["size"] or not record["stored_bytes"] or record["source_offset"] != size:
                _fail("Invalid segment size or discontinuity")
            if record["method"] not in METHODS:
                _fail("Unknown segment compression")
            _sha(record["sha256"])
            if (record["offset"] < len(MAGIC)
                    or record["offset"] + record["stored_bytes"] > self._physical_payload_end()):
                _fail("Segment outside archive")
            count += 1
            size += record["size"]
            yield record
        if size != desc["size"] or count != desc["segment_count"]:
            _fail("File size or segment count differs from descriptor")

    def _chunk(self, desc):
        key = (
            desc["source_offset"], desc["size"], desc["offset"],
            desc["stored_bytes"], desc["method"], desc["sha256"],
        )
        if key == self._chunk_cache_key:
            return self._chunk_cache_value
        data = self.read_at(desc["offset"], desc["stored_bytes"])
        try:
            plain = _decompress(desc["method"], data, desc["size"])
        except (lzma.LZMAError, zlib.error, OSError, EOFError, ValueError) as exc:
            raise Cold2Error("Corrupt compressed COLD/2 segment") from exc
        if hashlib.sha256(plain).hexdigest() != desc["sha256"]:
            _fail("COLD/2 segment checksum mismatch")
        self._chunk_cache_key = key
        self._chunk_cache_value = plain
        return plain

    def iter_file(self, path):
        desc = self.file(path)
        digest = hashlib.sha256()
        for segment in self._segments(desc):
            chunk = self._chunk(segment)
            digest.update(chunk)
            yield chunk
        if digest.hexdigest() != desc["sha256"]:
            _fail("COLD/2 file SHA-256 mismatch")

    def extract_to(self, path, output):
        count = 0
        for chunk in self.iter_file(path):
            output.write(chunk)
            count += len(chunk)
        return count

    def iter_range(self, path, start, length):
        _uint(start); _uint(length)
        desc = self.file(path)
        if start > desc["size"] or length > desc["size"] - start:
            _fail("Requested range outside source")
        end = start + length
        cached = self._segment_cache_value
        if (self._segment_cache_desc is desc and cached is not None
                and cached["source_offset"] <= start
                and end <= cached["source_offset"] + cached["size"]):
            chunk = self._chunk(cached)
            low = cached["source_offset"]
            yield chunk[start - low:end - low]
            return
        cached = None
        for segment in self._segments(desc):
            low, high = segment["source_offset"], segment["source_offset"] + segment["size"]
            if high <= start or low >= end:
                continue
            cached = segment
            chunk = self._chunk(segment)
            yield chunk[max(start, low) - low:min(end, high) - low]
        if cached is not None:
            self._segment_cache_desc = desc
            self._segment_cache_value = cached

    def _verify_metadata_blocks(self):
        if self._metadata_page_count is None:
            return None
        self._block_cache_key = None
        self._block_cache_value = None
        self._clear_logical_page_cache()
        descriptor = self.root["metadata_blocks"]
        position = descriptor["metadata_start"]
        next_page = 0
        stored_total = raw_total = 0
        for block_id in range(self._metadata_block_count):
            offset, length, stored_digest = self._block_entry(block_id)
            if offset != position:
                _fail("Noncontiguous COLD/2 metadata block during verification")
            stored = self.read_at(offset, length)
            if hashlib.sha256(stored).digest() != stored_digest:
                _fail("COLD/2 metadata block checksum mismatch during verification")
            payload, entries, data_offset = _decode_metadata_block(stored)
            if next_page + len(entries) > self._metadata_page_count:
                _fail("COLD/2 page directory is shorter than its blocks")
            mappings = self.read_at(
                self._page_directory_offset + next_page * PAGE_DIRECTORY_ENTRY.size,
                len(entries) * PAGE_DIRECTORY_ENTRY.size,
            )
            for page_index, (page_offset, page_length, raw_digest) in enumerate(entries):
                start = data_offset + page_offset
                raw = payload[start:start + page_length]
                if hashlib.sha256(raw).digest() != raw_digest:
                    _fail("COLD/2 logical page checksum mismatch during verification")
                mapping = PAGE_DIRECTORY_ENTRY.unpack(
                    mappings[page_index * PAGE_DIRECTORY_ENTRY.size:(page_index + 1) * PAGE_DIRECTORY_ENTRY.size],
                )
                if mapping != (block_id, page_index):
                    _fail("Noncanonical COLD/2 logical page directory coverage")
                raw_total += page_length
            next_page += len(entries)
            stored_total += length
            position = offset + length
        if next_page != self._metadata_page_count or position != self._block_directory_offset:
            _fail("COLD/2 metadata block and page directories differ in coverage")
        self._block_cache_key = None
        self._block_cache_value = None
        return {
            "version": METADATA_BLOCK_VERSION,
            "blocks": self._metadata_block_count,
            "pages": self._metadata_page_count,
            "stored_bytes": stored_total,
            "raw_page_bytes": raw_total,
            "integrity": "VERIFIED",
        }

    def verify(self, full=True):
        metadata_blocks = self._verify_metadata_blocks()
        count = total = segments = 0
        with _identity_registry() as identities:
            for path, desc in self.files():
                _, identity = _path(path)
                _register_identity(identities, identity)
                if full:
                    for _ in self.iter_file(path):
                        pass
                else:
                    for _ in self._segments(desc):
                        pass
                count += 1; total += desc["size"]; segments += desc["segment_count"]
        if (count != self.root["source_files"] or total != self.root["source_bytes"]
                or segments != self.root["segment_count"]):
            _fail("Root directory summary differs from verified catalog")
        result = {"format": FORMAT, "verification": "full" if full else "structural",
                  "files": count, "segments": segments, "source_bytes": total,
                  "integrity": "VERIFIED", "authenticity": "UNVERIFIED"}
        if metadata_blocks is not None:
            result["metadata_blocks"] = metadata_blocks
        if "structure_index" in self.root:
            from .cold_structure_v2 import verify_structure
            result["structure"] = verify_structure(self)
        if "graph_index" in self.root:
            from .cold_graph_v2 import verify_graph
            result["graph"] = verify_graph(self)
        if "context_index" in self.root:
            from .cold_context_v2 import verify_context
            result["context"] = verify_context(self)
        return result


def _paginate_metadata(records, offset: int, limit: int):
    _uint(offset)
    if type(limit) is not int or not 1 <= limit <= 1000:
        _fail("Invalid metadata result limit")
    iterator = iter(records)
    for _ in range(offset):
        if next(iterator, None) is None:
            return [], None
    results = []
    next_offset = None
    for record in iterator:
        if len(results) == limit:
            next_offset = offset + len(results)
            break
        results.append(record)
    return results, next_offset


def structure_cold2(stream, path: str, *, offset: int = 0, limit: int = 100):
    from .cold_structure_v2 import structure_file, iter_symbols

    reader = Reader(stream)
    entry = structure_file(reader, path)
    records, next_offset = _paginate_metadata(
        iter_symbols(reader, path=path), offset, limit,
    )
    return {
        "operation": "structure", "path": path, "elements": records,
        "total": entry["symbol_count"], "returned": len(records),
        "next_offset": next_offset, "hierarchy": "PREORDER_DEPTH",
        "file": entry, "completeness": entry["completeness"],
        "warning": "Recognized constructs only; absence does not prove absence from source.",
        "index_association": entry["index_association"],
        "payload_scope": "INDEX_ONLY", "source_payload_scope": "NONE",
    }


def symbols_cold2(
    stream, query: str = "", *, path: str | None = None,
    kinds: Iterable[str] = (), offset: int = 0, limit: int = 100,
):
    from .cold_structure_v2 import iter_symbols

    reader = Reader(stream)
    kind_tuple = tuple(kinds)
    records, next_offset = _paginate_metadata(
        iter_symbols(reader, path=path, query=query, kinds=kind_tuple), offset, limit,
    )
    descriptor = reader.root["structure_index"]
    return {
        "operation": "symbols", "query": query,
        "filters": {key: value for key, value in ({"path": path, "kinds": list(kind_tuple)}).items() if value not in (None, [])},
        "matches": records, "total": None, "total_enumerated": False,
        "returned": len(records), "next_offset": next_offset,
        "coverage": descriptor["coverage"], "completeness": "NOT_GUARANTEED",
        "warning": "Recognized constructs only; absence does not prove absence from source.",
        "index_association": "PAGINATED_INDEX", "stable_references": True,
        "payload_scope": "INDEX_ONLY", "source_payload_scope": "NONE",
    }


def symbol_cold2(
    stream, query: str, *, path: str | None = None, kinds: Iterable[str] = (),
    include_code: bool = False, max_bytes: int = 64 * 1024 * 1024,
    offset: int = 0, limit: int = 100,
):
    from .cold_codec import _navigation_lines
    from .cold_structure_v2 import iter_symbols, symbol_by_id

    if not isinstance(query, str) or not query or "\n" in query or "\r" in query:
        _fail("Symbol query must be a nonempty single-line string")
    _uint(max_bytes)
    reader = Reader(stream)
    kind_tuple = tuple(kinds)
    if any(not isinstance(kind, str) or not kind for kind in kind_tuple):
        _fail("Symbol kind filters must be nonempty strings")
    if query.startswith("l4:"):
        record = symbol_by_id(reader, query)
        selected = {kind.casefold() for kind in kind_tuple}
        if path is not None and record["path"] != path or selected and record["kind"].casefold() not in selected:
            matches = iter(())
        else:
            matches = iter((record,))
    else:
        matches = iter_symbols(reader, path=path, query=query, kinds=kind_tuple, exact=True)
    records, next_offset = _paginate_metadata(matches, offset, limit)
    code_records = []
    consumed = 0
    verified = []
    for record in records:
        source = reader.file(record["path"])
        first_byte = int(record["byte_start"])
        last_byte = int(record["byte_end"])
        length = last_byte - first_byte
        required = length + int(first_byte > 0) + int(last_byte < int(source["size"]))
        if required > max_bytes - consumed:
            _fail("Symbol source byte budget exceeded; narrow the query")
        if first_byte > 0:
            prefix = b"".join(reader.iter_range(record["path"], first_byte - 1, 1))
            if prefix not in (b"\r", b"\n"):
                _fail("L4 symbol byte range does not start at a source line")
        raw = b"".join(reader.iter_range(record["path"], first_byte, length))
        if last_byte < int(source["size"]) and (not raw or raw[-1] not in b"\r\n"):
            _fail("L4 symbol byte range does not end at a source line")
        consumed += required
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise Cold2Error("Symbol source range is not strict UTF-8") from exc
        lines = list(_navigation_lines(text))
        if len(lines) != int(record["line_end"]) - int(record["line_start"]) + 1:
            _fail("L4 symbol line and byte locators disagree")
        item = dict(record)
        item.update({
            "position_verified": True, "source_sha256": source["sha256"],
            "source_size": source["size"],
            "index_association": "VERIFIED_AGAINST_SOURCE_PAYLOAD_RANGE",
        })
        verified.append(item)
        if include_code:
            for line_offset, (line, ending) in enumerate(lines):
                code_records.append({
                    "symbol_id": record["id"], "path": record["path"],
                    "qualified_name": record["qualified_name"],
                    "line": int(record["line_start"]) + line_offset,
                    "text": line, "ending": ending,
                })
    return {
        "operation": "symbol", "query": query,
        "filters": {key: value for key, value in ({"path": path, "kinds": list(kind_tuple)}).items() if value not in (None, [])},
        "matches": verified, "code": code_records, "total_matches": None,
        "total_enumerated": False, "returned": len(verified), "next_offset": next_offset,
        "code_requested": include_code, "source_bytes_verified": consumed,
        "completeness": "NOT_GUARANTEED",
        "warning": "Exact name, qualified name or stable identifier; homonyms are separate records.",
        "payload_scope": "SELECTIVE_SOURCE_RANGE_VERIFIED",
    }


def info_cold2(stream):
    r = Reader(stream)
    return {"decoder": DECODER_VERSION, "archive_bytes": r.size, "header": r.root,
            "format": FORMAT, "integrity": "ROOT_VERIFIED", "authenticity": "UNVERIFIED"}


def find_cold2(stream, path):
    r = Reader(stream)
    return {"path": path, **r.file(path), "format": FORMAT}


def extract_cold2(stream, path):
    output = io.BytesIO()
    Reader(stream).extract_to(path, output)
    return output.getvalue()


def decode_cold2(stream):
    r = Reader(stream)
    return {path: extract_cold2(stream, path) for path, _ in r.files()}


def verify_cold2(stream):
    return Reader(stream).verify()


def _list_pages(reader):
    """Yield source-directory leaf descriptors in tree order."""
    ref = reader.root["source_index"]
    if ref is None:
        return
    stack = [ref]
    while stack:
        ref = stack.pop()
        page = reader._page(ref, "sources")
        if page["type"] == "leaf":
            yield {"first": ref["first"], "last": ref["last"], "offset": ref["offset"],
                   "bytes": ref["length"], "records": len(page["entries"]), "sha256": ref["sha256"]}
        else:
            stack.extend(reversed(page["children"]))


def _json_print(result):
    rendered = json.dumps(
        result, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    )
    sys.stdout.buffer.write(rendered.encode("utf-8", errors="strict") + b"\n")


def _lines(reader, path, *, max_bytes=64 * 1024 * 1024):
    """UTF-8 bounded line scanner. Does not split a huge chunk into all lines.

    Long lines are explicitly marked incomplete in navigation; source extraction
    always returns the complete byte sequence.
    """
    consumed = 0
    partial = bytearray()
    line_number = 0
    truncated = False
    for chunk in reader.iter_file(path):
        consumed += len(chunk)
        if consumed > max_bytes:
            _fail("Navigation scan budget reached; refine request or increase --max-bytes")
        position = 0
        while position < len(chunk):
            end = chunk.find(b"\n", position)
            has_line_end = end >= 0
            if not has_line_end:
                end = len(chunk)
            if not truncated:
                take = min(end - position, max(0, 65536 - len(partial)))
                partial.extend(chunk[position:position + take])
                if take != end - position:
                    truncated = True
            position = end + 1 if has_line_end else end
            if has_line_end:
                line_number += 1
                yield line_number, bytes(partial).decode("utf-8", "replace").rstrip("\r"), truncated
                partial.clear()
                truncated = False
    if partial or truncated:
        line_number += 1
        yield line_number, bytes(partial).decode("utf-8", "replace").rstrip("\r"), truncated


def changed_cold2(first_stream, second_stream, *, offset=0, limit=100):
    """Metadata-only, ordered comparison; no source payload materialization."""
    _uint(offset); _uint(limit, maximum=1000)
    from .cold_codec import _Decoder

    def entries(stream):
        stream.seek(0)
        if stream.read(len(MAGIC)) == MAGIC:
            for path, desc in Reader(stream).files():
                yield path, desc["size"], desc["sha256"]
        else:
            decoder = _Decoder(stream)
            index = decoder.validate_structure()
            for idx in sorted(range(index.logical_count), key=lambda x: index.logical_paths[x]):
                yield index.logical_paths[idx], index.logical_sizes[idx], index.logical_hashes[idx].hex()

    left = iter(entries(first_stream)); right = iter(entries(second_stream))
    old = next(left, None); new = next(right, None)
    result = []
    total = 0
    counts = {"added": 0, "removed": 0, "modified": 0}
    while old is not None or new is not None:
        if old is None or new is not None and new[0] < old[0]:
            event = {"path": new[0], "status": "added"}
            new = next(right, None)
        elif new is None or old[0] < new[0]:
            event = {"path": old[0], "status": "removed"}
            old = next(left, None)
        else:
            event = None if old[1:] == new[1:] else {"path": old[0], "status": "modified"}
            old = next(left, None); new = next(right, None)
        if event is not None:
            counts[event["status"]] += 1
            if offset <= total < offset + limit:
                result.append(event)
            total += 1
    return {"operation": "changed", "total": total, "counts": counts, "results": result,
            "next_offset": offset + len(result) if offset + len(result) < total else None}


def batch_cold2(reader, operations):
    """Bounded metadata batch operations; source extraction stays streaming-only."""
    if type(operations) is not list or len(operations) > 100:
        _fail("COLD/2 batch must have at most 100 operations")
    result = []
    for i, spec in enumerate(operations):
        if type(spec) is not dict or set(spec) - {"op", "path", "id"}:
            _fail("Unsupported COLD/2 batch specification")
        op = spec.get("op")
        if op == "info":
            value = {"format": FORMAT, "archive_bytes": reader.size, "header": reader.root}
        elif op == "find":
            path = spec.get("path")
            value = {"path": path, **reader.file(path)}
        else:
            _fail(f"Unsupported COLD/2 batch operation: {op!r}")
        result.append({"index": i, "id": spec.get("id"), "op": op, "result": value})
    return {"operation": "batch", "results": result, "total": len(result)}


def _grep_context(reader, paths, query, *, before=2, after=2, limit=100, max_bytes=64 * 1024 * 1024):
    _uint(before, maximum=100); _uint(after, maximum=100)
    if not query or "\n" in query:
        _fail("Invalid literal grep query")
    contexts = []
    matches = truncated_lines = recorded_lines = 0
    for path in paths:
        history = deque(maxlen=before)
        active = None
        for number, line, truncated in _lines(reader, path, max_bytes=max_bytes):
            truncated_lines += bool(truncated)
            count = line.count(query)
            current = {"line": number, "text": line, "truncated": truncated}
            if count:
                matches += count
                if active is None or number > active["end_line"] + 1:
                    active = {"path": path, "start_line": max(1, number - len(history)),
                              "end_line": number, "match_lines": [], "match_count": 0,
                              "lines": list(history)}
                    if len(contexts) < limit:
                        contexts.append(active)
                    else:
                        active = None
                if active is not None:
                    active["match_lines"].append(number)
                    active["match_count"] += count
                    active["end_line"] = number + after
            if active is not None and number <= active["end_line"]:
                if active in contexts:
                    recorded_lines += 1
                    if recorded_lines > 10000:
                        _fail("Context response budget exceeded; narrow the query")
                    active["lines"].append(current)
            if active is not None and number >= active["end_line"]:
                active["end_line"] = number
                active = None
            history.append(current)
        if active is not None:
            active["end_line"] = active["lines"][-1]["line"] if active["lines"] else 0
    return {"operation": "grep-context", "contexts": contexts, "total_matches": matches,
            "truncated_lines": truncated_lines,
            "coverage": "PARTIAL" if truncated_lines else "COMPLETE"}


def main(argv=None):
    requested = list(sys.argv[1:] if argv is None else argv)
    if requested and requested[0] not in ("extract-to", "extract-range"):
        from .cold_codec import main as compatible_main
        return compatible_main(requested)
    parser = argparse.ArgumentParser(prog="DumpIt COLD/2 decoder")
    sub = parser.add_subparsers(dest="operation", required=True)
    names = ("info", "verify", "find", "extract", "extract-to", "extract-range", "pages", "page", "tree",
             "grep", "grep-count", "grep-context", "extract-lines", "outline", "batch", "changed",
             "structure", "symbols", "symbol")
    for name in names:
        command = sub.add_parser(name)
        command.add_argument("archive")
        if name in ("find", "extract", "extract-to", "extract-range", "extract-lines", "outline", "structure"):
            command.add_argument("path")
        if name == "symbols":
            command.add_argument("query", nargs="?", default="")
        elif name == "symbol":
            command.add_argument("query")
        if name == "extract-to":
            command.add_argument("destination")
        if name == "extract-range":
            command.add_argument("start", type=int)
            command.add_argument("length", type=int)
            command.add_argument("--destination")
        if name == "extract-lines":
            command.add_argument("start", type=int, nargs="?", default=1)
            command.add_argument("end", type=int, nargs="?", default=100)
        if name in ("grep", "grep-count", "grep-context"):
            command.add_argument("query")
            command.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024)
            command.add_argument("--path")
            command.add_argument("--limit", type=int, default=100)
        if name == "grep-context":
            command.add_argument("--before", type=int, default=2)
            command.add_argument("--after", type=int, default=2)
        if name in ("pages", "page", "tree", "changed"):
            command.add_argument("--offset", type=int, default=0)
            command.add_argument("--limit", type=int, default=100)
        if name == "page":
            command.add_argument("page", type=int)
        if name == "tree":
            command.add_argument("--path")
        if name == "batch":
            command.add_argument("operations")
        if name == "changed":
            command.add_argument("other")
        if name in ("structure", "symbols", "symbol"):
            if name != "structure":
                command.add_argument("--path")
                command.add_argument("--kind", dest="kinds", action="append", default=[])
            if name == "symbol":
                command.add_argument("--code", action="store_true")
                command.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024)
            command.add_argument("--offset", type=int, default=0)
            command.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    try:
        with open(args.archive, "rb") as handle:
            r = Reader(handle)
            op = args.operation
            if op == "info":
                result = info_cold2(handle)
            elif op == "verify":
                result = r.verify()
            elif op == "find":
                result = find_cold2(handle, args.path)
            elif op in ("extract", "extract-to", "extract-range"):
                if op == "extract-to":
                    dest = Path(args.destination)
                    if dest.exists():
                        _fail("Destination already exists; refusing overwrite")
                    created = False
                    try:
                        with dest.open("xb") as output:
                            created = True
                            r.extract_to(args.path, output)
                    except BaseException:
                        if created:
                            dest.unlink(missing_ok=True)
                        raise
                elif op == "extract-range":
                    output = sys.stdout.buffer if args.destination is None else open(args.destination, "xb")
                    try:
                        for chunk in r.iter_range(args.path, args.start, args.length):
                            output.write(chunk)
                    except BaseException:
                        if output is not sys.stdout.buffer:
                            output.close()
                            Path(args.destination).unlink(missing_ok=True)
                        raise
                    finally:
                        if output is not sys.stdout.buffer:
                            output.close()
                else:
                    r.extract_to(args.path, sys.stdout.buffer)
                return 0
            elif op in ("pages", "page"):
                if op == "pages":
                    start = _uint(args.offset); limit = _uint(args.limit, maximum=1000)
                    data = [dict(x, page=i) for i, x in enumerate(_list_pages(r)) if start <= i < start + limit]
                    result = {"operation": "pages", "results": data, "next_offset": start + limit if len(data) == limit else None}
                else:
                    index = _uint(args.page)
                    page = next((x for i, x in enumerate(_list_pages(r)) if i == index), None)
                    if page is None:
                        _fail("Page not found")
                    result = {"operation": "page", "page": index, **page}
            elif op == "tree":
                start = _uint(args.offset); limit = _uint(args.limit, maximum=1000)
                items = ({"path": p, "size": d["size"], "sha256": d["sha256"]}
                         for p, d in r.files() if args.path is None or p.startswith(args.path))
                result = {"operation": "tree", "results": [x for i, x in enumerate(items) if start <= i < start + limit],
                          "next_offset": start + limit}
            elif op in ("grep", "grep-count", "grep-context", "extract-lines", "outline"):
                if op in ("grep", "grep-count", "grep-context") and (not args.query or "\n" in args.query):
                    _fail("Invalid literal grep query")
                if op == "grep-context":
                    paths = (p for p, _ in r.files() if args.path is None or p.startswith(args.path))
                    result = _grep_context(r, paths, args.query, before=args.before, after=args.after,
                                           limit=args.limit, max_bytes=args.max_bytes)
                    _json_print(result)
                    return 0
                if op in ("extract-lines", "outline"):
                    paths = [args.path]
                else:
                    paths = (p for p, _ in r.files() if args.path is None or p.startswith(args.path))
                results = []
                total = 0
                scanned = 0
                truncated_lines = 0
                for path in paths:
                    for number, line, truncated in _lines(r, path, max_bytes=(args.max_bytes if hasattr(args, "max_bytes") else 64 * 1024 * 1024)):
                        scanned += 1
                        truncated_lines += bool(truncated)
                        match = (op in ("extract-lines", "outline") or args.query in line)
                        if op == "extract-lines":
                            match = args.start <= number <= args.end
                        elif op == "outline":
                            match = line.lstrip().startswith(("def ", "class ", "function ", "# "))
                        if not match:
                            continue
                        total += (line.count(args.query) if op == "grep-count" else 1)
                        if op != "grep-count" and len(results) < (args.limit if hasattr(args, "limit") else 100):
                            results.append({"path": path, "line": number, "text": line, "truncated": truncated})
                result = {"operation": op, "total": total, "results": ([] if op == "grep-count" else results),
                          "scanned_lines": scanned, "coverage": "PARTIAL" if truncated_lines else "COMPLETE",
                          "truncated_lines": truncated_lines}
            elif op in ("structure", "symbols", "symbol"):
                if op == "structure":
                    result = structure_cold2(
                        handle, args.path, offset=args.offset, limit=args.limit,
                    )
                elif op == "symbols":
                    result = symbols_cold2(
                        handle, args.query, path=args.path, kinds=args.kinds,
                        offset=args.offset, limit=args.limit,
                    )
                else:
                    result = symbol_cold2(
                        handle, args.query, path=args.path, kinds=args.kinds,
                        include_code=args.code, max_bytes=args.max_bytes,
                        offset=args.offset, limit=args.limit,
                    )
            elif op == "batch":
                try:
                    specifications = json.loads(args.operations)
                except ValueError as exc:
                    raise Cold2Error("Invalid batch JSON") from exc
                result = batch_cold2(r, specifications)
            elif op == "changed":
                with open(args.other, "rb") as other:
                    result = changed_cold2(handle, other, offset=args.offset, limit=args.limit)
            else:
                _fail("Unknown COLD/2 operation")
            _json_print(result)
            return 0
    except (Cold2Error, OSError, ValueError) as exc:
        print(f"COLD/2: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
