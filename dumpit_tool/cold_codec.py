"""DUMP-COLD/1 isolated deterministic encoder and fail-closed decoder.

The archive contains data only. This module never executes archive instructions,
uses the network, starts subprocesses, or writes extracted files to the filesystem.
CPU, wall-clock and process-memory limits must be applied by the caller or by an
OS supervisor. See DUMP_COLD_01_A_CONTRACT.md for the supervised CLI contract.

Unicode 15.1.0 is implemented by static, versioned tables and algorithms in
cold_unicode_15_1.py. Runtime unicodedata is used only for diagnostic reporting;
it never affects path identification, normalization, casefold or archive bytes.
The 15.1 additions have identity NFC/full-casefold behavior and are not Cc/Cf.
The three 15.1 CaseFolding additions have status S and therefore do not change
the default full C+F casefold used here.
"""

from __future__ import annotations

from array import array
import argparse
import base64
import bz2
import codecs
import functools
import hashlib
import io
import json
import lzma
import re
import struct
import sys
import types
import unicodedata
import zlib
from typing import BinaryIO, Callable, Iterable, Mapping, Iterator
from . import cold_unicode_15_1 as _unicode
from .cold_payloads import Payload, as_payload, payloads_equal

DECODER_VERSION = "0.4.0"
DEFAULT_ARCHIVE_DECODER_MIN = "0.1.0"
FORMAT = "DUMP-COLD/1"
MAGIC = b"DUMP-COLD/1\n"
END_MARKER = b"@DUMP-COLD-END\n"
UNICODE_VERSION = _unicode.UNICODE_VERSION
UNICODE_PROFILE = _unicode.DATA_PROFILE

KiB = 1024
MiB = 1024 * KiB
GiB = 1024 * MiB
UINT64_MAX = (1 << 64) - 1

METHODS = ("literal", "zlib", "xz", "bzip2")
_METHOD_CODES = {name: index + 1 for index, name in enumerate(METHODS)}
_CODE_METHODS = {value: key for key, value in _METHOD_CODES.items()}
_B85_ALPHABET = frozenset(
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
)
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_DEFAULT_INSTRUCTIONS = (
    b"DUMP-COLD/1 informative instructions only; no archive text is executed.\n"
)

# Values approved for patch A. Declared archive limits may be tighter, never looser.
DECODER_LIMITS = {
    "archive_bytes": 512 * MiB,
    "header_bytes": 16 * KiB,
    "instructions_bytes": 64 * KiB,
    "directory_bytes": 4 * MiB,
    "manifest_bytes": 64 * MiB,
    "page_bytes": 64 * KiB,
    "page_records": 256,
    "record_bytes": 16 * KiB,
    "file_count": 50_000,
    "record_count": 200_000,
    "segments_per_file": 128,
    "segment_bytes": 8 * MiB,
    "file_bytes": 64 * MiB,
    "extract_bytes": 64 * MiB,
    "segments_per_extract": 128,
    "verify_bytes": 1 * GiB,
    "lzma2_dictionary_bytes": 64 * MiB,
    "base85_wrap": 1024,
    "ref_depth": 1,
}
ENVIRONMENT_LIMITS = {
    "compressed_streams_per_segment": 1,
    "decompressor_memory_bytes": 256 * MiB,
    "concurrent_decompressors": 1,
    "index_memory_bytes": 256 * MiB,
    "process_memory_bytes": 768 * MiB,
    "segment_cpu_seconds": 10,
    "extract_cpu_seconds": 60,
    "verify_cpu_seconds": 600,
    "extract_wall_seconds": 120,
    "verify_wall_seconds": 1200,
}
# Navigation-only defaults and ceilings. These are deliberately separate from
# DECODER_LIMITS: the declared DUMP-COLD/1 header schema remains unchanged.
NAVIGATION_LIMITS = {
    "grep_results_default": 100,
    "grep_results_max": 1000,
    "grep_line_chars_default": 2048,
    "grep_line_chars_max": 16 * KiB,
    "grep_output_chars_default": 64 * KiB,
    "grep_output_chars_max": 1024 * KiB,
    "grep_bytes_default": 64 * MiB,
    "grep_bytes_max": 1 * GiB,
    "extract_lines_default": 1000,
    "extract_lines_max": 10_000,
    "extract_output_chars_default": 64 * KiB,
    "extract_output_chars_max": 1024 * KiB,
    "extract_ranges_max": 100,
    "tree_entries_default": 100,
    "tree_entries_max": 1000,
}
DECLARED_LIMIT_KEYS = frozenset(DECODER_LIMITS)
_FIXED_DECLARED_LIMITS = {"base85_wrap": 1024, "ref_depth": 1}
_DIRECTORY_RECORD_BYTES = 1024
_B85_READ_CHUNK = 64 * KiB
_XZ_HEADER_READ = 2048

HEADER_KEYS = frozenset({
    "format", "decoder_min", "header_bytes", "instructions_offset",
    "instructions_bytes", "directory_offset", "directory_bytes",
    "manifest_offset", "manifest_bytes", "payload_offset", "payload_bytes",
    "page_count", "record_count", "file_count", "segment_count", "limits",
    "end_offset",
})
DIRECTORY_KEYS = frozenset({
    "page", "offset", "bytes", "records", "first_record", "last_record", "sha256",
})
SEGMENT_KEYS = frozenset({
    "type", "id", "offset", "stored_bytes", "encoded_bytes", "compressed_bytes",
    "method", "size", "sha256",
})
FILE_KEYS = frozenset({"type", "id", "path", "size", "sha256", "segments"})
REF_KEYS = frozenset({"type", "id", "path", "target", "size", "sha256"})


class ColdArchiveError(ValueError):
    """Invalid, unsupported, unsafe or unverified DUMP-COLD archive."""


def _fail(message: str) -> None:
    raise ColdArchiveError(message)


def _unicode_category(char: str) -> str:
    return _unicode.category(char)


def _unicode_nfc(text: str) -> str:
    return _unicode.nfc(text)


def _unicode_full_casefold(text: str) -> str:
    return _unicode.casefold(text)


def unicode_profile_report() -> dict[str, object]:
    """Return the static Unicode profile; runtime data is diagnostic only."""
    return {
        "contracted_unicode": UNICODE_VERSION,
        "profile": UNICODE_PROFILE,
        "runtime_unicode": unicodedata.unidata_version,
        "runtime_unicode_usage": "diagnostic_only",
        "runtime_independent": True,
        "full_casefold_mappings": _unicode.FULL_CASEFOLD_MAPPINGS,
        "delta_ranges": [
            {"first": f"U+{first:04X}", "last": f"U+{last:04X}", "category": category}
            for first, last, category in _unicode.DELTA_RANGES
        ],
        "simple_only_additions_excluded": ["U+1FD3", "U+1FE3", "U+FB05"],
    }


def _uint(value: object, *, maximum: int = UINT64_MAX) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        _fail("Invalid unsigned integer")
    return value


def _add(left: int, right: int) -> int:
    result = left + right
    if result > UINT64_MAX:
        _fail("Unsigned 64-bit offset overflow")
    return result


def _sha256(value: object) -> bytes:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        _fail("Invalid SHA-256 encoding")
    return bytes.fromhex(value)


def _version_tuple(value: object) -> tuple[int, int, int]:
    if not isinstance(value, str):
        _fail("Invalid decoder version")
    match = _VERSION_RE.fullmatch(value)
    if match is None:
        _fail("Invalid decoder semantic version")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def _validate_limits(value: object) -> dict[str, int]:
    if not isinstance(value, dict) or set(value) != DECLARED_LIMIT_KEYS:
        _fail("Invalid declared limits schema")
    result: dict[str, int] = {}
    for key, maximum in DECODER_LIMITS.items():
        item = _uint(value[key], maximum=maximum)
        if item == 0:
            _fail(f"Declared limit must be positive: {key}")
        fixed = _FIXED_DECLARED_LIMITS.get(key)
        if fixed is not None and item != fixed:
            _fail(f"Fixed format limit cannot change: {key}")
        result[key] = item
    return result


def _effective_limits(declared: object) -> dict[str, int]:
    return _validate_limits(declared)


def _canonical_string(value: str) -> bytes:
    if not isinstance(value, str):
        _fail("Invalid JSON string")
    if _unicode_nfc(value) != value:
        _fail("JSON string is not NFC")
    output = bytearray(b'"')
    for char in value:
        cp = ord(char)
        if 0xD800 <= cp <= 0xDFFF or _unicode_category(char) in ("Cc", "Cf"):
            _fail("Control, format or surrogate character in JSON string")
        if char == '"':
            output.extend(b'\\"')
        elif char == "\\":
            output.extend(b"\\\\")
        else:
            output.extend(char.encode("utf-8", errors="strict"))
    output.extend(b'"')
    return bytes(output)


def _canonical_json(value: object) -> bytes:
    """Serialize the restricted canonical JSON defined by DUMP-COLD/1."""
    try:
        if value is None:
            return b"null"
        if value is True:
            return b"true"
        if value is False:
            return b"false"
        if type(value) is int:
            return str(value).encode("ascii")
        if isinstance(value, str):
            return _canonical_string(value)
        if isinstance(value, list):
            return b"[" + b",".join(_canonical_json(item) for item in value) + b"]"
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                _fail("Non-string JSON object key")
            keys = sorted(value)
            return b"{" + b",".join(
                _canonical_string(key) + b":" + _canonical_json(value[key])
                for key in keys
            ) + b"}"
    except RecursionError as exc:
        raise ColdArchiveError("JSON nesting too deep") from exc
    _fail("Unsupported JSON value")


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            _fail("Duplicate JSON object key")
        result[key] = item
    return result


def _reject_json_number(_value: str) -> None:
    _fail("Non-integer or non-finite JSON number")


def _parse_json_line(line: bytes, maximum: int) -> object:
    if len(line) > maximum or not line.endswith(b"\n") or line.endswith(b"\r\n"):
        _fail("Malformed or oversized JSON record")
    body = line[:-1]
    try:
        text = body.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_strict_object,
            parse_float=_reject_json_number,
            parse_constant=_reject_json_number,
        )
        if _canonical_json(value) != body:
            _fail("Non-canonical JSON representation")
        return value
    except ColdArchiveError:
        raise
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ColdArchiveError("Malformed canonical JSON") from exc


def _path_id(path: object) -> tuple[str, str]:
    if not isinstance(path, str) or not path:
        _fail("Invalid empty path")
    try:
        path.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ColdArchiveError("Path is not strict UTF-8") from exc
    if _unicode_nfc(path) != path:
        _fail("Path is not NFC")
    if path.startswith("/") or "\\" in path or re.match(r"^[A-Za-z]:", path):
        _fail("Absolute or non-portable path")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        _fail("Unsafe path component")
    # Reject Windows-forbidden filename characters in every component,
    # including NTFS alternate data stream separators outside the root.
    forbidden_windows = frozenset(':*?"<>|')
    reserved = {"con", "prn", "aux", "nul"} | {
        f"{prefix}{number}" for prefix in ("com", "lpt") for number in range(1, 10)
    }
    for part in parts:
        if any(char in forbidden_windows for char in part):
            _fail("Windows-forbidden character or alternate-stream path")
        if part[-1] in (" ", "."):
            _fail("Trailing space or dot in path component")
        for char in part:
            cp = ord(char)
            if 0xD800 <= cp <= 0xDFFF or _unicode_category(char) in ("Cc", "Cf"):
                _fail("Control, format or surrogate character in path")
        device = _unicode_full_casefold(part.split(".", 1)[0])
        if device in reserved:
            _fail("Reserved Windows device name")
    identity = _unicode_nfc(_unicode_full_casefold(_unicode_nfc(path)))
    return path, identity


def _record_type(record: object) -> str:
    if not isinstance(record, dict) or not isinstance(record.get("type"), str):
        _fail("Invalid manifest record")
    kind = record["type"]
    if kind not in ("segment", "file", "ref"):
        _fail("Unknown manifest record type")
    return kind


def _validate_record_schema(record: object, limits: Mapping[str, int]) -> str:
    kind = _record_type(record)
    assert isinstance(record, dict)
    expected = {"segment": SEGMENT_KEYS, "file": FILE_KEYS, "ref": REF_KEYS}[kind]
    if set(record) != expected:
        _fail(f"Invalid {kind} record schema")
    _uint(record["id"])
    _sha256(record["sha256"])
    if kind == "segment":
        for key in ("offset", "stored_bytes", "encoded_bytes", "compressed_bytes", "size"):
            _uint(record[key])
        if not isinstance(record["method"], str) or record["method"] not in METHODS:
            _fail("Unknown segment method")
        size = _uint(record["size"], maximum=limits["segment_bytes"])
        stored = _uint(record["stored_bytes"])
        encoded = _uint(record["encoded_bytes"])
        compressed = _uint(record["compressed_bytes"])
        if size == 0 or stored == 0 or encoded == 0:
            _fail("Empty segment records are not allowed")
        if encoded % 5 == 1:
            _fail("Invalid Base85 final quantum length")
        expected_stored = encoded + (encoded + 1023) // 1024
        if stored != expected_stored:
            _fail("Base85 stored length does not match wrapping")
        if record["method"] == "literal" and compressed != size:
            _fail("Literal compressed size mismatch")
    else:
        _path_id(record["path"])
        _uint(record["size"], maximum=limits["file_bytes"])
        if kind == "file":
            segments = record["segments"]
            if not isinstance(segments, list) or len(segments) > limits["segments_per_file"]:
                _fail("Invalid file segment list")
            for segment_id in segments:
                _uint(segment_id)
            if not segments and (record["size"] != 0 or record["sha256"] != hashlib.sha256(b"").hexdigest()):
                _fail("Invalid empty file record")
            if segments and record["size"] == 0:
                _fail("Nonempty segment list for empty file")
        else:
            _uint(record["target"])
    return kind


class _Archive:
    def __init__(self, stream: BinaryIO):
        self.stream = stream
        try:
            stream.seek(0, io.SEEK_END)
            self.size = stream.tell()
            stream.seek(0)
        except (OSError, AttributeError) as exc:
            raise ColdArchiveError("A seekable binary stream is required") from exc
        if self.size > DECODER_LIMITS["archive_bytes"]:
            _fail("Archive exceeds the decoder absolute limit")

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.size:
            _fail("Read outside archive")
        self.stream.seek(offset)
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            chunk = self.stream.read(min(remaining, MiB))
            if not chunk:
                _fail("Truncated archive")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def read_line(self, offset: int, maximum: int, region_end: int) -> tuple[bytes, int]:
        if offset < 0 or offset >= region_end or region_end > self.size or maximum <= 0:
            _fail("Invalid line bounds")
        self.stream.seek(offset)
        line = self.stream.readline(min(maximum + 1, region_end - offset + 1))
        if not line or len(line) > maximum or not line.endswith(b"\n"):
            _fail("Malformed or oversized control line")
        end = offset + len(line)
        if end > region_end:
            _fail("Control line crosses region boundary")
        return line, end


class _Directory:
    def __init__(self) -> None:
        self.offsets = array("Q")
        self.bytes = array("Q")
        self.records = array("I")
        self.first = array("Q")
        self.last = array("Q")
        self.hashes: list[bytes] = []

    def __len__(self) -> int:
        return len(self.offsets)

    def add(self, entry: Mapping[str, object]) -> None:
        self.offsets.append(_uint(entry["offset"]))
        self.bytes.append(_uint(entry["bytes"]))
        self.records.append(_uint(entry["records"], maximum=256))
        self.first.append(_uint(entry["first_record"]))
        self.last.append(_uint(entry["last_record"]))
        self.hashes.append(_sha256(entry["sha256"]))

    def entry(self, page: int) -> dict[str, object]:
        return {
            "page": page,
            "offset": self.offsets[page],
            "bytes": self.bytes[page],
            "records": self.records[page],
            "first_record": self.first[page],
            "last_record": self.last[page],
            "sha256": self.hashes[page].hex(),
        }


class _Index:
    """Compact structural index; no per-record Python dictionaries are retained."""

    def __init__(self) -> None:
        self.record_ids = array("Q")
        self.record_types = array("B")
        self.record_kind_index = array("Q")
        self.id_order = array("Q")

        self.segment_global = array("Q")
        self.segment_ids = array("Q")
        self.segment_offsets = array("Q")
        self.segment_stored = array("Q")
        self.segment_encoded = array("Q")
        self.segment_compressed = array("Q")
        self.segment_sizes = array("Q")
        self.segment_methods = array("B")
        self.segment_hashes: list[bytes] = []

        self.logical_global = array("Q")
        self.logical_ids = array("Q")
        self.logical_kinds = array("B")
        self.logical_paths: list[str] = []
        self.logical_path_ids: list[str] = []
        self.logical_sizes = array("Q")
        self.logical_hashes: list[bytes] = []
        self.logical_targets = array("Q")
        self.logical_seg_starts = array("Q", [0])
        self.logical_segments = array("Q")

    def __len__(self) -> int:
        return len(self.record_ids)

    @property
    def segment_count(self) -> int:
        return len(self.segment_ids)

    @property
    def logical_count(self) -> int:
        return len(self.logical_ids)

    def add(self, record: Mapping[str, object], global_index: int, limits: Mapping[str, int]) -> None:
        kind = _validate_record_schema(record, limits)
        type_code = {"segment": 1, "file": 2, "ref": 3}[kind]
        kind_index = (
            self.segment_count if kind == "segment" else self.logical_count
        )
        self.record_ids.append(_uint(record["id"]))
        self.record_types.append(type_code)
        self.record_kind_index.append(kind_index)
        if kind == "segment":
            self.segment_global.append(global_index)
            self.segment_ids.append(_uint(record["id"]))
            self.segment_offsets.append(_uint(record["offset"]))
            self.segment_stored.append(_uint(record["stored_bytes"]))
            self.segment_encoded.append(_uint(record["encoded_bytes"]))
            self.segment_compressed.append(_uint(record["compressed_bytes"]))
            self.segment_sizes.append(_uint(record["size"]))
            self.segment_methods.append(_METHOD_CODES[str(record["method"])])
            self.segment_hashes.append(_sha256(record["sha256"]))
            return

        path, identity = _path_id(record["path"])
        self.logical_global.append(global_index)
        self.logical_ids.append(_uint(record["id"]))
        self.logical_kinds.append(type_code)
        self.logical_paths.append(path)
        self.logical_path_ids.append(identity)
        self.logical_sizes.append(_uint(record["size"]))
        self.logical_hashes.append(_sha256(record["sha256"]))
        if kind == "ref":
            self.logical_targets.append(_uint(record["target"]))
        else:
            self.logical_targets.append(0)
            assert isinstance(record["segments"], list)
            self.logical_segments.extend(_uint(item) for item in record["segments"])
        self.logical_seg_starts.append(len(self.logical_segments))

    def build_id_order(self) -> None:
        order = sorted(range(len(self.record_ids)), key=self.record_ids.__getitem__)
        self.id_order = array("Q", order)
        for position in range(1, len(order)):
            if self.record_ids[order[position - 1]] == self.record_ids[order[position]]:
                _fail("Duplicate manifest record ID")

    def resolve_global(self, record_id: int) -> int:
        low = 0
        high = len(self.id_order)
        while low < high:
            middle = (low + high) // 2
            candidate = self.id_order[middle]
            value = self.record_ids[candidate]
            if value < record_id:
                low = middle + 1
            elif value > record_id:
                high = middle
            else:
                return candidate
        _fail("Reference to missing record ID")

    def resolve_references(self, header: Mapping[str, object]) -> None:
        # Resolve file segment IDs to compact segment indices.
        for position, record_id in enumerate(self.logical_segments):
            global_index = self.resolve_global(record_id)
            if self.record_types[global_index] != 1:
                _fail("File reference does not target a segment")
            self.logical_segments[position] = self.record_kind_index[global_index]

        for logical in range(self.logical_count):
            start = self.logical_seg_starts[logical]
            end = self.logical_seg_starts[logical + 1]
            if self.logical_kinds[logical] == 2:
                total = 0
                for segment in self.logical_segments[start:end]:
                    total = _add(total, self.segment_sizes[segment])
                if total != self.logical_sizes[logical]:
                    _fail("File size does not equal aggregate segment sizes")
            else:
                target_id = self.logical_targets[logical]
                target_global = self.resolve_global(target_id)
                if self.record_types[target_global] != 2:
                    _fail("ref must target a file directly")
                if target_global >= self.logical_global[logical]:
                    _fail("Forward or cyclic ref")
                target = self.record_kind_index[target_global]
                if self.logical_sizes[target] != self.logical_sizes[logical]:
                    _fail("ref size mismatch")
                if self.logical_hashes[target] != self.logical_hashes[logical]:
                    _fail("ref SHA-256 mismatch")
                self.logical_targets[logical] = target + 1

        payload_offset = _uint(header["payload_offset"])
        payload_bytes = _uint(header["payload_bytes"])
        if self.segment_count == 0:
            if payload_bytes != 0:
                _fail("Empty segment index with nonempty payload")
        else:
            order = sorted(range(self.segment_count), key=self.segment_offsets.__getitem__)
            expected = payload_offset
            for segment in order:
                if self.segment_offsets[segment] != expected:
                    _fail("Segment intervals are not ordered and contiguous")
                expected = _add(expected, self.segment_stored[segment])
            if expected != _add(payload_offset, payload_bytes):
                _fail("Segment intervals do not cover payload region")

        # Detect path identity collisions without retaining another large dict.
        order = sorted(range(self.logical_count), key=self.logical_path_ids.__getitem__)
        for position in range(1, len(order)):
            if self.logical_path_ids[order[position - 1]] == self.logical_path_ids[order[position]]:
                _fail("Unicode path identity collision")

    def estimated_bytes(self) -> int:
        arrays = (
            self.record_ids, self.record_types, self.record_kind_index, self.id_order,
            self.segment_global, self.segment_ids, self.segment_offsets,
            self.segment_stored, self.segment_encoded, self.segment_compressed,
            self.segment_sizes, self.segment_methods, self.logical_global,
            self.logical_ids, self.logical_kinds, self.logical_sizes,
            self.logical_targets, self.logical_seg_starts, self.logical_segments,
        )
        total = sum(sys.getsizeof(item) for item in arrays)
        total += sys.getsizeof(self.segment_hashes) + sum(sys.getsizeof(item) for item in self.segment_hashes)
        total += sys.getsizeof(self.logical_hashes) + sum(sys.getsizeof(item) for item in self.logical_hashes)
        total += sys.getsizeof(self.logical_paths) + sum(sys.getsizeof(item) for item in self.logical_paths)
        total += sys.getsizeof(self.logical_path_ids) + sum(sys.getsizeof(item) for item in self.logical_path_ids)
        return total


class _Decoder:
    def __new__(cls, stream: BinaryIO):
        if cls is _Decoder and _is_cold2(stream):
            adapter = _Cold2DecoderAdapter.__new__(_Cold2DecoderAdapter)
            adapter.__init__(stream)
            return adapter
        return super().__new__(cls)

    def __init__(self, stream: BinaryIO):
        self.archive = _Archive(stream)
        self.header: dict[str, object] | None = None
        self.limits = dict(DECODER_LIMITS)
        self.directory = _Directory()
        self.index: _Index | None = None
        self.manifest_sha256: str | None = None

    def parse_header(self) -> dict[str, object]:
        if self.header is not None:
            return self.header
        if self.archive.read_at(0, len(MAGIC)) != MAGIC:
            _fail("Unsupported archive magic")
        line, end = self.archive.read_line(
            len(MAGIC), DECODER_LIMITS["header_bytes"] - len(MAGIC),
            min(DECODER_LIMITS["header_bytes"], self.archive.size),
        )
        value = _parse_json_line(line, DECODER_LIMITS["header_bytes"] - len(MAGIC))
        if not isinstance(value, dict) or set(value) != HEADER_KEYS:
            _fail("Invalid header schema")
        header = value
        if header["format"] != FORMAT:
            _fail("Unsupported DUMP-COLD version")
        if _version_tuple(header["decoder_min"]) > _version_tuple(DECODER_VERSION):
            _fail("Decoder version is older than archive requirement")
        limits = _effective_limits(header["limits"])
        self.limits = limits
        header_bytes = _uint(header["header_bytes"], maximum=limits["header_bytes"])
        if header_bytes != end:
            _fail("header_bytes does not match physical header")
        if self.archive.size > limits["archive_bytes"]:
            _fail("Archive exceeds declared limit")

        instructions_offset = _uint(header["instructions_offset"])
        instructions_bytes = _uint(header["instructions_bytes"], maximum=limits["instructions_bytes"])
        directory_offset = _uint(header["directory_offset"])
        directory_bytes = _uint(header["directory_bytes"], maximum=limits["directory_bytes"])
        manifest_offset = _uint(header["manifest_offset"])
        manifest_bytes = _uint(header["manifest_bytes"], maximum=limits["manifest_bytes"])
        payload_offset = _uint(header["payload_offset"])
        payload_bytes = _uint(header["payload_bytes"])
        end_offset = _uint(header["end_offset"])
        if instructions_offset != header_bytes:
            _fail("Instructions region is not contiguous")
        if directory_offset != _add(instructions_offset, instructions_bytes):
            _fail("Directory region is not contiguous")
        if manifest_offset != _add(directory_offset, directory_bytes):
            _fail("Manifest region is not contiguous")
        if payload_offset != _add(manifest_offset, manifest_bytes):
            _fail("Payload region is not contiguous")
        if end_offset != _add(payload_offset, payload_bytes):
            _fail("End offset is not contiguous")
        if _add(end_offset, len(END_MARKER)) != self.archive.size:
            _fail("Trailing bytes or incorrect archive size")
        if self.archive.read_at(end_offset, len(END_MARKER)) != END_MARKER:
            _fail("Missing final marker")
        instructions = self.archive.read_at(instructions_offset, instructions_bytes)
        try:
            instructions.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ColdArchiveError("Instructions are not strict UTF-8") from exc

        page_count = _uint(header["page_count"])
        record_count = _uint(header["record_count"], maximum=limits["record_count"])
        file_count = _uint(header["file_count"], maximum=limits["file_count"])
        segment_count = _uint(header["segment_count"], maximum=limits["record_count"])
        if record_count != _add(file_count, segment_count):
            _fail("Header record counts are inconsistent")
        if page_count > record_count:
            _fail("Page count exceeds the possible nonempty page count")
        if record_count == 0:
            if page_count != 0 or manifest_bytes != 0 or directory_bytes != 0 or payload_bytes != 0:
                _fail("Nonempty regions in empty archive")
        elif page_count == 0 or manifest_bytes == 0 or directory_bytes == 0:
            _fail("Empty required control region in nonempty archive")
        if segment_count == 0 and payload_bytes != 0:
            _fail("Payload exists without segments")
        self.header = header
        return header

    def parse_directory(self) -> _Directory:
        header = self.parse_header()
        if len(self.directory):
            return self.directory
        page_count = _uint(header["page_count"])
        if page_count == 0:
            return self.directory
        position = _uint(header["directory_offset"])
        directory_end = position + _uint(header["directory_bytes"])
        manifest_position = _uint(header["manifest_offset"])
        first_expected = 0
        for page in range(page_count):
            line, position = self.archive.read_line(
                position, _DIRECTORY_RECORD_BYTES, directory_end,
            )
            value = _parse_json_line(line, _DIRECTORY_RECORD_BYTES)
            if not isinstance(value, dict) or set(value) != DIRECTORY_KEYS:
                _fail("Invalid directory record schema")
            if _uint(value["page"]) != page:
                _fail("Directory page numbering is not consecutive")
            records = _uint(value["records"], maximum=self.limits["page_records"])
            first = _uint(value["first_record"])
            last = _uint(value["last_record"])
            if records == 0 or first != first_expected or last < first:
                _fail("Invalid page record bounds")
            if last - first + 1 != records or last >= _uint(header["record_count"]):
                _fail("Page global record numbering is inconsistent")
            offset = _uint(value["offset"])
            size = _uint(value["bytes"], maximum=self.limits["page_bytes"])
            if offset != manifest_position or size == 0:
                _fail("Manifest pages are not contiguous")
            self.directory.add(value)
            manifest_position = _add(manifest_position, size)
            first_expected = _add(last, 1)
        if position != directory_end:
            _fail("Directory byte count mismatch")
        if manifest_position != _uint(header["payload_offset"]):
            _fail("Manifest byte count mismatch")
        if first_expected != _uint(header["record_count"]):
            _fail("Directory does not cover all records")
        return self.directory

    def read_page(self, page: int) -> tuple[list[object], list[bytes]]:
        header = self.parse_header()
        directory = self.parse_directory()
        if page < 0 or page >= len(directory):
            _fail("Page index out of range")
        offset = directory.offsets[page]
        size = directory.bytes[page]
        raw = self.archive.read_at(offset, size)
        if hashlib.sha256(raw).digest() != directory.hashes[page]:
            _fail("Manifest page SHA-256 mismatch")
        lines = raw.splitlines(keepends=True)
        if len(lines) != directory.records[page] or b"".join(lines) != raw:
            _fail("Physical page record count mismatch")
        values: list[object] = []
        for line in lines:
            if len(line) > self.limits["record_bytes"]:
                _fail("Manifest record exceeds page limit")
            values.append(_parse_json_line(line, self.limits["record_bytes"]))
        return values, lines

    def validate_structure(self) -> _Index:
        if self.index is not None:
            return self.index
        header = self.parse_header()
        self.parse_directory()
        index = _Index()
        manifest_digest = hashlib.sha256()
        global_index = 0
        for page in range(len(self.directory)):
            values, lines = self.read_page(page)
            for line in lines:
                manifest_digest.update(line)
            if self.directory.first[page] != global_index:
                _fail("Page first_record mismatch")
            for value in values:
                index.add(value, global_index, self.limits)
                global_index += 1
            if self.directory.last[page] != global_index - 1:
                _fail("Page last_record mismatch")
        if global_index != _uint(header["record_count"]):
            _fail("Manifest record count mismatch")
        self.manifest_sha256 = manifest_digest.hexdigest()
        if index.segment_count != _uint(header["segment_count"]):
            _fail("Segment count mismatch")
        if index.logical_count != _uint(header["file_count"]):
            _fail("File count mismatch")
        index.build_id_order()
        index.resolve_references(header)
        estimated = index.estimated_bytes()
        if estimated > ENVIRONMENT_LIMITS["index_memory_bytes"]:
            _fail("Structural index exceeds its memory budget")
        self.index = index
        return index

    def segment_view(self, segment: int) -> dict[str, object]:
        index = self.index
        assert index is not None
        return {
            "id": index.segment_ids[segment],
            "offset": index.segment_offsets[segment],
            "stored_bytes": index.segment_stored[segment],
            "encoded_bytes": index.segment_encoded[segment],
            "compressed_bytes": index.segment_compressed[segment],
            "method": _CODE_METHODS[index.segment_methods[segment]],
            "size": index.segment_sizes[segment],
            "sha256": index.segment_hashes[segment].hex(),
        }


def _cold2_metadata_json(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


class _Cold2Directory:
    """Legacy directory view over verified COLD/2 source leaf pages."""

    def __init__(self, reader: object) -> None:
        self._reader = reader
        self._refs = []
        self._entries: list[dict[str, object]] = []
        first_record = 0
        for page, ref in enumerate(self._leaf_refs(reader, reader.root["source_index"])):
            value = reader._page(ref, "sources")
            records = len(value["entries"])
            self._refs.append(ref)
            self._entries.append({
                "page": page, "offset": int(ref["offset"]),
                "bytes": int(ref["length"]), "records": records,
                "first_record": first_record,
                "last_record": first_record + records - 1,
                "sha256": ref["sha256"],
                "first": ref["first"], "last": ref["last"],
            })
            first_record += records

    @staticmethod
    def _leaf_refs(reader: object, ref: object):
        if ref is None:
            return
        stack = [ref]
        while stack:
            current = stack.pop()
            page = reader._page(current, "sources")
            if page["type"] == "leaf":
                yield current
            else:
                stack.extend(reversed(page["children"]))

    def __len__(self) -> int:
        return len(self._entries)

    def entry(self, page: int) -> dict[str, object]:
        if type(page) is not int or not 0 <= page < len(self._entries):
            _fail("Page index out of range")
        return dict(self._entries[page])


class _Cold2Index:
    """Resident compatibility view for legacy non-structural navigation only."""

    def __init__(self, reader: object) -> None:
        self.logical_global = array("Q")
        self.logical_ids = array("Q")
        self.logical_kinds = array("B")
        self.logical_paths: list[str] = []
        self.logical_path_ids: list[str] = []
        self.logical_sizes = array("Q")
        self.logical_hashes: list[bytes] = []
        self.logical_targets = array("Q")
        self.logical_seg_starts = array("Q", [0])
        self.logical_segments = array("Q")
        self.segment_count = int(reader.root["segment_count"])
        for logical, (path, desc) in enumerate(reader.files(), start=1):
            _normalized, identity = _path_id(path)
            self.logical_global.append(logical)
            self.logical_ids.append(logical)
            self.logical_kinds.append(2)
            self.logical_paths.append(path)
            self.logical_path_ids.append(identity)
            self.logical_sizes.append(int(desc["size"]))
            self.logical_hashes.append(bytes.fromhex(desc["sha256"]))
            self.logical_targets.append(0)
            self.logical_seg_starts.append(0)

    @property
    def logical_count(self) -> int:
        return len(self.logical_ids)


class _Cold2DecoderAdapter:
    """Adapt legacy metadata navigation without changing COLD/1 parsing.

    Structural L4 queries do not use this resident catalog; they use the lazy
    COLD/2 APIs below. This adapter preserves existing lexical commands while
    their streaming migration remains assigned to LARGE-D/E.
    """

    def __init__(self, stream: BinaryIO) -> None:
        from . import cold_codec_v2
        self.reader = cold_codec_v2.Reader(stream)
        self.archive = types.SimpleNamespace(size=self.reader.size)
        self.header: dict[str, object] | None = None
        self.limits = {
            "verify_bytes": UINT64_MAX, "extract_bytes": UINT64_MAX,
            "file_bytes": UINT64_MAX, "segments_per_extract": UINT64_MAX,
        }
        self.directory = _Cold2Directory(self.reader)
        self.index: _Cold2Index | None = None
        self.manifest_sha256 = hashlib.sha256(
            _cold2_metadata_json(self.reader.root),
        ).hexdigest()

    def parse_header(self) -> dict[str, object]:
        self.header = self.reader.root
        return self.header

    def parse_directory(self) -> _Cold2Directory:
        return self.directory

    def validate_structure(self) -> _Cold2Index:
        if self.index is None:
            self.index = _Cold2Index(self.reader)
        return self.index

    def read_page(self, page: int) -> tuple[list[object], list[bytes]]:
        entry = self.directory.entry(page)
        ref = self.directory._refs[page]
        value = self.reader._page(ref, "sources")
        records = [dict(item) for item in value["entries"]]
        lines = [_cold2_metadata_json(item) + b"\n" for item in records]
        return records, lines

    def navigation_archive_id(self) -> str:
        cached = getattr(self, "_navigation_archive_id", None)
        if cached is None:
            digest = hashlib.sha256(b"DUMP-COLD-NAVIGATION-COLD2\x00")
            digest.update(_cold2_metadata_json(self.reader.root))
            cached = digest.hexdigest()
            setattr(self, "_navigation_archive_id", cached)
        return str(cached)


def _read_b85_lines(decoder: _Decoder, segment: int, first_line: int, last_line: int) -> bytes:
    """Read an inclusive line range for XZ random-access inspection."""
    index = decoder.index
    assert index is not None
    encoded = index.segment_encoded[segment]
    line_count = (encoded + 1023) // 1024
    if first_line < 0 or last_line < first_line or last_line >= line_count:
        _fail("Base85 line range outside segment")
    position = index.segment_offsets[segment] + first_line * 1024 + first_line
    segment_end = index.segment_offsets[segment] + index.segment_stored[segment]
    output = bytearray()
    for line_number in range(first_line, last_line + 1):
        expected = min(1024, encoded - line_number * 1024)
        line, position = decoder.archive.read_line(position, 1025, segment_end)
        chars = line[:-1]
        if len(chars) != expected or any(char not in _B85_ALPHABET for char in chars):
            _fail("Invalid Base85 wrapping or alphabet")
        output.extend(chars)
    return bytes(output)


def _b85_random_read(decoder: _Decoder, segment: int, offset: int, size: int) -> bytes:
    index = decoder.index
    assert index is not None
    compressed_bytes = index.segment_compressed[segment]
    encoded_bytes = index.segment_encoded[segment]
    if offset < 0 or size < 0 or offset + size > compressed_bytes:
        _fail("XZ read outside compressed stream")
    if size == 0:
        return b""
    first_quantum = offset // 4
    end_quantum = (offset + size + 3) // 4
    char_start = first_quantum * 5
    char_end = min(encoded_bytes, end_quantum * 5)
    first_line = char_start // 1024
    last_line = (char_end - 1) // 1024
    chars = _read_b85_lines(decoder, segment, first_line, last_line)
    decoded = bytearray()
    line_char_start = first_line * 1024
    for quantum in range(first_quantum, end_quantum):
        start = quantum * 5 - line_char_start
        end = min(start + 5, len(chars))
        raw = chars[start:end]
        if not raw:
            _fail("Truncated Base85 quantum")
        try:
            plain = base64.b85decode(raw)
        except ValueError as exc:
            raise ColdArchiveError("Invalid Base85 quantum") from exc
        if base64.b85encode(plain) != raw:
            _fail("Non-canonical Base85 quantum")
        decoded.extend(plain)
    relative = offset - first_quantum * 4
    result = bytes(decoded[relative:relative + size])
    if len(result) != size:
        _fail("Truncated random-access Base85 read")
    return result


def _xz_varint(data: bytes, position: int, limit: int) -> tuple[int, int]:
    start = position
    value = 0
    for index in range(9):
        if position >= limit:
            _fail("Truncated XZ variable integer")
        byte = data[position]
        position += 1
        if index == 8 and byte > 0x7F:
            _fail("XZ variable integer overflow")
        value |= (byte & 0x7F) << (7 * index)
        if byte < 0x80:
            encoded = bytearray()
            remaining = value
            while remaining >= 0x80:
                encoded.append((remaining & 0x7F) | 0x80)
                remaining >>= 7
            encoded.append(remaining)
            if bytes(encoded) != data[start:position] or value > UINT64_MAX:
                _fail("Non-canonical or overflowing XZ variable integer")
            return value, position
    _fail("Overlong XZ variable integer")


def _inspect_xz(decoder: _Decoder, segment: int) -> None:
    """Require one LZMA2 block, CRC64, bounded dictionary and no stream padding."""
    index = decoder.index
    assert index is not None
    compressed_size = index.segment_compressed[segment]
    if compressed_size < 12 + 4 + 12 + 12:
        _fail("XZ stream too short")
    prefix = _b85_random_read(decoder, segment, 0, min(compressed_size, _XZ_HEADER_READ))
    if len(prefix) < 32 or prefix[:6] != b"\xfd7zXZ\x00":
        _fail("Invalid XZ stream header")
    flags = prefix[6:8]
    if flags[0] != 0 or (flags[1] & 0xF0) or (flags[1] & 0x0F) != 4:
        _fail("XZ profile requires CRC64 and reserved-zero stream flags")
    if struct.unpack_from("<I", prefix, 8)[0] != zlib.crc32(flags):
        _fail("XZ stream header CRC mismatch")
    block_header_size = (prefix[12] + 1) * 4
    block_end = 12 + block_header_size
    if block_header_size < 12 or block_end > len(prefix):
        _fail("XZ block header is truncated or invalid")
    block_flags = prefix[13]
    if block_flags & 0x3C or block_flags & 0x03:
        _fail("XZ profile requires exactly one filter")
    position = 14
    declared_compressed: int | None = None
    declared_uncompressed: int | None = None
    if block_flags & 0x40:
        declared_compressed, position = _xz_varint(prefix, position, block_end - 4)
    if block_flags & 0x80:
        declared_uncompressed, position = _xz_varint(prefix, position, block_end - 4)
    filter_id, position = _xz_varint(prefix, position, block_end - 4)
    properties_size, position = _xz_varint(prefix, position, block_end - 4)
    if filter_id != 0x21 or properties_size != 1 or position >= block_end - 4:
        _fail("XZ profile requires one LZMA2 filter with one property byte")
    prop = prefix[position]
    position += 1
    if prop & 0xC0 or prop > 40:
        _fail("Invalid LZMA2 dictionary property")
    dictionary = 0xFFFFFFFF if prop == 40 else (2 | (prop & 1)) << (prop // 2 + 11)
    if dictionary > decoder.limits["lzma2_dictionary_bytes"]:
        _fail("LZMA2 dictionary exceeds declared limit")
    crc_position = block_end - 4
    if any(prefix[position:crc_position]):
        _fail("Nonzero XZ block header padding")
    if struct.unpack_from("<I", prefix, crc_position)[0] != zlib.crc32(prefix[12:crc_position]):
        _fail("XZ block header CRC mismatch")

    footer_offset = compressed_size - 12
    footer = _b85_random_read(decoder, segment, footer_offset, 12)
    if footer[10:12] != b"YZ":
        _fail("XZ stream padding or missing footer is not allowed")
    if footer[8:10] != flags:
        _fail("XZ footer flags mismatch")
    if struct.unpack_from("<I", footer, 0)[0] != zlib.crc32(footer[4:10]):
        _fail("XZ footer CRC mismatch")
    index_size = (struct.unpack_from("<I", footer, 4)[0] + 1) * 4
    index_offset = footer_offset - index_size
    if index_offset < block_end:
        _fail("Invalid XZ index offset")
    xz_index = _b85_random_read(decoder, segment, index_offset, index_size)
    if len(xz_index) < 8 or xz_index[0] != 0:
        _fail("Invalid XZ index header")
    if struct.unpack_from("<I", xz_index, len(xz_index) - 4)[0] != zlib.crc32(xz_index[:-4]):
        _fail("XZ index CRC mismatch")
    position = 1
    records, position = _xz_varint(xz_index, position, len(xz_index) - 4)
    if records != 1:
        _fail("XZ profile requires exactly one block")
    unpadded, position = _xz_varint(xz_index, position, len(xz_index) - 4)
    uncompressed, position = _xz_varint(xz_index, position, len(xz_index) - 4)
    if uncompressed != index.segment_sizes[segment]:
        _fail("XZ index uncompressed size mismatch")
    if declared_uncompressed is not None and declared_uncompressed != uncompressed:
        _fail("XZ block and index uncompressed sizes differ")
    # CRC64 contributes eight bytes. Unpadded size starts at the block header
    # and excludes block padding. The physical order is header, compressed data,
    # zero to three padding bytes, check, then the index.
    if unpadded < block_header_size + 8:
        _fail("Invalid XZ unpadded block size")
    unpadded_end = 12 + unpadded
    block_padding = index_offset - unpadded_end
    if not 0 <= block_padding <= 3:
        _fail("XZ block padding or index offset is invalid")
    padding_offset = unpadded_end - 8
    if block_padding and any(_b85_random_read(decoder, segment, padding_offset, block_padding)):
        _fail("Nonzero XZ block padding")
    derived_compressed = unpadded - block_header_size - 8
    if declared_compressed is not None and declared_compressed != derived_compressed:
        _fail("XZ block and index compressed sizes differ")
    if any(xz_index[position:-4]):
        _fail("Nonzero XZ index padding")


def _iter_b85_decoded(decoder: _Decoder, segment: int) -> Iterator[bytes]:
    index = decoder.index
    assert index is not None
    encoded_expected = index.segment_encoded[segment]
    stored_expected = index.segment_stored[segment]
    position = index.segment_offsets[segment]
    segment_end = position + stored_expected
    line_count = (encoded_expected + 1023) // 1024
    quantum = bytearray()
    output = bytearray()
    encoded_total = 0
    for line_number in range(line_count):
        expected = min(1024, encoded_expected - line_number * 1024)
        line, position = decoder.archive.read_line(position, 1025, segment_end)
        chars = line[:-1]
        if len(chars) != expected or any(char not in _B85_ALPHABET for char in chars):
            _fail("Invalid Base85 alphabet or wrapping")
        encoded_total += len(chars)
        for char in chars:
            quantum.append(char)
            if len(quantum) == 5:
                raw = bytes(quantum)
                try:
                    plain = base64.b85decode(raw)
                except ValueError as exc:
                    raise ColdArchiveError("Invalid Base85 quantum") from exc
                if base64.b85encode(plain) != raw:
                    _fail("Non-canonical Base85 quantum")
                output.extend(plain)
                quantum.clear()
                if len(output) >= _B85_READ_CHUNK:
                    yield bytes(output)
                    output.clear()
    if position != segment_end or encoded_total != encoded_expected:
        _fail("Base85 physical byte count mismatch")
    if quantum:
        if len(quantum) == 1:
            _fail("Invalid Base85 final quantum")
        raw = bytes(quantum)
        try:
            plain = base64.b85decode(raw)
        except ValueError as exc:
            raise ColdArchiveError("Invalid final Base85 quantum") from exc
        if base64.b85encode(plain) != raw:
            _fail("Non-canonical final Base85 quantum")
        output.extend(plain)
    if output:
        yield bytes(output)


def _decode_segment(
    decoder: _Decoder,
    segment: int,
    consume: Callable[[bytes], None],
) -> int:
    index = decoder.index
    assert index is not None
    expected_size = index.segment_sizes[segment]
    expected_compressed = index.segment_compressed[segment]
    expected_hash = index.segment_hashes[segment]
    method = _CODE_METHODS[index.segment_methods[segment]]
    if method == "xz":
        _inspect_xz(decoder, segment)

    if method == "zlib":
        decompressor: object = zlib.decompressobj()
    elif method == "bzip2":
        decompressor = bz2.BZ2Decompressor()
    elif method == "xz":
        # The mandatory pre-inspection has already restricted the stream to one
        # LZMA2 filter. CPython accepts filter specifications only for FORMAT_RAW.
        decompressor = lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ,
            memlimit=ENVIRONMENT_LIMITS["decompressor_memory_bytes"],
        )
    else:
        decompressor = None

    digest = hashlib.sha256()
    output_total = 0
    compressed_total = 0

    def emit(data: bytes) -> None:
        nonlocal output_total
        if not data:
            return
        output_total += len(data)
        if output_total > expected_size:
            _fail("Segment exceeds declared uncompressed size")
        digest.update(data)
        consume(data)

    def feed(data: bytes) -> None:
        nonlocal compressed_total
        compressed_total += len(data)
        if compressed_total > expected_compressed:
            _fail("Segment exceeds declared compressed size")
        if decompressor is None:
            emit(data)
            return
        if getattr(decompressor, "eof", False):
            _fail("Trailing or concatenated compressed stream")
        pending = data
        while pending:
            remaining = expected_size - output_total + 1
            try:
                produced = decompressor.decompress(pending, max_length=remaining)  # type: ignore[attr-defined]
            except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError) as exc:
                raise ColdArchiveError(f"Invalid {method} stream") from exc
            emit(produced)
            if getattr(decompressor, "unused_data", b""):
                _fail("Trailing or concatenated compressed stream")
            pending = getattr(decompressor, "unconsumed_tail", b"")
            if pending and not produced:
                _fail("Compressed stream made no bounded progress")

    for chunk in _iter_b85_decoded(decoder, segment):
        feed(chunk)
    if compressed_total != expected_compressed:
        _fail("Compressed byte count mismatch")
    if decompressor is not None:
        if not getattr(decompressor, "eof", False):
            _fail("Truncated compressed stream")
        if getattr(decompressor, "unused_data", b"") or getattr(decompressor, "unconsumed_tail", b""):
            _fail("Unprocessed compressed data")
        if method == "zlib":
            try:
                tail = decompressor.flush()  # type: ignore[attr-defined]
            except zlib.error as exc:
                raise ColdArchiveError("Invalid zlib finalization") from exc
            if len(tail) > expected_size - output_total:
                _fail("zlib final output exceeds segment limit")
            emit(tail)
    if output_total != expected_size:
        _fail("Uncompressed segment size mismatch")
    if digest.digest() != expected_hash:
        _fail("Segment SHA-256 mismatch")
    return output_total


def _logical_view(decoder: _Decoder, logical: int) -> dict[str, object]:
    index = decoder.index
    assert index is not None
    kind = "file" if index.logical_kinds[logical] == 2 else "ref"
    result: dict[str, object] = {
        "global_record": index.logical_global[logical],
        "id": index.logical_ids[logical],
        "type": kind,
        "path": index.logical_paths[logical],
        "path_id": index.logical_path_ids[logical],
        "size": index.logical_sizes[logical],
        "sha256": index.logical_hashes[logical].hex(),
    }
    if kind == "ref":
        target = index.logical_targets[logical] - 1
        result["target"] = index.logical_ids[target]
    else:
        start = index.logical_seg_starts[logical]
        end = index.logical_seg_starts[logical + 1]
        result["segments"] = [index.segment_ids[item] for item in index.logical_segments[start:end]]
    return result


def _find_logical(decoder: _Decoder, path: str) -> int:
    index = decoder.validate_structure()
    _path, identity = _path_id(path)
    for logical, candidate in enumerate(index.logical_path_ids):
        if candidate == identity:
            return logical
    _fail("Logical path not found")


def _extract_with_report(decoder: _Decoder, path: str) -> tuple[bytes, dict[str, object]]:
    decoder.validate_structure()
    logical = _find_logical(decoder, path)
    return _extract_logical_with_report(decoder, logical)


def _extract_logical_with_report(decoder: _Decoder, requested: int) -> tuple[bytes, dict[str, object]]:
    """Extract one indexed logical path without repeating a linear path lookup."""
    if isinstance(decoder, _Cold2DecoderAdapter):
        index = decoder.validate_structure()
        path = index.logical_paths[requested]
        desc = decoder.reader.file(path)
        output = bytearray()
        segments = 0
        for chunk in decoder.reader.iter_file(path):
            output.extend(chunk)
            segments += 1
        data = bytes(output)
        if len(data) != desc["size"] or hashlib.sha256(data).hexdigest() != desc["sha256"]:
            _fail("COLD/2 logical file size or SHA-256 mismatch")
        return data, {
            "path": path, "id": int(index.logical_ids[requested]), "target_id": None,
            "size": len(data), "sha256": desc["sha256"],
            "segments_decoded": segments, "bytes_decoded": len(data),
            "verification_scope": "SELECTIVE", "structural_scope": "FULL",
            "payload_scope": "SELECTIVE", "authenticity": "UNVERIFIED",
            "source_fidelity": "UNVERIFIED",
        }
    index = decoder.index
    assert index is not None
    logical = requested
    if index.logical_kinds[logical] == 3:
        logical = index.logical_targets[logical] - 1
    size = index.logical_sizes[logical]
    if size > min(decoder.limits["extract_bytes"], decoder.limits["file_bytes"]):
        _fail("Extraction exceeds byte limit")
    start = index.logical_seg_starts[logical]
    end = index.logical_seg_starts[logical + 1]
    segment_indexes = list(index.logical_segments[start:end])
    if len(segment_indexes) > decoder.limits["segments_per_extract"]:
        _fail("Extraction exceeds segment count limit")
    output = bytearray()
    digest = hashlib.sha256()

    def consume(data: bytes) -> None:
        output.extend(data)
        digest.update(data)

    decoded_bytes = 0
    for segment in segment_indexes:
        decoded_bytes = _add(decoded_bytes, _decode_segment(decoder, segment, consume))
    if len(output) != size or digest.digest() != index.logical_hashes[logical]:
        _fail("Logical file size or SHA-256 mismatch")
    report: dict[str, object] = {
        "path": index.logical_paths[requested],
        "id": index.logical_ids[requested],
        "target_id": index.logical_ids[logical] if requested != logical else None,
        "size": size,
        "sha256": digest.hexdigest(),
        "segments_decoded": len(segment_indexes),
        "bytes_decoded": decoded_bytes,
        "verification_scope": "SELECTIVE",
        "structural_scope": "FULL",
        "payload_scope": "SELECTIVE",
        "authenticity": "UNVERIFIED",
        "source_fidelity": "UNVERIFIED",
    }
    return bytes(output), report


def _compress(method: str, data: bytes | memoryview) -> bytes:
    if method == "literal":
        return bytes(data)
    if method == "zlib":
        return zlib.compress(data, 9)
    if method == "bzip2":
        return bz2.compress(data, 9)
    if method == "xz":
        return lzma.compress(
            data,
            format=lzma.FORMAT_XZ,
            check=lzma.CHECK_CRC64,
            filters=[{"id": lzma.FILTER_LZMA2, "preset": 9}],
        )
    _fail("Unknown compression method")


def _encoded_length(compressed_size: int) -> int:
    full, remainder = divmod(compressed_size, 4)
    return full * 5 + (remainder + 1 if remainder else 0)


def _write_b85_wrapped(stream: BinaryIO, compressed: bytes | memoryview) -> tuple[int, int]:
    encoded_total = 0
    stored_total = 0
    view = memoryview(compressed)
    for start in range(0, len(view), 4096):
        encoded = base64.b85encode(view[start:start + 4096])
        for line_start in range(0, len(encoded), 1024):
            line = encoded[line_start:line_start + 1024]
            stream.write(line)
            stream.write(b"\n")
            encoded_total += len(line)
            stored_total += len(line) + 1
    return encoded_total, stored_total


def _paginate(records: list[dict[str, object]], limits: Mapping[str, int]) -> list[bytes]:
    pages: list[bytes] = []
    current = bytearray()
    count = 0
    for record in records:
        line = _canonical_json(record) + b"\n"
        if len(line) > limits["record_bytes"] or len(line) > limits["page_bytes"]:
            _fail("Manifest record exceeds approved limits")
        if current and (count >= limits["page_records"] or len(current) + len(line) > limits["page_bytes"]):
            pages.append(bytes(current))
            current.clear()
            count = 0
        current.extend(line)
        count += 1
    if current:
        pages.append(bytes(current))
    return pages


def _layout_archive(
    records: list[dict[str, object]],
    instructions: bytes,
    limits: Mapping[str, int],
    decoder_min: str = DEFAULT_ARCHIVE_DECODER_MIN,
) -> tuple[dict[str, object], bytes, bytes, list[bytes], int]:
    """Resolve decimal-offset fixed point and return header, directory and pages."""
    segment_records = [record for record in records if record.get("type") == "segment"]
    file_count = sum(record.get("type") in ("file", "ref") for record in records)
    segment_count = len(segment_records)
    payload_bytes = sum(int(record["stored_bytes"]) for record in segment_records)
    header_bytes = len(MAGIC) + 2
    directory_bytes = 0
    manifest_offset = header_bytes + len(instructions)
    payload_offset = manifest_offset

    for _iteration in range(100):
        position = payload_offset
        for record in segment_records:
            record["offset"] = position
            position = _add(position, int(record["stored_bytes"]))
        pages = _paginate(records, limits)
        manifest_bytes = sum(len(page) for page in pages)
        if manifest_bytes > limits["manifest_bytes"]:
            _fail("Manifest exceeds approved limit")

        directory = bytearray()
        page_offset = manifest_offset
        first_record = 0
        for page_number, page in enumerate(pages):
            count = page.count(b"\n")
            entry = {
                "page": page_number,
                "offset": page_offset,
                "bytes": len(page),
                "records": count,
                "first_record": first_record,
                "last_record": first_record + count - 1,
                "sha256": hashlib.sha256(page).hexdigest(),
            }
            directory.extend(_canonical_json(entry) + b"\n")
            page_offset += len(page)
            first_record += count
        new_directory_bytes = len(directory)
        if new_directory_bytes > limits["directory_bytes"]:
            _fail("Directory exceeds approved limit")
        new_manifest_offset = header_bytes + len(instructions) + new_directory_bytes
        new_payload_offset = new_manifest_offset + manifest_bytes
        end_offset = new_payload_offset + payload_bytes
        header: dict[str, object] = {
            "format": FORMAT,
            "decoder_min": decoder_min,
            "header_bytes": header_bytes,
            "instructions_offset": header_bytes,
            "instructions_bytes": len(instructions),
            "directory_offset": header_bytes + len(instructions),
            "directory_bytes": new_directory_bytes,
            "manifest_offset": new_manifest_offset,
            "manifest_bytes": manifest_bytes,
            "payload_offset": new_payload_offset,
            "payload_bytes": payload_bytes,
            "page_count": len(pages),
            "record_count": len(records),
            "file_count": file_count,
            "segment_count": segment_count,
            "limits": dict(limits),
            "end_offset": end_offset,
        }
        new_header_bytes = len(MAGIC) + len(_canonical_json(header)) + 1
        if new_header_bytes > limits["header_bytes"]:
            _fail("Header exceeds approved limit")
        new_state = (new_header_bytes, new_directory_bytes, new_manifest_offset, new_payload_offset)
        old_state = (header_bytes, directory_bytes, manifest_offset, payload_offset)
        if new_state == old_state:
            if end_offset + len(END_MARKER) > limits["archive_bytes"]:
                _fail("Archive exceeds approved limit")
            return header, MAGIC + _canonical_json(header) + b"\n", bytes(directory), pages, payload_offset
        header_bytes, directory_bytes, manifest_offset, payload_offset = new_state
    _fail("Archive layout fixed point did not converge")


def write_cold(
    files: Mapping[str, object],
    stream: BinaryIO,
    *,
    method: str = "zlib",
    instructions: bytes = _DEFAULT_INSTRUCTIONS,
    limits: Mapping[str, int] | None = None,
    decoder_min: str = DEFAULT_ARCHIVE_DECODER_MIN,
    observer=None,
) -> dict[str, object]:
    """Write deterministic COLD/1 from bytes or bounded-memory payload sources."""
    if observer is not None:
        observer.checkpoint()
        observer.phase_started("archive_serialization", unit_name="bytes")
    if method not in METHODS:
        _fail("Unknown compression method")
    if not isinstance(decoder_min, str) or not _VERSION_RE.fullmatch(decoder_min):
        raise ValueError("Invalid minimum decoder version")
    _version_tuple(decoder_min)
    selected_limits = _validate_limits(dict(limits) if limits is not None else DECODER_LIMITS)
    if not isinstance(instructions, bytes):
        raise TypeError("instructions must be bytes")
    if len(instructions) > selected_limits["instructions_bytes"]:
        _fail("Instructions exceed limit")
    try:
        instructions.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        _fail("Instructions are not strict UTF-8")
    if len(files) > selected_limits["file_count"]:
        _fail("Too many logical files")

    normalized: list[tuple[str, Payload]] = []
    identities: set[str] = set()
    for file_index, (raw_path, value) in enumerate(files.items(), 1):
        if observer is not None:
            observer.checkpoint()
            if file_index % 256 == 0:
                observer.emit(
                    "PHASE_PROGRESS", "archive_serialization",
                    unit_name="files", current_item=str(raw_path),
                )
        path, identity = _path_id(raw_path)
        if identity in identities:
            _fail("Unicode path identity collision")
        identities.add(identity)
        payload = as_payload(value)
        if payload.size > selected_limits["file_bytes"]:
            _fail("File exceeds approved limit")
        if not _SHA256_RE.fullmatch(payload.sha256):
            _fail("Invalid payload SHA-256")
        normalized.append((path, payload))
    normalized.sort(key=lambda item: item[0])

    records: list[dict[str, object]] = []
    sources: list[tuple[Payload, int]] = []
    logical_sizes: list[int] = []
    dedup: dict[tuple[int, str], list[tuple[int, Payload]]] = {}
    next_id = 1
    planned_bytes = 0
    for file_index, (path, payload) in enumerate(normalized, 1):
        if observer is not None:
            observer.checkpoint()
        size = payload.size
        sha = payload.sha256
        key = (size, sha)
        target_id: int | None = None
        for prior_id, prior_payload in dedup.get(key, []):
            if payloads_equal(prior_payload, payload):
                target_id = prior_id
                break
        if target_id is not None:
            records.append({
                "type": "ref", "id": next_id, "path": path, "target": target_id,
                "size": size, "sha256": sha,
            })
            next_id += 1
            logical_sizes.append(size)
            continue

        planned_bytes += size
        file_id = next_id
        next_id += 1
        dedup.setdefault(key, []).append((file_id, payload))
        chunk_count = (size + selected_limits["segment_bytes"] - 1) // selected_limits["segment_bytes"]
        if chunk_count > selected_limits["segments_per_file"]:
            _fail("File exceeds segments-per-file limit")
        segment_ids = list(range(next_id, next_id + chunk_count))
        next_id += chunk_count
        records.append({
            "type": "file", "id": file_id, "path": path, "size": size,
            "sha256": sha, "segments": segment_ids,
        })
        logical_sizes.append(size)
        planned_digest = hashlib.sha256()
        planned_size = 0
        for chunk_index, segment_id in enumerate(segment_ids):
            if observer is not None:
                observer.checkpoint()
            chunk = payload.read_segment(chunk_index, selected_limits["segment_bytes"])
            expected = min(selected_limits["segment_bytes"], size - chunk_index * selected_limits["segment_bytes"])
            if len(chunk) != expected:
                _fail("Payload changed while being read")
            planned_digest.update(chunk)
            planned_size += len(chunk)
            compressed = _compress(method, chunk)
            encoded = _encoded_length(len(compressed))
            if encoded == 0 or encoded % 5 == 1:
                _fail("Invalid encoded segment length")
            stored = encoded + (encoded + 1023) // 1024
            records.append({
                "type": "segment", "id": segment_id, "offset": 0,
                "stored_bytes": stored, "encoded_bytes": encoded,
                "compressed_bytes": len(compressed), "method": method,
                "size": len(chunk), "sha256": hashlib.sha256(chunk).hexdigest(),
            })
            sources.append((payload, chunk_index))
        if planned_size != size or planned_digest.hexdigest() != payload.sha256:
            _fail("Payload identity changed while being read")

    if observer is not None:
        observer.set_metric("archive_planned_bytes", planned_bytes)
        observer.emit(
            "PHASE_PROGRESS", "archive_serialization",
            completed_units=0, total_units=planned_bytes, unit_name="bytes",
        )
    if len(records) > selected_limits["record_count"]:
        _fail("Too many manifest records")
    if sum(logical_sizes) > selected_limits["verify_bytes"]:
        _fail("Logical verification total exceeds approved limit")
    header, header_region, directory, pages, payload_offset = _layout_archive(
        records, instructions, selected_limits, decoder_min,
    )
    stream.write(header_region)
    stream.write(instructions)
    stream.write(directory)
    for page in pages:
        stream.write(page)
    segment_records = [record for record in records if record.get("type") == "segment"]
    processed_bytes = 0
    compressed_total = 0
    compressed_segments = 0
    for record, (payload, chunk_index) in zip(segment_records, sources):
        if observer is not None:
            observer.checkpoint()
        chunk = payload.read_segment(chunk_index, selected_limits["segment_bytes"])
        if len(chunk) != record["size"] or hashlib.sha256(chunk).hexdigest() != record["sha256"]:
            _fail("Payload changed between archive planning and writing")
        compressed = _compress(method, chunk)
        if len(compressed) != record["compressed_bytes"]:
            _fail("Non-deterministic compressor output length")
        encoded, stored = _write_b85_wrapped(stream, compressed)
        if encoded != record["encoded_bytes"] or stored != record["stored_bytes"]:
            _fail("Non-deterministic Base85 output length")
        processed_bytes += int(record["size"])
        compressed_total += len(compressed)
        compressed_segments += 1
        if observer is not None:
            observer.progress(
                "archive_serialization", processed_bytes, planned_bytes,
                "bytes", f"segment {record['id']}",
            )
    stream.write(END_MARKER)
    if observer is not None:
        observer.set_metric("compressed_segment_count", compressed_segments)
        observer.set_metric("compressed_bytes", compressed_total)
        observer.phase_completed(
            "archive_serialization", processed_bytes, planned_bytes, "bytes",
        )
    return {
        "format": FORMAT,
        "decoder": DECODER_VERSION,
        "archive_bytes": int(header["end_offset"]) + len(END_MARKER),
        "payload_offset": payload_offset,
        "records": len(records),
        "files": len(normalized),
        "segments": len(segment_records),
        "pages": len(pages),
        "method": method,
        "unicode_profile": UNICODE_PROFILE,
    }


def encode_cold(
    files: Mapping[str, object],
    *,
    method: str = "zlib",
    instructions: bytes = _DEFAULT_INSTRUCTIONS,
    limits: Mapping[str, int] | None = None,
    decoder_min: str = DEFAULT_ARCHIVE_DECODER_MIN,
) -> bytes:
    output = io.BytesIO()
    write_cold(
        files, output, method=method, instructions=instructions,
        limits=limits, decoder_min=decoder_min,
    )
    return output.getvalue()


def _is_cold2(stream: BinaryIO) -> bool:
    """Version detection is non-destructive; COLD/1 validation is unchanged."""
    position = stream.tell()
    try:
        stream.seek(0)
        return stream.read(len(b"DUMP-COLD/2\n")) == b"DUMP-COLD/2\n"
    finally:
        stream.seek(position)


class StreamReader:
    """Selective file catalog and bounded-chunk extraction for COLD/1 and COLD/2."""

    def __init__(self, stream: BinaryIO) -> None:
        self._reader = None
        self._decoder = None
        if _is_cold2(stream):
            from . import cold_codec_v2
            self._reader = cold_codec_v2.Reader(stream)
        else:
            self._decoder = _Decoder(stream)
            self._decoder.validate_structure()

    def files(self) -> Iterator[tuple[str, int, str]]:
        """Yield logical path, size and SHA-256 without reading source payloads."""
        if self._reader is not None:
            for path, desc in self._reader.files():
                yield path, int(desc["size"]), str(desc["sha256"])
            return
        index = self._decoder.index
        assert index is not None
        for logical in range(index.logical_count):
            yield (
                index.logical_paths[logical], int(index.logical_sizes[logical]),
                index.logical_hashes[logical].hex(),
            )

    def iter_file(self, path: str) -> Iterator[bytes]:
        """Yield one verified logical file in chunks bounded by one segment."""
        if self._reader is not None:
            yield from self._reader.iter_file(path)
            return
        decoder = self._decoder
        assert decoder is not None
        index = decoder.index
        assert index is not None
        requested = _find_logical(decoder, path)
        logical = requested
        if index.logical_kinds[logical] == 3:
            logical = index.logical_targets[logical] - 1
        expected_size = int(index.logical_sizes[logical])
        expected_hash = index.logical_hashes[logical]
        digest = hashlib.sha256()
        total = 0
        start = index.logical_seg_starts[logical]
        end = index.logical_seg_starts[logical + 1]
        for segment in index.logical_segments[start:end]:
            # A COLD/1 segment is at most 8 MiB. Materializing one decoded segment
            # keeps the callback-based legacy decoder bounded without whole-file RAM.
            chunks: list[bytes] = []
            produced = _decode_segment(decoder, segment, chunks.append)
            if produced != sum(len(chunk) for chunk in chunks):
                _fail("Decoded segment byte accounting mismatch")
            for chunk in chunks:
                digest.update(chunk)
                total = _add(total, len(chunk))
                yield chunk
        if total != expected_size or digest.digest() != expected_hash:
            _fail("Logical file size or SHA-256 mismatch during streaming extraction")


def _cold2_has_context(stream: BinaryIO) -> bool:
    if not _is_cold2(stream):
        return False
    from . import cold_codec_v2
    position = stream.tell()
    try:
        return "context_index" in cold_codec_v2.Reader(stream).root
    finally:
        stream.seek(position)


def _cold2_context_encoding(encoding: str) -> bool:
    if encoding == "auto":
        return True
    try:
        return codecs.lookup(encoding).name == "utf-8"
    except (LookupError, TypeError):
        return False


def info_cold(stream: BinaryIO) -> dict[str, object]:
    if _is_cold2(stream):
        from . import cold_codec_v2
        return cold_codec_v2.info_cold2(stream)
    decoder = _Decoder(stream)
    header = decoder.parse_header()
    return {
        "decoder": DECODER_VERSION,
        "archive_bytes": decoder.archive.size,
        "header": header,
        "environment_limits": ENVIRONMENT_LIMITS,
        "unicode": unicode_profile_report(),
        "verification_scope": "NONE",
        "structural_scope": "HEADER",
        "payload_scope": "NONE",
    }


def _pages_cold_unbounded(stream: BinaryIO, *, offset: int = 0, limit: int = 100) -> dict[str, object]:
    decoder = _Decoder(stream)
    directory = decoder.parse_directory()
    if type(offset) is not int or type(limit) is not int or offset < 0 or not 1 <= limit <= 1000:
        _fail("Invalid directory pagination")
    entries = [directory.entry(page) for page in range(offset, min(len(directory), offset + limit))]
    return {
        "offset": offset,
        "limit": limit,
        "total": len(directory),
        "pages": entries,
        "verification_scope": "NONE",
        "structural_scope": "HEADER_AND_DIRECTORY",
        "payload_scope": "NONE",
    }


def _page_cold_unbounded(stream: BinaryIO, page: int) -> dict[str, object]:
    decoder = _Decoder(stream)
    values, _lines = decoder.read_page(page)
    return {
        "page": decoder.directory.entry(page),
        "records": values,
        "verification_scope": "PAGE_ONLY",
        "structural_scope": "DIRECTORY_AND_PAGE",
        "payload_scope": "NONE",
    }


def find_cold(stream: BinaryIO, path: str) -> dict[str, object]:
    if _is_cold2(stream):
        from . import cold_codec_v2
        return cold_codec_v2.find_cold2(stream, path)
    decoder = _Decoder(stream)
    logical = _find_logical(decoder, path)
    result = _logical_view(decoder, logical)
    result.update({
        "verification_scope": "NONE",
        "structural_scope": "FULL",
        "payload_scope": "NONE",
        "authenticity": "UNVERIFIED",
        "source_fidelity": "UNVERIFIED",
    })
    return result


def extract_with_report_cold(stream: BinaryIO, path: str) -> tuple[bytes, dict[str, object]]:
    return _extract_with_report(_Decoder(stream), path)


def extract_cold(stream: BinaryIO, path: str) -> bytes:
    if _is_cold2(stream):
        from . import cold_codec_v2
        return cold_codec_v2.extract_cold2(stream, path)
    return _extract_with_report(_Decoder(stream), path)[0]


def decode_cold(stream: BinaryIO) -> dict[str, bytes]:
    """Decode and fully verify all logical files with one structural index.

    Every unique segment, including an orphan, is decoded exactly once. Ref
    entries share the immutable bytes of their verified target. No filesystem
    writes are performed. Authenticity and source fidelity remain UNVERIFIED.
    """
    if _is_cold2(stream):
        from . import cold_codec_v2
        return cold_codec_v2.decode_cold2(stream)

    decoder = _Decoder(stream)
    index = decoder.validate_structure()
    remaining_uses = array("Q", [0]) * index.segment_count
    expected_total = 0
    for logical in range(index.logical_count):
        expected_total = _add(expected_total, index.logical_sizes[logical])
        if index.logical_kinds[logical] == 2:
            start = index.logical_seg_starts[logical]
            end = index.logical_seg_starts[logical + 1]
            for segment in index.logical_segments[start:end]:
                remaining_uses[segment] = _add(remaining_uses[segment], 1)
    orphan_segments = [
        segment for segment in range(index.segment_count)
        if remaining_uses[segment] == 0
    ]
    for segment in orphan_segments:
        expected_total = _add(expected_total, index.segment_sizes[segment])
    if expected_total > decoder.limits["verify_bytes"]:
        _fail("Decoding exceeds total byte limit")

    outputs: dict[str, bytes] = {}
    logical_outputs: list[bytes | None] = [None] * index.logical_count
    segment_cache: dict[int, bytes] = {}
    total = 0
    for logical in range(index.logical_count):
        size = index.logical_sizes[logical]
        if index.logical_kinds[logical] == 3:
            target = index.logical_targets[logical] - 1
            data = logical_outputs[target]
            if data is None:
                _fail("Reference target has not been decoded")
        else:
            start = index.logical_seg_starts[logical]
            end = index.logical_seg_starts[logical + 1]
            segments = index.logical_segments[start:end]
            parts: list[bytes] = []
            for segment in segments:
                data = segment_cache.get(segment)
                if data is None:
                    decoded = bytearray()
                    produced = _decode_segment(decoder, segment, decoded.extend)
                    data = bytes(decoded)
                    if produced != len(data):
                        _fail("Decoded segment byte accounting mismatch")
                    segment_cache[segment] = data
                parts.append(data)
            data = b"".join(parts)
            if len(data) != size or hashlib.sha256(data).digest() != index.logical_hashes[logical]:
                _fail("Logical file size or SHA-256 mismatch during decode")
            for segment in segments:
                remaining_uses[segment] -= 1
                if remaining_uses[segment] == 0:
                    del segment_cache[segment]
        logical_outputs[logical] = data
        outputs[index.logical_paths[logical]] = data
        total = _add(total, size)

    def null_consume(_data: bytes) -> None:
        return None

    for segment in orphan_segments:
        produced = _decode_segment(decoder, segment, null_consume)
        total = _add(total, produced)
    if total != expected_total or total > decoder.limits["verify_bytes"]:
        _fail("Decoding byte accounting mismatch")
    if segment_cache or any(data is None for data in logical_outputs):
        _fail("Logical decode completion accounting mismatch")
    return outputs


def verify_cold(stream: BinaryIO) -> dict[str, object]:
    if _is_cold2(stream):
        from . import cold_codec_v2
        return cold_codec_v2.verify_cold2(stream)
    decoder = _Decoder(stream)
    index = decoder.validate_structure()
    referenced = bytearray(index.segment_count)
    expected_total = 0
    for logical in range(index.logical_count):
        expected_total = _add(expected_total, index.logical_sizes[logical])
        if index.logical_kinds[logical] == 2:
            start = index.logical_seg_starts[logical]
            end = index.logical_seg_starts[logical + 1]
            for segment in index.logical_segments[start:end]:
                referenced[segment] = 1
    for segment in range(index.segment_count):
        if not referenced[segment]:
            expected_total = _add(expected_total, index.segment_sizes[segment])
    if expected_total > decoder.limits["verify_bytes"]:
        _fail("Verification exceeds total byte limit")

    total = 0
    decode_operations = 0
    verified_segments: set[int] = set()
    files_verified = 0
    refs_verified = 0

    def null_consume(_data: bytes) -> None:
        return None

    for logical in range(index.logical_count):
        size = index.logical_sizes[logical]
        if index.logical_kinds[logical] == 3:
            total = _add(total, size)
            refs_verified += 1
            continue
        digest = hashlib.sha256()

        def consume(data: bytes, digest: object = digest) -> None:
            digest.update(data)  # type: ignore[attr-defined]

        start = index.logical_seg_starts[logical]
        end = index.logical_seg_starts[logical + 1]
        for segment in index.logical_segments[start:end]:
            produced = _decode_segment(decoder, segment, consume)
            total = _add(total, produced)
            decode_operations += 1
            verified_segments.add(segment)
        if digest.digest() != index.logical_hashes[logical]:
            _fail("Logical file SHA-256 mismatch during verify")
        files_verified += 1

    for segment in range(index.segment_count):
        if segment not in verified_segments:
            produced = _decode_segment(decoder, segment, null_consume)
            total = _add(total, produced)
            decode_operations += 1
            verified_segments.add(segment)
    if total != expected_total or total > decoder.limits["verify_bytes"]:
        _fail("Verification byte accounting mismatch")
    # Full verification of new L5 archives includes the semantic association
    # of the three index directories, not only their individual payload hashes.
    _validate_product_l5_index(decoder, index)
    return {
        "decoder": DECODER_VERSION,
        "verification_scope": "FULL",
        "structural_scope": "FULL",
        "payload_scope": "FULL",
        "files_verified": files_verified,
        "refs_verified": refs_verified,
        "unique_segments_verified": len(verified_segments),
        "segment_decode_operations": decode_operations,
        "bytes_verified": total,
        "authenticity": "UNVERIFIED",
        "source_fidelity": "UNVERIFIED",
    }


def _validate_product_l5_index_layout(decoder: _Decoder, index: object) -> None:
    """Reject new L5 archives missing mandatory index components."""
    from .cold_levels import INDEX_PATH, GRAPH_PATH, CONTEXT_INDEX_PATH
    paths = index.logical_paths
    graph_present = GRAPH_PATH in paths
    context_present = CONTEXT_INDEX_PATH in paths
    newer = _version_tuple(decoder.parse_header()["decoder_min"]) >= (0, 4, 0)
    if newer and graph_present and not context_present:
        _fail("L5 0.4.0 archive is missing its mandatory context index")
    if context_present and not (newer and graph_present and INDEX_PATH in paths):
        _fail("L5 context index requires L4, graph and archive decoder_min >= 0.4.0")


def _validate_product_l5_index(decoder: _Decoder, index: object) -> None:
    """Validate the mandatory L5 indexed-retrieval contract in new archives.

    Historical L5/L6 graph-only archives retain their old decoder minima and
    remain readable.  A new L5 archive cannot silently use the L6 full scanner
    when the mandatory context descriptor is absent or mismatched.
    """
    from .cold_levels import INDEX_PATH, GRAPH_PATH, CONTEXT_INDEX_PATH
    _validate_product_l5_index_layout(decoder, index)
    if CONTEXT_INDEX_PATH in index.logical_paths:
        from .cold_search import validate_context_index
        from .cold_structure import validate_association, validate_structure_index
        from .cold_levels import is_cold_metadata_path
        structure, _ = _extract_with_report(decoder, INDEX_PATH)
        graph, _ = _extract_with_report(decoder, GRAPH_PATH)
        descriptor, _ = _extract_with_report(decoder, CONTEXT_INDEX_PATH)
        structure_index = validate_structure_index(json.loads(structure))
        source_inventory = {
            path: {"size": int(index.logical_sizes[logical]),
                   "sha256": index.logical_hashes[logical].hex()}
            for logical, path in enumerate(index.logical_paths)
            if not is_cold_metadata_path(path)
        }
        validate_association(structure_index, source_inventory)
        validate_context_index(
            descriptor, structure, graph,
            lambda path: _extract_with_report(decoder, path)[0],
        )


def _navigation_limit(value: object, name: str, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        _fail(f"Invalid {name}: expected 1..{maximum}")
    return value


def _navigation_path_identity(path: str | None) -> str | None:
    if path is None:
        return None
    return _path_id(path)[1]


def _navigation_path_matches(identity: str, prefix: str | None) -> bool:
    return prefix is None or identity == prefix or identity.startswith(prefix + "/")


def _navigation_extensions(extensions: Iterable[str] | None) -> tuple[str, ...]:
    if extensions is None:
        return ()
    if isinstance(extensions, (str, bytes)):
        _fail("Extensions must be an iterable of strings")
    normalized: list[str] = []
    for extension in extensions:
        if not isinstance(extension, str) or not extension:
            _fail("Invalid empty extension")
        try:
            extension.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ColdArchiveError("Extension is not strict UTF-8") from exc
        value = _unicode_nfc(extension)
        if not value.startswith("."):
            value = "." + value
        if value == "." or "/" in value or "\\" in value:
            _fail("Invalid extension filter")
        if any(_unicode_category(char) in ("Cc", "Cf") for char in value):
            _fail("Control or format character in extension filter")
        value = _unicode_nfc(_unicode_full_casefold(value))
        if value not in normalized:
            normalized.append(value)
    return tuple(normalized)


def _navigation_encoding(encoding: str) -> str:
    if not isinstance(encoding, str) or not encoding:
        _fail("Invalid text encoding")
    if encoding == "auto":
        return encoding
    try:
        codec = codecs.lookup(encoding)
        b"".decode(codec.name, errors="strict")
    except (LookupError, TypeError) as exc:
        raise ColdArchiveError("Unknown or non-text encoding") from exc
    except UnicodeError:
        # A known text codec can reject even empty input; classify that failure
        # against each payload rather than silently selecting a replacement.
        pass
    return codec.name


def _navigation_has_binary_controls(text: str) -> bool:
    for char in text:
        point = ord(char)
        if point == 0 or (point < 32 and char not in "\t\n\r\f") or 0x7F <= point <= 0x9F:
            return True
    return False


def _decode_navigation_text(data: bytes, encoding: str) -> dict[str, object]:
    """Decode strictly, without replacement, guessing or forced binary-to-text conversion."""
    detected = encoding
    bom = False
    recognized_bom = False
    try:
        if encoding == "auto":
            if data.startswith(codecs.BOM_UTF32_LE):
                detected, bom, recognized_bom = "utf-32-le", True, True
                text = data[4:].decode("utf-32-le", errors="strict")
            elif data.startswith(codecs.BOM_UTF32_BE):
                detected, bom, recognized_bom = "utf-32-be", True, True
                text = data[4:].decode("utf-32-be", errors="strict")
            elif data.startswith(codecs.BOM_UTF16_LE):
                detected, bom, recognized_bom = "utf-16-le", True, True
                text = data[2:].decode("utf-16-le", errors="strict")
            elif data.startswith(codecs.BOM_UTF16_BE):
                detected, bom, recognized_bom = "utf-16-be", True, True
                text = data[2:].decode("utf-16-be", errors="strict")
            elif data.startswith(codecs.BOM_UTF8):
                detected, bom, recognized_bom = "utf-8", True, True
                text = data[3:].decode("utf-8", errors="strict")
            elif b"\x00" in data:
                return {
                    "status": "binary", "text": None, "encoding": "unknown",
                    "bom": False, "detail": "NUL byte detected without a recognized BOM",
                }
            else:
                detected = "utf-8"
                text = data.decode("utf-8", errors="strict")
        else:
            bom = data.startswith((codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE,
                                   codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE))
            text = data.decode(encoding, errors="strict")
    except UnicodeError as exc:
        status = "invalid-encoding" if encoding != "auto" or recognized_bom else "unsupported-encoding"
        detail = (
            "Payload is invalid for the recognized encoding" if status == "invalid-encoding"
            else "No recognized BOM and payload is not strict UTF-8"
        )
        return {
            "status": status, "text": None, "encoding": detected,
            "bom": bom, "detail": detail,
        }
    if _navigation_has_binary_controls(text):
        return {
            "status": "binary", "text": None, "encoding": detected,
            "bom": bom, "detail": "NUL or disallowed control character detected",
        }
    return {
        "status": "ok", "text": text, "encoding": detected,
        "bom": bom, "detail": None,
    }


def _navigation_lines(text: str) -> Iterator[tuple[str, str]]:
    """Yield (content, exact terminator), using LF, CRLF and CR line boundaries."""
    start = 0
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if char != "\n" and char != "\r":
            position += 1
            continue
        if char == "\r" and position + 1 < length and text[position + 1] == "\n":
            end = position + 2
            ending = "\r\n"
        else:
            end = position + 1
            ending = char
        yield text[start:position], ending
        start = end
        position = end
    if start < length:
        yield text[start:], ""


def _navigation_scope(payload_scope: str, verification_scope: str) -> dict[str, object]:
    return {
        "decoder": DECODER_VERSION,
        "verification_scope": verification_scope,
        "structural_scope": "FULL",
        "payload_scope": payload_scope,
        "authenticity": "UNVERIFIED",
        "source_fidelity": "UNVERIFIED",
    }


def _grep_snippet(line: str, column: int, query_length: int, maximum: int) -> tuple[str, int, bool]:
    if len(line) <= maximum:
        return line, 0, False
    center = column + query_length // 2
    start = max(0, center - maximum // 2)
    start = min(start, len(line) - maximum)
    return line[start:start + maximum], start, True


NAVIGATION_VERSION = "0.3.0"
NAVIGATION_LIMITS.update({
    "output_bytes_default": 64 * KiB,
    "output_bytes_max": 1024 * KiB,
    "page_records_default": 100,
    "page_records_max": 1000,
    "scan_bytes_default": 64 * MiB,
    "scan_bytes_max": 1 * GiB,
    "query_chars_max": 4096,
    "absolute_records_max": 100_000,
    "context_side_lines_max": 64,
    "context_blocks_max": 10_000,
    "context_blocks_default": 20,
    "outline_marker_chars_default": 240,
    "outline_marker_chars_max": 4096,
    "outline_sections_default": 100,
    "tree_entries_absolute_max": 200_000,
    "batch_operations_max": 16,
    "batch_operations_bytes_max": 64 * KiB,
    "batch_records_max": 50_000,
})


class NavigationResourceError(ColdArchiveError):
    """A deterministic navigation resource ceiling was exceeded."""


def _resource_fail(message: str) -> None:
    raise NavigationResourceError(message)


def _navigation_nonnegative(value: object, name: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        _fail(f"Invalid {name}: expected 0..{maximum}")
    return value


def _navigation_output_bytes(value: object) -> int | None:
    if value is None:
        return None
    return _navigation_limit(value, "output byte budget", NAVIGATION_LIMITS["output_bytes_max"])


def _navigation_query(query: object) -> str:
    if not isinstance(query, str) or not query or "\n" in query or "\r" in query:
        _fail("Grep query must be a nonempty single-line string")
    if len(query) > NAVIGATION_LIMITS["query_chars_max"]:
        _fail("Grep query exceeds its character limit")
    try:
        query.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ColdArchiveError("Grep query is not strict UTF-8") from exc
    return query


def _navigation_archive_id(decoder: _Decoder) -> str:
    if isinstance(decoder, _Cold2DecoderAdapter):
        return decoder.navigation_archive_id()
    cached = getattr(decoder, "_navigation_archive_id", None)
    if cached is not None:
        return str(cached)
    index = decoder.validate_structure()
    digest = hashlib.sha256()
    digest.update(b"DUMP-COLD-NAVIGATION-ARCHIVE\x00")
    header = _canonical_json(decoder.parse_header())
    digest.update(len(header).to_bytes(8, "big"))
    digest.update(header)
    directory = decoder.parse_directory()
    digest.update(len(directory).to_bytes(8, "big"))
    for page in range(len(directory)):
        entry = _canonical_json(directory.entry(page))
        digest.update(len(entry).to_bytes(8, "big"))
        digest.update(entry)
    manifest_sha256 = getattr(decoder, "manifest_sha256", None)
    if not isinstance(manifest_sha256, str):
        _fail("Manifest digest is unavailable")
    digest.update(bytes.fromhex(manifest_sha256))
    digest.update(b"DUMP-COLD-NAVIGATION-LOGICAL\x00")
    digest.update(index.logical_count.to_bytes(8, "big"))
    for logical in range(index.logical_count):
        path = index.logical_paths[logical].encode("utf-8", errors="strict")
        digest.update(len(path).to_bytes(8, "big"))
        digest.update(path)
        digest.update(bytes((index.logical_kinds[logical],)))
        digest.update(int(index.logical_sizes[logical]).to_bytes(8, "big"))
        digest.update(index.logical_hashes[logical])
    value = digest.hexdigest()
    setattr(decoder, "_navigation_archive_id", value)
    return value


def _navigation_request_id(
    operation: str,
    parameters: object,
    archive_ids: Iterable[str],
) -> str:
    value = {
        "operation": operation,
        "parameters": parameters,
        "archives": list(archive_ids),
    }
    try:
        rendered = json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8", errors="strict")
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ColdArchiveError("Navigation request is not strict JSON") from exc
    return hashlib.sha256(rendered).hexdigest()


def _navigation_cursor(value: object, request_id: str) -> int:
    if value is None:
        return 0
    if type(value) is int and value == 0:
        return 0
    if not isinstance(value, str):
        _fail("Invalid navigation cursor")
    match = re.fullmatch(r"v1:([0-9a-f]{64}):([0-9]+)", value)
    if match is None or match.group(1) != request_id:
        _fail("Navigation cursor does not match this operation and archive")
    offset = int(match.group(2))
    if offset > UINT64_MAX:
        _fail("Navigation cursor is outside the supported range")
    return offset


def _navigation_next_cursor(request_id: str, offset: int) -> str:
    return f"v1:{request_id}:{offset}"


def _budget_navigation_result(
    result: dict[str, object],
    sequence: list[tuple[str, dict[str, object]]],
    keys: tuple[str, ...],
    request_id: str,
    cursor: object,
    output_bytes: int,
    limit: int,
    *,
    limit_max: int = NAVIGATION_LIMITS["page_records_max"],
    initial_offset: int = 0,
    allow_beyond: bool = False,
) -> dict[str, object]:
    """Paginate whole records under an actual UTF-8 JSON byte ceiling."""
    output_bytes = _navigation_output_bytes(output_bytes)
    assert output_bytes is not None
    limit = _navigation_limit(limit, "page record limit", limit_max)
    result = dict(result)
    operation = str(result.get("operation", ""))
    if operation in ("grep-count", "grep-context", "outline"):
        result.pop("limits", None)
    if operation in ("grep-count", "grep-context"):
        result.pop("summary", None)
    if operation == "outline":
        result.pop("verification", None)
    start = _navigation_cursor(cursor, request_id)
    if cursor is None:
        start = _navigation_nonnegative(initial_offset, "initial offset", UINT64_MAX)
    total = len(sequence)
    if start > total:
        if not allow_beyond:
            _fail("Navigation cursor is past the result set")
        start = total
    skipped_prefix = array("Q", [0])
    if operation == "grep":
        for key, _record in sequence:
            skipped_prefix.append(skipped_prefix[-1] + (1 if key == "skipped" else 0))

    def render(end: int) -> tuple[dict[str, object], int]:
        page = dict(result)
        for key in ("filters", "skipped_details"):
            if page.get(key) == {}:
                page.pop(key)
        if isinstance(result.get("summary"), dict):
            page["summary"] = dict(result["summary"])
        for key in keys:
            page[key] = []
        for key, record in sequence[start:end]:
            target = page[key]
            assert isinstance(target, list)
            target.append(record)
        returned = end - start
        omitted = total - end
        has_more = omitted > 0
        if "returned" in result:
            page["returned"] = returned
        if "limit" in result:
            page["limit"] = limit
        if "truncated" in result:
            page["truncated"] = has_more
        if "complete" in result:
            page["complete"] = not has_more
        page["output"] = {
            "unit": "UTF8_JSON_BYTES_ALL_LF",
            "budget_bytes": output_bytes,
            "limit": limit,
            "cursor": start,
            "total_records": total,
            "returned": returned,
            "omitted": omitted,
            "next_cursor": _navigation_next_cursor(request_id, end) if has_more else None,
            "complete": not has_more,
        }
        if isinstance(page.get("summary"), dict):
            summary = page["summary"]
            assert isinstance(summary, dict)
            if "matches" in page:
                matches = page["matches"]
                assert isinstance(matches, list)
                summary["matches_returned"] = len(matches)
                summary["output_chars"] = sum(len(str(item["text"])) for item in matches)
            if operation == "grep":
                skipped = page["skipped"]
                assert isinstance(skipped, list)
                summary["skipped_returned"] = len(skipped)
                page["skipped_truncated"] = skipped_prefix[total] - skipped_prefix[end] > 0
        if operation == "extract-lines":
            lines = page["lines"]
            assert isinstance(lines, list)
            page["returned_lines"] = len(lines)
            page["output_chars"] = sum(
                len(str(item["text"])) + len(str(item["ending"])) for item in lines
            )
        if operation == "tree":
            page["offset"] = start
            page["has_more"] = has_more
            page["next_offset"] = end if has_more else None
        if operation == "pages":
            page["offset"] = start
            page["returned"] = returned
            page["has_more"] = has_more
            page["next_offset"] = end if has_more else None
        if operation == "page":
            page["returned"] = returned
            page["truncated"] = has_more
            page["complete"] = not has_more
        if operation in ("structure", "symbols", "symbol", "dependencies", "references", "impact", "graph", "context"):
            page["offset"] = start
            page["has_more"] = has_more
            page["next_offset"] = end if has_more else None
        if "truncation_reasons" in page:
            reasons: list[str] = []
            if has_more:
                reasons.append("result-limit" if returned >= limit else "output-bytes")
            page["truncation_reasons"] = reasons
        rendered = _navigation_json_output(page)
        return page, len(rendered)

    best, best_size = render(start)
    if best_size > output_bytes:
        _fail(f"Output budget {output_bytes} cannot contain the navigation envelope ({best_size} bytes)")
    if start == total:
        return best
    maximum_end = min(total, start + limit)
    first, first_size = render(start + 1)
    if first_size > output_bytes:
        _fail(
            f"Output budget {output_bytes} cannot contain complete record {start} "
            f"and its envelope ({first_size} bytes)"
        )
    best = first
    best_end = start + 1
    low = start + 2
    high = maximum_end
    while low <= high:
        middle = (low + high) // 2
        candidate, size = render(middle)
        if size <= output_bytes:
            best = candidate
            best_end = middle
            low = middle + 1
        else:
            high = middle - 1
    return best


def _finish_navigation_result(
    result: dict[str, object],
    sequence: list[tuple[str, dict[str, object]]],
    keys: tuple[str, ...],
    *,
    operation: str,
    parameters: object,
    archive_ids: list[str],
    cursor: object,
    output_bytes: int | None,
    limit: int,
    limit_max: int = NAVIGATION_LIMITS["page_records_max"],
    initial_offset: int = 0,
    allow_beyond: bool = False,
) -> dict[str, object]:
    if len(sequence) > NAVIGATION_LIMITS["absolute_records_max"]:
        _resource_fail("Navigation absolute record limit exceeded; narrow the request")
    request_id = _navigation_request_id(operation, parameters, archive_ids)
    result["navigation_version"] = NAVIGATION_VERSION
    if output_bytes is None:
        if cursor is not None:
            _fail("Navigation cursor requires an output byte budget")
        result["request_id"] = request_id
        return result
    return _budget_navigation_result(
        result, sequence, keys, request_id, cursor, output_bytes, limit,
        limit_max=limit_max, initial_offset=initial_offset, allow_beyond=allow_beyond,
    )


def _navigation_filters(path: str | None, suffixes: tuple[str, ...]) -> dict[str, object]:
    filters: dict[str, object] = {}
    if path is not None:
        filters["path"] = path
    if suffixes:
        filters["extensions"] = list(suffixes)
    return filters


def _navigation_skipped_counts(counts: Mapping[str, int]) -> dict[str, int]:
    return {key: value for key, value in counts.items() if value}


def _navigation_scan_plan(
    decoder: _Decoder,
    path: str | None,
    extensions: Iterable[str] | None,
    max_bytes: int,
) -> tuple[_Index, list[int], str | None, tuple[str, ...], int, int]:
    max_bytes = _navigation_limit(max_bytes, "scan byte limit", NAVIGATION_LIMITS["scan_bytes_max"])
    prefix = _navigation_path_identity(path)
    suffixes = _navigation_extensions(extensions)
    index = decoder.validate_structure()
    candidates = [
        logical for logical in range(index.logical_count)
        if _navigation_path_matches(index.logical_path_ids[logical], prefix)
        and (not suffixes or any(index.logical_path_ids[logical].endswith(item) for item in suffixes))
    ]
    candidates.sort(key=functools.cmp_to_key(
        lambda left, right: _compare_navigation_paths(
            index.logical_paths[left], index.logical_paths[right],
        )
    ))
    required = 0
    for logical in candidates:
        required = _add(required, int(index.logical_sizes[logical]))
    effective = min(max_bytes, decoder.limits["verify_bytes"])
    if required > effective:
        _resource_fail(
            f"Navigation requires {required} logical bytes, exceeding the effective limit {effective}; "
            "narrow filters or increase max-bytes"
        )
    return index, candidates, prefix, suffixes, effective, required


def _navigation_extract_text(
    decoder: _Decoder,
    logical: int,
    encoding: str,
) -> tuple[dict[str, object], dict[str, object]]:
    data, report = _extract_logical_with_report(decoder, logical)
    return _decode_navigation_text(data, encoding), report


def grep_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    extensions: Iterable[str] | None = None,
    limit: int = NAVIGATION_LIMITS["grep_results_default"],
    max_line_chars: int = NAVIGATION_LIMITS["grep_line_chars_default"],
    max_output_chars: int | None = None,
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_default"],
    encoding: str = "auto",
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    max_postings: int = 2_000_000,
) -> dict[str, object]:
    """Literal case-sensitive search, first match per line, with whole-record pages."""
    if _cold2_has_context(stream):
        if not _cold2_context_encoding(encoding):
            raise ValueError("COLD/2 L5/2 contextual navigation supports auto or UTF-8 only")
        from .cold_context_v2 import grep_context2
        return grep_context2(
            stream, query, path=path, extensions=extensions, limit=limit,
            max_line_chars=max_line_chars, max_output_chars=max_output_chars,
            max_bytes=max_bytes, max_postings=max_postings, encoding=encoding,
            cursor=cursor, output_bytes=output_bytes,
        )
    if max_postings != 2_000_000:
        raise ValueError("A posting work budget requires COLD/2 L5/2 context data")
    query = _navigation_query(query)
    limit = _navigation_limit(limit, "grep result limit", NAVIGATION_LIMITS["grep_results_max"])
    max_line_chars = _navigation_limit(
        max_line_chars, "grep line character limit", NAVIGATION_LIMITS["grep_line_chars_max"],
    )
    if max_output_chars is not None:
        max_output_chars = _navigation_limit(
            max_output_chars, "grep absolute content limit", NAVIGATION_LIMITS["grep_output_chars_max"],
        )
    selected_encoding = _navigation_encoding(encoding)
    decoder = _Decoder(stream)
    index, candidates, prefix, suffixes, byte_budget, required = _navigation_scan_plan(
        decoder, path, extensions, max_bytes,
    )
    matches: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    skipped_counts = {"binary": 0, "unsupported-encoding": 0, "invalid-encoding": 0}
    files_with_matches = 0
    files_skipped = 0
    total_matches = 0
    segments_decoded = 0
    bytes_decoded = 0
    content_chars = 0

    for logical in candidates:
        decoded, report = _navigation_extract_text(decoder, logical, selected_encoding)
        bytes_decoded = _add(bytes_decoded, int(report["bytes_decoded"]))
        segments_decoded += int(report["segments_decoded"])
        logical_path = index.logical_paths[logical]
        status = str(decoded["status"])
        if status != "ok":
            files_skipped += 1
            skipped_counts[status] += 1
            record = {
                "path": logical_path,
                "status": status,
                "encoding": decoded["encoding"],
                "detail": decoded["detail"],
            }
            skipped.append(record)
            sequence.append(("skipped", record))
            continue
        text = decoded["text"]
        assert isinstance(text, str)
        file_matches = 0
        for line_number, (line, _ending) in enumerate(_navigation_lines(text), start=1):
            column = line.find(query)
            if column < 0:
                continue
            file_matches += 1
            total_matches += 1
            snippet, text_offset, text_truncated = _grep_snippet(
                line, column, len(query), max_line_chars,
            )
            content_chars += len(snippet)
            if max_output_chars is not None and content_chars > max_output_chars:
                _resource_fail("Grep absolute content limit exceeded; use output-bytes pagination")
            record = {
                "path": logical_path,
                "line": line_number,
                "column": column + 1,
                "text": snippet,
                "text_offset": text_offset,
                "text_truncated": text_truncated,
                "encoding": decoded["encoding"],
            }
            matches.append(record)
            sequence.append(("matches", record))
            if len(sequence) > NAVIGATION_LIMITS["absolute_records_max"]:
                _resource_fail("Grep absolute record limit exceeded; narrow the request")
        if file_matches:
            files_with_matches += 1

    result: dict[str, object] = {
        "operation": "grep",
        "query": query,
        "filters": _navigation_filters(path, suffixes),
        "matches": matches,
        "skipped": skipped,
        "skipped_truncated": False,
        "summary": {
            "files_selected": len(candidates),
            "files_scanned": len(candidates),
            "files_with_matches": files_with_matches,
            "files_skipped": files_skipped,
            "skipped_by_status": _navigation_skipped_counts(skipped_counts),
            "matches_encountered": total_matches,
            "matches_returned": len(matches),
            "skipped_returned": len(skipped),
            "segments_decoded": segments_decoded,
            "bytes_decoded": bytes_decoded,
            "bytes_required": required,
            "output_chars": content_chars,
            "content_chars_total": content_chars,
        },
        "limits": {
            "results": limit,
            "line_chars": max_line_chars,
            "output_chars_absolute": max_output_chars,
            "bytes_requested": max_bytes,
            "bytes_effective": byte_budget,
        },
        "encoding": selected_encoding,
        "truncated": False,
        "truncation_reasons": [],
        "complete": True,
        "match_semantics": "LITERAL_CASE_SENSITIVE_FIRST_MATCH_PER_LINE",
    }
    result.update(_navigation_scope("SELECTIVE", "SELECTIVE"))
    return _finish_navigation_result(
        result, sequence, ("matches", "skipped"),
        operation="grep",
        parameters={
            "query": query, "path": prefix, "extensions": suffixes,
            "max_line_chars": max_line_chars, "max_output_chars": max_output_chars,
            "encoding": selected_encoding,
        },
        archive_ids=[_navigation_archive_id(decoder)],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
        limit_max=NAVIGATION_LIMITS["grep_results_max"],
    )


def grep_count_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    extensions: Iterable[str] | None = None,
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_default"],
    encoding: str = "auto",
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    limit: int = NAVIGATION_LIMITS["page_records_default"],
    max_postings: int = 2_000_000,
) -> dict[str, object]:
    """Count every non-overlapping literal occurrence without returning matching lines."""
    if _cold2_has_context(stream):
        if not _cold2_context_encoding(encoding):
            raise ValueError("COLD/2 L5/2 contextual navigation supports auto or UTF-8 only")
        from .cold_context_v2 import grep_count_context2
        return grep_count_context2(
            stream, query, path=path, extensions=extensions, max_bytes=max_bytes,
            max_postings=max_postings, encoding=encoding, cursor=cursor,
            output_bytes=output_bytes, limit=limit,
        )
    if max_postings != 2_000_000:
        raise ValueError("A posting work budget requires COLD/2 L5/2 context data")
    query = _navigation_query(query)
    selected_encoding = _navigation_encoding(encoding)
    decoder = _Decoder(stream)
    index, candidates, prefix, suffixes, byte_budget, required = _navigation_scan_plan(
        decoder, path, extensions, max_bytes,
    )
    files: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    skipped_counts = {"binary": 0, "unsupported-encoding": 0, "invalid-encoding": 0}
    skipped_details: dict[str, object] = {}
    total_matches = 0
    files_with_matches = 0
    files_without_matches = 0
    files_skipped = 0
    segments_decoded = 0
    bytes_decoded = 0

    for logical in candidates:
        decoded, report = _navigation_extract_text(decoder, logical, selected_encoding)
        bytes_decoded = _add(bytes_decoded, int(report["bytes_decoded"]))
        segments_decoded += int(report["segments_decoded"])
        logical_path = index.logical_paths[logical]
        status = str(decoded["status"])
        if status != "ok":
            files_skipped += 1
            skipped_counts[status] += 1
            record = {"path": logical_path, "status": status, "matches": 0}
            skipped_details.setdefault(status, {
                "encoding": decoded["encoding"], "detail": decoded["detail"],
            })
        else:
            text = decoded["text"]
            assert isinstance(text, str)
            count = sum(line.count(query) for line, _ending in _navigation_lines(text))
            if count == 0:
                files_without_matches += 1
                continue
            total_matches += count
            files_with_matches += 1
            record = {"path": logical_path, "matches": count}
        files.append(record)
        sequence.append(("files", record))

    result: dict[str, object] = {
        "operation": "grep-count",
        "query": query,
        "filters": _navigation_filters(path, suffixes),
        "files": files,
        "total_matches": total_matches,
        "files_with_matches": files_with_matches,
        "files_selected": len(candidates),
        "files_skipped": files_skipped,
        "skipped_by_status": _navigation_skipped_counts(skipped_counts),
        "skipped_details": skipped_details,
        "summary": {
            "files_scanned": len(candidates),
            "files_without_matches": files_without_matches,
            "segments_decoded": segments_decoded,
            "bytes_decoded": bytes_decoded,
            "bytes_required": required,
        },
        "limits": {"bytes_requested": max_bytes, "bytes_effective": byte_budget},
        "encoding": selected_encoding,
        "match_semantics": "LITERAL_CASE_NON_OVERLAPPING",
        "record_model": "MATCHING_AND_SKIPPED_FILES",
    }
    result.update(_navigation_scope("SELECTIVE", "SELECTIVE"))
    return _finish_navigation_result(
        result, sequence, ("files",), operation="grep-count",
        parameters={
            "query": query, "path": prefix, "extensions": suffixes,
            "encoding": selected_encoding,
        },
        archive_ids=[_navigation_archive_id(decoder)],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
    )


def grep_context_cold(
    stream: BinaryIO,
    query: str,
    *,
    before: int = 2,
    after: int = 2,
    path: str | None = None,
    extensions: Iterable[str] | None = None,
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_default"],
    encoding: str = "auto",
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    limit: int = NAVIGATION_LIMITS["context_blocks_default"],
    max_postings: int = 2_000_000,
) -> dict[str, object]:
    """Return merged lexical context intervals with original line numbers."""
    if _cold2_has_context(stream):
        if not _cold2_context_encoding(encoding):
            raise ValueError("COLD/2 L5/2 contextual navigation supports auto or UTF-8 only")
        from .cold_context_v2 import grep_context_blocks_context2
        return grep_context_blocks_context2(
            stream, query, before=before, after=after, path=path,
            extensions=extensions, max_bytes=max_bytes, max_postings=max_postings,
            encoding=encoding, cursor=cursor, output_bytes=output_bytes, limit=limit,
        )
    if max_postings != 2_000_000:
        raise ValueError("A posting work budget requires COLD/2 L5/2 context data")
    query = _navigation_query(query)
    maximum_side = NAVIGATION_LIMITS["context_side_lines_max"]
    before = _navigation_nonnegative(before, "preceding context lines", maximum_side)
    after = _navigation_nonnegative(after, "following context lines", maximum_side)
    selected_encoding = _navigation_encoding(encoding)
    decoder = _Decoder(stream)
    index, candidates, prefix, suffixes, byte_budget, required = _navigation_scan_plan(
        decoder, path, extensions, max_bytes,
    )
    contexts: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    skipped_counts = {"binary": 0, "unsupported-encoding": 0, "invalid-encoding": 0}
    total_matches = 0
    files_with_matches = 0
    files_skipped = 0
    segments_decoded = 0
    bytes_decoded = 0

    for logical in candidates:
        decoded, report = _navigation_extract_text(decoder, logical, selected_encoding)
        bytes_decoded = _add(bytes_decoded, int(report["bytes_decoded"]))
        segments_decoded += int(report["segments_decoded"])
        logical_path = index.logical_paths[logical]
        status = str(decoded["status"])
        if status != "ok":
            files_skipped += 1
            skipped_counts[status] += 1
            record = {
                "path": logical_path, "status": status,
                "encoding": decoded["encoding"], "detail": decoded["detail"],
            }
            skipped.append(record)
            sequence.append(("skipped", record))
            continue
        text = decoded["text"]
        assert isinstance(text, str)
        lines = list(_navigation_lines(text))
        matching: list[tuple[int, int]] = []
        for line_number, (line, _ending) in enumerate(lines, start=1):
            count = line.count(query)
            if count:
                matching.append((line_number, count))
        if not matching:
            continue
        files_with_matches += 1
        total_matches += sum(count for _line, count in matching)
        intervals: list[dict[str, object]] = []
        for line_number, count in matching:
            first = max(1, line_number - before)
            last = min(len(lines), line_number + after)
            if intervals and first <= int(intervals[-1]["end_line"]) + 1:
                intervals[-1]["end_line"] = max(int(intervals[-1]["end_line"]), last)
                interval_matches = intervals[-1]["match_lines"]
                assert isinstance(interval_matches, list)
                interval_matches.append(line_number)
                intervals[-1]["match_count"] = int(intervals[-1]["match_count"]) + count
            else:
                intervals.append({
                    "start_line": first, "end_line": last,
                    "match_lines": [line_number], "match_count": count,
                })
        for interval in intervals:
            first = int(interval["start_line"])
            last = int(interval["end_line"])
            context_lines = [
                {"line": number, "text": lines[number - 1][0], "ending": lines[number - 1][1]}
                for number in range(first, last + 1)
            ]
            record = {
                "path": logical_path,
                "start_line": first,
                "end_line": last,
                "match_lines": interval["match_lines"],
                "match_count": interval["match_count"],
                "lines": context_lines,
            }
            contexts.append(record)
            sequence.append(("contexts", record))
            if len(contexts) > NAVIGATION_LIMITS["context_blocks_max"]:
                _resource_fail("Grep-context block limit exceeded; narrow filters or context size")

    result: dict[str, object] = {
        "operation": "grep-context",
        "query": query,
        "filters": _navigation_filters(path, suffixes),
        "contexts": contexts,
        "skipped": skipped,
        "total_matches": total_matches,
        "files_with_matches": files_with_matches,
        "files_selected": len(candidates),
        "files_skipped": files_skipped,
        "skipped_by_status": _navigation_skipped_counts(skipped_counts),
        "context_blocks": len(contexts),
        "summary": {
            "files_scanned": len(candidates),
            "segments_decoded": segments_decoded,
            "bytes_decoded": bytes_decoded,
            "bytes_required": required,
        },
        "limits": {
            "before": before, "after": after,
            "bytes_requested": max_bytes, "bytes_effective": byte_budget,
        },
        "encoding": selected_encoding,
        "match_semantics": "LITERAL_CASE_NON_OVERLAPPING",
        "context_model": "MERGE_OVERLAP_ADJACENT_NO_DUPLICATION",
        "line_model": "LF_CRLF_CR_SPLIT",
    }
    result.update(_navigation_scope("SELECTIVE", "SELECTIVE"))
    return _finish_navigation_result(
        result, sequence, ("contexts", "skipped"), operation="grep-context",
        parameters={
            "query": query, "before": before, "after": after,
            "path": prefix, "extensions": suffixes, "encoding": selected_encoding,
        },
        archive_ids=[_navigation_archive_id(decoder)],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
    )


def _navigation_ranges(
    start: int | None,
    end: int | None,
    ranges: Iterable[tuple[int, int]] | None,
) -> list[tuple[int, int]]:
    if ranges is None:
        if start is None or end is None:
            _fail("Extract-lines requires start/end or at least one range")
        raw_ranges = [(start, end)]
    else:
        if start is not None or end is not None:
            _fail("Extract-lines ranges cannot be combined with start/end")
        if isinstance(ranges, (str, bytes)):
            _fail("Invalid extract-lines ranges")
        raw_ranges = list(ranges)
    if not 1 <= len(raw_ranges) <= NAVIGATION_LIMITS["extract_ranges_max"]:
        _fail("Invalid extract-lines range count")
    validated: list[tuple[int, int]] = []
    for item in raw_ranges:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            _fail("Invalid extract-lines range")
        first, last = item
        if (
            type(first) is not int or type(last) is not int
            or not 1 <= first <= UINT64_MAX or not 1 <= last <= UINT64_MAX or first > last
        ):
            _fail("Invalid extract-lines range bounds")
        validated.append((first, last))
    validated.sort()
    merged: list[tuple[int, int]] = []
    for first, last in validated:
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
        else:
            merged.append((first, last))
    return merged


def extract_lines_cold(
    stream: BinaryIO,
    path: str,
    start: int | None = None,
    end: int | None = None,
    *,
    ranges: Iterable[tuple[int, int]] | None = None,
    limit: int = NAVIGATION_LIMITS["extract_lines_default"],
    max_output_chars: int | None = None,
    encoding: str = "auto",
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_max"],
) -> dict[str, object]:
    """Return verified 1-based inclusive ranges as complete line records."""
    if _cold2_has_context(stream):
        if not _cold2_context_encoding(encoding):
            raise ValueError("COLD/2 L5/2 contextual navigation supports auto or UTF-8 only")
        from .cold_context_v2 import extract_lines_context2
        return extract_lines_context2(
            stream, path, start, end, ranges=ranges, limit=limit,
            max_output_chars=max_output_chars, encoding=encoding,
            cursor=cursor, output_bytes=output_bytes, max_bytes=max_bytes,
        )
    selected_ranges = _navigation_ranges(start, end, ranges)
    limit = _navigation_limit(limit, "extract-lines limit", NAVIGATION_LIMITS["extract_lines_max"])
    if max_output_chars is not None:
        max_output_chars = _navigation_limit(
            max_output_chars, "extract-lines absolute content limit",
            NAVIGATION_LIMITS["extract_output_chars_max"],
        )
    selected_encoding = _navigation_encoding(encoding)
    decoder = _Decoder(stream)
    data, verification = _extract_with_report(decoder, path)
    decoded = _decode_navigation_text(data, selected_encoding)
    status = str(decoded["status"])
    lines: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    total_lines = 0
    content_chars = 0

    if status == "ok":
        text = decoded["text"]
        assert isinstance(text, str)
        range_index = 0
        for line_number, (line, ending) in enumerate(_navigation_lines(text), start=1):
            total_lines = line_number
            while range_index < len(selected_ranges) and line_number > selected_ranges[range_index][1]:
                range_index += 1
            if range_index >= len(selected_ranges):
                continue
            first, last = selected_ranges[range_index]
            if line_number < first or line_number > last:
                continue
            record = {"line": line_number, "text": line, "ending": ending}
            lines.append(record)
            sequence.append(("lines", record))
            content_chars += len(line) + len(ending)
            if len(lines) > NAVIGATION_LIMITS["absolute_records_max"]:
                _resource_fail("Extract-lines absolute record limit exceeded; narrow the ranges")
            if max_output_chars is not None and content_chars > max_output_chars:
                _resource_fail("Extract-lines absolute content limit exceeded; use output-bytes pagination")
    else:
        total_lines = 0

    result: dict[str, object] = {
        "operation": "extract-lines",
        "path": verification["path"],
        "status": status,
        "encoding": decoded["encoding"],
        "bom": decoded["bom"],
        "detail": decoded["detail"],
        "ranges": selected_ranges,
        "lines": lines,
        "total_lines": total_lines if status == "ok" else None,
        "selected_lines": len(lines),
        "returned_lines": len(lines),
        "output_chars": content_chars,
        "truncated": False,
        "complete": True,
        "limits": {"lines": limit, "output_chars_absolute": max_output_chars},
        "line_model": "LF_CRLF_CR_SPLIT",
        "verification": verification,
    }
    result.update(_navigation_scope("SELECTIVE", "SELECTIVE"))
    return _finish_navigation_result(
        result, sequence, ("lines",), operation="extract-lines",
        parameters={"path": verification["path"], "ranges": selected_ranges,
                    "max_output_chars": max_output_chars, "encoding": selected_encoding},
        archive_ids=[_navigation_archive_id(decoder)],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
        limit_max=NAVIGATION_LIMITS["extract_lines_max"],
    )


def _compare_navigation_paths(left: str, right: str) -> int:
    if left == right:
        return 0
    left_parts = left.split("/")
    right_parts = right.split("/")
    for left_part, right_part in zip(left_parts, right_parts):
        if left_part < right_part:
            return -1
        if left_part > right_part:
            return 1
    if len(left_parts) < len(right_parts):
        return -1
    if len(left_parts) > len(right_parts):
        return 1
    return 0


def tree_cold(
    stream: BinaryIO,
    *,
    path: str | None = None,
    depth: int | None = None,
    offset: int = 0,
    limit: int = NAVIGATION_LIMITS["tree_entries_default"],
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Navigate a deterministic component-sorted tree using manifest data only."""
    prefix = _navigation_path_identity(path)
    if depth is not None and (type(depth) is not int or not 0 <= depth <= UINT64_MAX):
        _fail("Invalid tree depth")
    if type(offset) is not int or not 0 <= offset <= UINT64_MAX:
        _fail("Invalid tree offset")
    if cursor is not None and offset != 0:
        _fail("Tree cursor and offset cannot be combined")
    limit = _navigation_limit(limit, "tree entry limit", NAVIGATION_LIMITS["tree_entries_max"])
    decoder = _Decoder(stream)
    index = decoder.validate_structure()
    candidates = [
        logical for logical in range(index.logical_count)
        if _navigation_path_matches(index.logical_path_ids[logical], prefix)
    ]
    candidates.sort(key=functools.cmp_to_key(
        lambda left, right: _compare_navigation_paths(
            index.logical_paths[left], index.logical_paths[right],
        )
    ))
    entries: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    directory_stack: list[str] = []

    def emit(entry_path: str, kind: str, entry_depth: int, logical: int | None = None) -> None:
        if depth is not None and entry_depth > depth:
            return
        identity = index.logical_path_ids[logical] if logical is not None else _path_id(entry_path)[1]
        if not _navigation_path_matches(identity, prefix):
            return
        entry: dict[str, object] = {"path": entry_path, "type": kind, "depth": entry_depth}
        if logical is not None:
            entry["id"] = int(index.logical_ids[logical])
            entry["size"] = int(index.logical_sizes[logical])
        entries.append(entry)
        sequence.append(("entries", entry))
        if len(entries) > NAVIGATION_LIMITS["tree_entries_absolute_max"]:
            _resource_fail("Tree absolute entry limit exceeded; narrow path or depth")

    for position, logical in enumerate(candidates):
        logical_path = index.logical_paths[logical]
        parts = logical_path.split("/")
        parent_count = len(parts) - 1
        common = 0
        while (
            common < parent_count and common < len(directory_stack)
            and directory_stack[common] == parts[common]
        ):
            common += 1
        del directory_stack[common:]
        for component in range(common, parent_count):
            directory_path = "/".join(parts[:component + 1])
            emit(directory_path, "directory", component + 1)
            directory_stack.append(parts[component])
        if position + 1 < len(candidates):
            next_parts = index.logical_paths[candidates[position + 1]].split("/")
            if len(next_parts) > len(parts) and next_parts[:len(parts)] == parts:
                emit(logical_path, "directory", len(parts))
                directory_stack.append(parts[-1])
        kind = "file" if index.logical_kinds[logical] == 2 else "ref"
        emit(logical_path, kind, len(parts), logical)

    result: dict[str, object] = {
        "operation": "tree",
        "filters": {"path": path, "depth": depth},
        "entries": entries,
        "offset": offset,
        "limit": limit,
        "total": len(entries),
        "returned": len(entries),
        "has_more": False,
        "next_offset": None,
        "directory_source": "IMPLICIT_FROM_LOGICAL_PATHS",
        "ordering": "COMPONENT_LEXICOGRAPHIC_DIRECTORIES_FIRST",
        "depth_model": "TOP_LEVEL_1",
    }
    result.update(_navigation_scope("NONE", "NONE"))
    return _finish_navigation_result(
        result, sequence, ("entries",), operation="tree",
        parameters={"path": prefix, "depth": depth},
        archive_ids=[_navigation_archive_id(decoder)],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
        limit_max=NAVIGATION_LIMITS["tree_entries_max"],
        initial_offset=offset, allow_beyond=True,
    )


def _outline_marker(line: str, maximum: int) -> str | None:
    if not line or len(line) > maximum:
        return None
    stripped = line.strip(" \t")
    if not stripped:
        return None
    if re.match(r"^ {0,3}#{1,6}[ \t]+\S", line):
        return "MD"
    if re.fullmatch(r"<[A-Za-z][^>]*>", stripped) and not stripped.endswith("/>"):
        return "TAG"
    if line.startswith((" ", "\t")):
        return None
    if len(stripped) > 1 and stripped.endswith(":") and not stripped.startswith(("- ", "* ")):
        return "COLON"
    if len(stripped) > 1 and stripped.endswith("{"):
        return "BRACE"
    return None


def outline_cold(
    stream: BinaryIO,
    path: str,
    *,
    encoding: str = "auto",
    max_marker_chars: int = NAVIGATION_LIMITS["outline_marker_chars_default"],
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    limit: int = NAVIGATION_LIMITS["outline_sections_default"],
) -> dict[str, object]:
    """Describe flat lexical sections without parsing or inferring semantics."""
    selected_encoding = _navigation_encoding(encoding)
    max_marker_chars = _navigation_limit(
        max_marker_chars, "outline marker character limit",
        NAVIGATION_LIMITS["outline_marker_chars_max"],
    )
    decoder = _Decoder(stream)
    data, verification = _extract_with_report(decoder, path)
    decoded = _decode_navigation_text(data, selected_encoding)
    status = str(decoded["status"])
    sections: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    total_lines = 0
    structure_status = status.upper() if status != "ok" else "NO_RECOGNIZED_STRUCTURE"

    if status == "ok":
        text = decoded["text"]
        assert isinstance(text, str)
        lines = list(_navigation_lines(text))
        total_lines = len(lines)
        markers: list[tuple[int, str, str]] = []
        for line_number, (line, _ending) in enumerate(lines, start=1):
            kind = _outline_marker(line, max_marker_chars)
            if kind is not None:
                markers.append((line_number, kind, line))
        if not lines:
            structure_status = "EMPTY"
        elif markers:
            structure_status = "LEXICAL_SECTIONS"
        for position, (line_number, kind, marker) in enumerate(markers):
            end_line = markers[position + 1][0] - 1 if position + 1 < len(markers) else total_lines
            record = {
                "start_line": line_number, "end_line": end_line,
                "kind": kind, "text": marker,
            }
            sections.append(record)
            sequence.append(("sections", record))
            if len(sections) > NAVIGATION_LIMITS["absolute_records_max"]:
                _resource_fail("Outline absolute section limit exceeded")

    criteria = {
        "MD": "#{1,6}+space;indent<=3",
        "TAG": "<name...>;any-indent",
        "COLON": "unindented*:",
        "BRACE": "unindented*{",
        "PRIORITY": "LIST_ORDER",
    }
    result: dict[str, object] = {
        "operation": "outline",
        "path": verification["path"],
        "size": verification["size"],
        "sha256": verification["sha256"],
        "status": status,
        "structure_status": structure_status,
        "encoding": decoded["encoding"],
        "bom": decoded["bom"],
        "detail": decoded["detail"],
        "line_count": total_lines if status == "ok" else None,
        "sections": sections,
        "section_count": len(sections),
        "preamble_lines": max(0, sections[0]["start_line"] - 1) if sections else total_lines,
        "marker_criteria": criteria,
        "max_marker_chars": max_marker_chars,
        "section_model": "FLAT_LEXICAL_NO_NESTING_NO_SEMANTICS",
        "line_model": "LF_CRLF_CR_SPLIT",
        "verification": verification,
    }
    result.update(_navigation_scope("SELECTIVE", "SELECTIVE"))
    return _finish_navigation_result(
        result, sequence, ("sections",), operation="outline",
        parameters={"path": verification["path"], "encoding": selected_encoding,
                    "max_marker_chars": max_marker_chars},
        archive_ids=[_navigation_archive_id(decoder)],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
    )


def changed_cold(
    old_stream: BinaryIO,
    new_stream: BinaryIO,
    *,
    include_unchanged: bool = False,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    limit: int = NAVIGATION_LIMITS["page_records_default"],
) -> dict[str, object]:
    """Compare logical path identity, size and SHA-256 without reading payloads."""
    if type(include_unchanged) is not bool:
        _fail("include_unchanged must be boolean")
    old_decoder = _Decoder(old_stream)
    new_decoder = _Decoder(new_stream)
    old_index = old_decoder.validate_structure()
    new_index = new_decoder.validate_structure()
    old_id = _navigation_archive_id(old_decoder)
    new_id = _navigation_archive_id(new_decoder)
    old_paths = {old_index.logical_path_ids[item]: item for item in range(old_index.logical_count)}
    new_paths = {new_index.logical_path_ids[item]: item for item in range(new_index.logical_count)}
    identities = set(old_paths) | set(new_paths)

    def display_path(identity: str) -> str:
        logical = new_paths.get(identity, old_paths.get(identity))
        assert logical is not None
        index = new_index if identity in new_paths else old_index
        return index.logical_paths[logical]

    ordered = sorted(identities, key=functools.cmp_to_key(
        lambda left, right: _compare_navigation_paths(display_path(left), display_path(right))
    ))
    files: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    counts = {"added": 0, "removed": 0, "modified": 0, "unchanged": 0}
    unchanged_bytes = 0
    for identity in ordered:
        old_logical = old_paths.get(identity)
        new_logical = new_paths.get(identity)
        if old_logical is None:
            assert new_logical is not None
            status = "added"
            record: dict[str, object] = {
                "path": new_index.logical_paths[new_logical], "status": status,
                "new_size": int(new_index.logical_sizes[new_logical]),
                "new_sha256": new_index.logical_hashes[new_logical].hex(),
            }
        elif new_logical is None:
            status = "removed"
            record = {
                "path": old_index.logical_paths[old_logical], "status": status,
                "old_size": int(old_index.logical_sizes[old_logical]),
                "old_sha256": old_index.logical_hashes[old_logical].hex(),
            }
        else:
            old_size = int(old_index.logical_sizes[old_logical])
            new_size = int(new_index.logical_sizes[new_logical])
            old_hash = old_index.logical_hashes[old_logical]
            new_hash = new_index.logical_hashes[new_logical]
            status = "unchanged" if old_size == new_size and old_hash == new_hash else "modified"
            if status == "unchanged":
                record = {
                    "path": new_index.logical_paths[new_logical], "status": status,
                    "size": new_size, "sha256": new_hash.hex(),
                }
                unchanged_bytes = _add(unchanged_bytes, new_size)
                if not include_unchanged:
                    counts[status] += 1
                    continue
            else:
                record = {
                    "path": new_index.logical_paths[new_logical], "status": status,
                    "old_size": old_size, "new_size": new_size,
                    "old_sha256": old_hash.hex(), "new_sha256": new_hash.hex(),
                }
        counts[status] += 1
        files.append(record)
        sequence.append(("files", record))

    result: dict[str, object] = {
        "operation": "changed",
        "files": files,
        "added": counts["added"],
        "removed": counts["removed"],
        "modified": counts["modified"],
        "unchanged": counts["unchanged"],
        "unchanged_bytes": unchanged_bytes,
        "include_unchanged": include_unchanged,
        "archives": {"old_logical_sha256": old_id, "new_logical_sha256": new_id},
        "comparison": "CANONICAL_PATH_ID_THEN_SIZE_AND_SHA256",
        "unchanged_model": "AGGREGATED_UNLESS_INCLUDE_UNCHANGED",
    }
    result.update(_navigation_scope("NONE", "NONE"))
    return _finish_navigation_result(
        result, sequence, ("files",), operation="changed",
        parameters={"include_unchanged": include_unchanged},
        archive_ids=[old_id, new_id], cursor=cursor, output_bytes=output_bytes, limit=limit,
    )


def pages_cold(
    stream: BinaryIO,
    *,
    offset: int = 0,
    limit: int = NAVIGATION_LIMITS["page_records_default"],
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Paginate complete directory records with an optional actual JSON byte budget."""
    offset = _navigation_nonnegative(offset, "directory offset", UINT64_MAX)
    limit = _navigation_limit(limit, "page record limit", NAVIGATION_LIMITS["page_records_max"])
    if cursor is not None and offset != 0:
        _fail("Pages cursor and offset cannot be combined")
    decoder = _Decoder(stream)
    directory = decoder.parse_directory()
    entries = [directory.entry(page) for page in range(len(directory))]
    sequence = [("pages", entry) for entry in entries]
    unbounded = output_bytes is None
    result: dict[str, object] = {
        "operation": "pages",
        "offset": 0 if unbounded else offset,
        "limit": len(entries) if unbounded else limit,
        "total": len(entries),
        "pages": entries,
        "returned": len(entries),
        "has_more": False,
        "next_offset": None,
        "verification_scope": "NONE",
        "structural_scope": "HEADER_AND_DIRECTORY",
        "payload_scope": "NONE",
    }
    return _finish_navigation_result(
        result, sequence, ("pages",), operation="pages", parameters={},
        archive_ids=[_navigation_archive_id(decoder)], cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=offset, allow_beyond=True,
    )


def page_cold(
    stream: BinaryIO,
    page: int,
    *,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    limit: int = NAVIGATION_LIMITS["page_records_max"],
) -> dict[str, object]:
    """Paginate complete manifest records from one verified directory page."""
    limit = _navigation_limit(limit, "page record limit", NAVIGATION_LIMITS["page_records_max"])
    decoder = _Decoder(stream)
    values, _lines = decoder.read_page(page)
    if any(not isinstance(value, dict) for value in values):
        _fail("Manifest page contains a non-object record")
    records = [dict(value) for value in values]
    sequence = [("records", record) for record in records]
    unbounded = output_bytes is None
    result: dict[str, object] = {
        "operation": "page",
        "page": decoder.directory.entry(page),
        "records": records,
        "returned": len(records),
        "truncated": False,
        "complete": True,
        "limit": len(records) if unbounded else limit,
        "verification_scope": "PAGE_ONLY",
        "structural_scope": "DIRECTORY_AND_PAGE",
        "payload_scope": "NONE",
    }
    return _finish_navigation_result(
        result, sequence, ("records",), operation="page", parameters={"page": page},
        archive_ids=[_navigation_archive_id(decoder)], cursor=cursor,
        output_bytes=output_bytes, limit=limit,
    )


_BATCH_KEYS = {
    "grep-count": ("files",),
    "grep-context": ("contexts", "skipped"),
    "outline": ("sections",),
    "tree": ("entries",),
    "grep": ("matches", "skipped"),
    "extract-lines": ("lines",),
    "pages": ("pages",),
    "page": ("records",),
    "find": (),
    "info": (),
}
_BATCH_OPTIONS = {
    "grep-count": {"query", "path", "extensions", "encoding", "max_bytes", "max_postings"},
    "grep-context": {"query", "before", "after", "path", "extensions", "encoding", "max_bytes", "max_postings"},
    "outline": {"path", "encoding", "max_marker_chars"},
    "tree": {"path", "depth"},
    "grep": {"query", "path", "extensions", "max_line_chars", "max_output_chars",
             "max_bytes", "max_postings", "encoding"},
    "extract-lines": {"path", "start", "end", "ranges", "max_output_chars", "encoding", "max_bytes"},
    "pages": {"offset", "limit"},
    "page": {"page"},
    "find": {"path"},
    "info": set(),
}


def _batch_options(spec: Mapping[str, object], operation: str) -> dict[str, object]:
    unknown = set(spec) - _BATCH_OPTIONS[operation] - {"op", "id"}
    if unknown:
        _fail(f"Unsupported batch option(s) for {operation}: {', '.join(sorted(unknown))}")
    return {key: value for key, value in spec.items() if key not in ("op", "id")}


def _batch_invoke(
    stream: BinaryIO,
    spec: Mapping[str, object],
    operation: str,
    remaining_bytes: int,
) -> dict[str, object]:
    options = _batch_options(spec, operation)
    if operation in ("grep-count", "grep-context", "grep"):
        requested = options.get("max_bytes", remaining_bytes)
        if type(requested) is not int:
            _fail("Batch max_bytes must be an integer")
        options["max_bytes"] = min(requested, remaining_bytes)
    if operation == "grep-count":
        return grep_count_cold(stream, output_bytes=None, **options)
    if operation == "grep-context":
        return grep_context_cold(stream, output_bytes=None, **options)
    if operation == "grep":
        return grep_cold(stream, output_bytes=None, **options)
    if operation == "outline":
        return outline_cold(stream, output_bytes=None, **options)
    if operation == "tree":
        return tree_cold(stream, output_bytes=None, **options)
    if operation == "extract-lines":
        return extract_lines_cold(stream, output_bytes=None, **options)
    if operation == "pages":
        return _pages_cold_unbounded(stream, **options)
    if operation == "page":
        return _page_cold_unbounded(stream, **options)
    if operation == "find":
        return find_cold(stream, **options)
    if operation == "info":
        return info_cold(stream)
    _fail(f"Operation is not admitted in batch: {operation}")
    raise AssertionError("unreachable")


def _batch_error(operation_index: int, identifier: object, operation: object, exc: Exception) -> dict[str, object]:
    detail = str(exc)
    truncated = len(detail) > 512
    return {
        "kind": "error", "operation": operation_index, "id": identifier, "op": operation,
        "error": {
            "type": exc.__class__.__name__,
            "detail": detail[:512],
            "detail_truncated": truncated,
        },
    }


def _batch_summary(result: Mapping[str, object], keys: tuple[str, ...]) -> dict[str, object]:
    """Retain identifying and aggregate fields, not repeated scope or verification metadata."""
    allowed = {
        "query", "filters", "path", "status", "detail", "encoding", "total_matches",
        "files_with_matches", "files_selected", "files_skipped", "skipped_by_status",
        "skipped_details", "context_blocks", "section_count", "structure_status", "line_count", "size",
        "sha256", "total", "offset", "page", "selected_lines", "total_lines", "ranges",
        "summary",
    }
    summary = {key: value for key, value in result.items() if key in allowed and key not in keys}
    for key in ("filters", "skipped_details"):
        if summary.get(key) == {}:
            summary.pop(key)
    nested = result.get("summary")
    if isinstance(nested, dict):
        summary["summary"] = {
            key: value for key, value in nested.items()
            if key not in {
                "segments_decoded", "bytes_decoded", "bytes_required", "output_chars",
                "content_chars_total", "matches_returned", "skipped_returned", "files_scanned",
            }
        }
    return summary


def batch_cold(
    stream: BinaryIO,
    operations: Iterable[Mapping[str, object]],
    *,
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_default"],
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
    limit: int = NAVIGATION_LIMITS["page_records_default"],
) -> dict[str, object]:
    """Execute a bounded data-only allowlist and paginate flattened result records."""
    if isinstance(operations, (str, bytes)):
        _fail("Batch operations must be an iterable of objects")
    specs = list(operations)
    if not 1 <= len(specs) <= NAVIGATION_LIMITS["batch_operations_max"]:
        _fail("Invalid batch operation count")
    max_bytes = _navigation_limit(max_bytes, "batch byte limit", NAVIGATION_LIMITS["scan_bytes_max"])
    try:
        operations_json = json.dumps(
            specs, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8", errors="strict")
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ColdArchiveError("Batch operations are not strict JSON") from exc
    if len(operations_json) > NAVIGATION_LIMITS["batch_operations_bytes_max"]:
        _fail("Batch operation description exceeds its byte limit")
    for spec in specs:
        if not isinstance(spec, Mapping) or not isinstance(spec.get("op"), str):
            _fail("Each batch operation must be an object with a string op")
        if any(not isinstance(key, str) for key in spec):
            _fail("Batch operation field names must be strings")
        identifier = spec.get("id")
        if identifier is not None and (
            not isinstance(identifier, str) or not identifier or len(identifier) > 128
            or any(_unicode_category(char) in ("Cc", "Cf") for char in identifier)
        ):
            _fail("Invalid batch operation id")

    decoder = _Decoder(stream)
    archive_id = _navigation_archive_id(decoder)
    remaining = min(max_bytes, decoder.limits["verify_bytes"])
    byte_budget = remaining
    operation_results: list[dict[str, object]] = []
    records: list[dict[str, object]] = []
    sequence: list[tuple[str, dict[str, object]]] = []
    operation_errors = 0
    aborted = False
    for operation_index, spec in enumerate(specs):
        assert isinstance(spec, Mapping)
        operation = str(spec["op"])
        identifier = spec.get("id")
        operation_result: dict[str, object] = {
            "index": operation_index, "id": identifier, "op": operation,
        }
        operation_results.append(operation_result)
        if aborted:
            error = _batch_error(
                operation_index, identifier, operation,
                NavigationResourceError("Operation not run after the batch resource limit was reached"),
            )
            operation_result["status"] = "not-run"
            operation_result["error"] = error["error"]
            operation_errors += 1
            continue
        try:
            if operation not in _BATCH_KEYS:
                _fail(f"Operation is not admitted in batch: {operation}")
            if remaining == 0 and operation in (
                "grep-count", "grep-context", "grep", "outline", "extract-lines",
            ):
                _resource_fail("Batch byte limit exhausted before this operation")
            if operation in ("outline", "extract-lines") and isinstance(spec.get("path"), str):
                logical = _find_logical(decoder, str(spec["path"]))
                index = decoder.index
                assert index is not None
                required = int(index.logical_sizes[logical])
                if required > remaining:
                    _resource_fail(
                        f"Batch operation requires {required} logical bytes, "
                        f"exceeding the remaining limit {remaining}"
                    )
            result = _batch_invoke(stream, spec, operation, remaining)
            keys = _BATCH_KEYS[operation]
            operation_result["status"] = "ok"
            operation_result["summary"] = _batch_summary(result, keys)
            for key in keys:
                values = result[key]
                assert isinstance(values, list)
                for record in values:
                    assert isinstance(record, dict)
                    item = {"op": operation_index, "key": key, "record": record}
                    records.append(item)
                    sequence.append(("results", item))
            consumed = 0
            summary_values = result.get("summary")
            if isinstance(summary_values, dict) and "bytes_decoded" in summary_values:
                consumed = int(summary_values["bytes_decoded"])
            else:
                verification = result.get("verification")
                if isinstance(verification, dict):
                    consumed = int(verification.get("bytes_decoded", 0))
            remaining = max(0, remaining - consumed)
        except NavigationResourceError as exc:
            error = _batch_error(operation_index, identifier, operation, exc)
            operation_result["status"] = "resource-error"
            operation_result["error"] = error["error"]
            operation_errors += 1
            aborted = True
            remaining = 0
        except (ColdArchiveError, OSError, ValueError, TypeError) as exc:
            error = _batch_error(operation_index, identifier, operation, exc)
            operation_result["status"] = "error"
            operation_result["error"] = error["error"]
            operation_errors += 1
        if len(sequence) > NAVIGATION_LIMITS["batch_records_max"]:
            _resource_fail("Batch absolute result record limit exceeded")

    result: dict[str, object] = {
        "operation": "batch",
        "operation_count": len(specs),
        "operation_errors": operation_errors,
        "operations": operation_results,
        "results": records,
        "allowed_operations": sorted(_BATCH_KEYS),
        "execution": "DATA_ONLY_ALLOWLIST_NO_ARCHIVE_CODE",
        "result_item_model": "OP_INDEX_KEY_RECORD",
        "limits": {
            "operations": len(specs), "bytes_requested": max_bytes,
            "bytes_effective": byte_budget, "bytes_remaining": remaining,
        },
    }
    result.update(_navigation_scope("MIXED_READ_ONLY", "MIXED_READ_ONLY"))
    return _finish_navigation_result(
        result, sequence, ("results",), operation="batch",
        parameters={"operations": specs}, archive_ids=[archive_id],
        cursor=cursor, output_bytes=output_bytes, limit=limit,
    )


def _navigation_json_output(value: object) -> bytes:
    """JSON for arbitrary text; canonical archive JSON rules remain unchanged."""
    rendered = json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    )
    return rendered.encode("utf-8", errors="strict") + b"\n"


def _navigation_range_arg(value: str) -> tuple[int, int]:
    parts = value.split(":")
    if len(parts) != 2 or any(re.fullmatch(r"[0-9]+", item) is None for item in parts):
        raise argparse.ArgumentTypeError("range must have the form N:M")
    return int(parts[0]), int(parts[1])


def _navigation_operations_arg(value: str) -> object:
    try:
        parsed = json.loads(
            value, object_pairs_hook=_strict_object,
            parse_float=_reject_json_number, parse_constant=_reject_json_number,
        )
    except ColdArchiveError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise ColdArchiveError("Malformed batch JSON") from exc
    if isinstance(parsed, dict) and set(parsed) == {"operations"}:
        parsed = parsed["operations"]
    if not isinstance(parsed, list):
        _fail("Batch JSON must be an array or an object containing only operations")
    return parsed


def _json_output(value: object) -> bytes:
    return _canonical_json(value) + b"\n"


def level_index_cold(stream: BinaryIO) -> dict[str, object]:
    """Read the integrity-protected internal index, if present."""
    if _is_cold2(stream):
        from . import cold_codec_v2
        reader = cold_codec_v2.Reader(stream)
        descriptor = reader.root.get("structure_index")
        if descriptor is None:
            return {"level": "L3", "schema": None, "files": None, "files_enumerated": False}
        return {
            "level": "L4", "schema": descriptor["schema"],
            "analyzer_version": descriptor["analyzer_version"],
            "files": None, "files_enumerated": False,
            "file_count": descriptor["source_files"],
            "coverage": descriptor["coverage"],
            "completeness": descriptor["completeness"],
            "storage": "PAGINATED_MERKLE_TREES",
        }
    from .cold_levels import INDEX_PATH, read_index
    try:
        data = extract_cold(stream, INDEX_PATH)
    except ColdArchiveError as exc:
        # Only absence of the reserved path is interpreted as an old L3 archive.
        if "not found" in str(exc).lower() or "not present" in str(exc).lower() or "unknown path" in str(exc).lower():
            return {"level": "L3", "schema": None, "files": []}
        raise
    return read_index(data)


def _l4_index_context(stream: BinaryIO) -> tuple[_Decoder, dict[str, object]]:
    """Load L4 metadata and bind it to the verified archive manifest."""
    from .cold_levels import INDEX_PATH, is_cold_metadata_path
    from .cold_structure import SCHEMA, validate_association
    decoder = _Decoder(stream)
    archive_index = decoder.validate_structure()
    inventory: dict[str, dict[str, object]] = {}
    for logical in range(archive_index.logical_count):
        path = archive_index.logical_paths[logical]
        if is_cold_metadata_path(path):
            continue
        inventory[path] = {
            "size": int(archive_index.logical_sizes[logical]),
            "sha256": archive_index.logical_hashes[logical].hex(),
        }
    index = level_index_cold(stream)
    if index.get("schema") != SCHEMA:
        raise ValueError("Command requires a DUMP-COLD-L4-STRUCTURE/1 archive")
    validate_association(index, inventory)
    return decoder, index


def _l4_offset(offset: int) -> int:
    if type(offset) is not int or not 0 <= offset <= 50000:
        raise ValueError("Invalid COLD index pagination")
    return offset


def _cold2_reader_archive_id(reader: object) -> str:
    digest = hashlib.sha256(b"DUMP-COLD-NAVIGATION-COLD2\x00")
    digest.update(_cold2_metadata_json(reader.root))
    return digest.hexdigest()


def _cold2_public_record(record: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in record.items() if not key.startswith("_")}


def _finish_cold2_navigation(
    result: dict[str, object],
    sequence: Iterable[tuple[str, Mapping[str, object]]],
    keys: tuple[str, ...],
    *,
    operation: str,
    parameters: object,
    archive_id: str,
    cursor: object,
    output_bytes: int | None,
    limit: int,
    initial_offset: int = 0,
    total_records: int | None = None,
) -> dict[str, object]:
    """Paginate a lazy record stream under the legacy UTF-8 JSON contract."""
    request_id = _navigation_request_id(operation, parameters, [archive_id])
    result = dict(result)
    result["navigation_version"] = NAVIGATION_VERSION
    iterator = iter(sequence)
    if output_bytes is None:
        if cursor is not None:
            _fail("Navigation cursor requires an output byte budget")
        start = _navigation_nonnegative(initial_offset, "initial offset", UINT64_MAX)
        for _ in range(start):
            if next(iterator, None) is None:
                _fail("Navigation offset is past the result set")
        accepted: list[tuple[str, Mapping[str, object]]] = []
        counts = {key: 0 for key in keys}
        for key, record in iterator:
            accepted.append((key, record))
            counts[key] += 1
        for key in keys:
            result[key] = [
                _cold2_public_record(record) for candidate, record in accepted if candidate == key
            ]
        returned = len(accepted)
        result["returned"] = returned
        result["offset"] = start
        result["has_more"] = False
        result["next_offset"] = None
        result["truncated"] = False
        result["complete"] = True
        result["request_id"] = request_id
        if operation == "symbols":
            result["total"] = counts.get("matches", 0)
            result["total_enumerated"] = True
        elif operation == "symbol":
            result["total_matches"] = counts.get("matches", 0)
            result["total_enumerated"] = True
        if operation == "symbol":
            result["source_bytes_verified"] = sum(
                int(record.get("_verified_bytes", 0)) for key, record in accepted if key == "matches"
            )
        return result

    budget = _navigation_output_bytes(output_bytes)
    assert budget is not None
    limit = _navigation_limit(limit, "page record limit", NAVIGATION_LIMITS["page_records_max"])
    start = _navigation_cursor(cursor, request_id) if cursor is not None else _navigation_nonnegative(
        initial_offset, "initial offset", UINT64_MAX,
    )
    for _ in range(start):
        if next(iterator, None) is None:
            _fail("Navigation cursor is past the result set")
    pending = next(iterator, None)

    def render(
        accepted: list[tuple[str, Mapping[str, object]]], end: int,
        following: object,
    ) -> tuple[dict[str, object], int]:
        page = dict(result)
        for key in keys:
            page[key] = [
                _cold2_public_record(record) for candidate, record in accepted if candidate == key
            ]
        returned = end - start
        has_more = following is not None
        omitted = total_records - end if total_records is not None else int(has_more)
        next_cursor = _navigation_next_cursor(request_id, end) if has_more else None
        page["returned"] = returned
        page["limit"] = limit
        page["offset"] = start
        page["has_more"] = has_more
        page["next_offset"] = end if has_more else None
        page["truncated"] = has_more
        page["complete"] = not has_more
        page["truncation_reasons"] = (
            ["result-limit" if returned >= limit else "output-bytes"] if has_more else []
        )
        if operation == "symbols" and total_records is not None:
            page["total"] = total_records
        if operation == "symbol" and total_records is not None:
            page["total_matches"] = total_records
        if operation == "symbol":
            page["source_bytes_verified"] = sum(
                int(record.get("_verified_bytes", 0)) for key, record in accepted if key == "matches"
            )
        page["output"] = {
            "unit": "UTF8_JSON_BYTES_ALL_LF", "budget_bytes": budget,
            "limit": limit, "cursor": start, "total_records": total_records,
            "total_enumerated": total_records is not None,
            "returned": returned, "omitted": omitted,
            "omitted_exact": total_records is not None,
            "next_cursor": next_cursor, "complete": not has_more,
        }
        rendered = _navigation_json_output(page)
        return page, len(rendered)

    accepted = []
    end = start
    _base, base_size = render(accepted, end, pending)
    if base_size > budget:
        _fail(f"Output budget {budget} cannot contain the navigation envelope ({base_size} bytes)")
    while pending is not None:
        key, record = pending
        following = next(iterator, None)
        candidate = accepted + [(key, record)]
        page, size = render(candidate, end + 1, following)
        if size > budget:
            if not accepted:
                _fail(
                    f"Output budget {budget} cannot contain complete record {end} "
                    f"and its envelope ({size} bytes)"
                )
            return render(accepted, end, pending)[0]
        accepted = candidate
        end += 1
        pending = following
        if len(accepted) >= limit or pending is None:
            return page
    return render(accepted, end, None)[0]


def _cold2_structure_navigation(
    stream: BinaryIO, path: str, *, limit: int, offset: int,
    cursor: object, output_bytes: int | None,
) -> dict[str, object]:
    from . import cold_codec_v2
    from .cold_structure_v2 import structure_file, iter_symbols
    reader = cold_codec_v2.Reader(stream)
    entry = structure_file(reader, path)
    result: dict[str, object] = {
        "operation": "structure", "path": path, "elements": [],
        "total": int(entry["symbol_count"]), "returned": 0, "limit": limit,
        "hierarchy": "PREORDER_DEPTH", "file": entry,
        "completeness": "NOT_GUARANTEED",
        "warning": "Recognized constructs only; absence does not prove absence from source.",
        "index_association": entry["index_association"],
        "payload_scope": "INDEX_ONLY", "source_payload_scope": "NONE",
        "truncated": False, "complete": True,
    }
    return _finish_cold2_navigation(
        result, (("elements", record) for record in iter_symbols(reader, path=path)),
        ("elements",), operation="structure", parameters={"path": path},
        archive_id=_cold2_reader_archive_id(reader), cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
        total_records=int(entry["symbol_count"]),
    )


def _cold2_symbols_navigation(
    stream: BinaryIO, query: str, *, path: str | None,
    kinds: Iterable[str], limit: int, offset: int,
    cursor: object, output_bytes: int | None,
) -> dict[str, object]:
    from . import cold_codec_v2
    from .cold_structure_v2 import iter_symbols
    reader = cold_codec_v2.Reader(stream)
    kind_tuple = tuple(kinds)
    descriptor = reader.root["structure_index"]
    result: dict[str, object] = {
        "operation": "symbols", "query": query,
        "filters": {key: value for key, value in ({"path": path, "kinds": list(kind_tuple)}).items()
                    if value not in (None, [])},
        "matches": [], "total": None, "total_enumerated": False,
        "returned": 0, "limit": limit, "coverage": descriptor["coverage"],
        "completeness": "NOT_GUARANTEED",
        "warning": "Recognized constructs only; absence does not prove absence from source.",
        "index_association": "PAGINATED_INDEX", "stable_references": True,
        "payload_scope": "INDEX_ONLY", "source_payload_scope": "NONE",
        "truncated": False, "complete": True,
    }
    return _finish_cold2_navigation(
        result,
        (("matches", record) for record in iter_symbols(
            reader, path=path, query=query, kinds=kind_tuple,
        )),
        ("matches",), operation="symbols",
        parameters={"query": query, "path": path, "kinds": list(kind_tuple)},
        archive_id=_cold2_reader_archive_id(reader), cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
    )


def _cold2_symbol_sequence(
    reader: object, query: str, *, path: str | None,
    kinds: tuple[str, ...], include_code: bool, maximum_bytes: int,
) -> Iterator[tuple[str, Mapping[str, object]]]:
    from .cold_structure_v2 import iter_symbols, symbol_by_id
    selected = {kind.casefold() for kind in kinds}
    if query.startswith("l4:"):
        try:
            record = symbol_by_id(reader, query)
        except ValueError as exc:
            if "locator not found" in str(exc):
                matches = iter(())
            else:
                raise
        else:
            if path is not None and record["path"] != path or selected and record["kind"].casefold() not in selected:
                matches = iter(())
            else:
                matches = iter((record,))
    else:
        matches = iter_symbols(reader, path=path, query=query, kinds=kinds, exact=True)
    consumed = 0
    for symbol in matches:
        source = reader.file(symbol["path"])
        first_byte = int(symbol["byte_start"])
        last_byte = int(symbol["byte_end"])
        length = last_byte - first_byte
        boundary_bytes = int(first_byte > 0) + int(last_byte < int(source["size"]))
        required = length + boundary_bytes
        if required > maximum_bytes - consumed:
            _resource_fail("Symbol source byte limit exceeded; narrow the query or path")
        if first_byte > 0:
            prefix = b"".join(reader.iter_range(symbol["path"], first_byte - 1, 1))
            if prefix not in (b"\r", b"\n"):
                _fail("L4 symbol byte range does not start at a source line")
        raw = b"".join(reader.iter_range(symbol["path"], first_byte, length))
        if last_byte < int(source["size"]) and (not raw or raw[-1] not in b"\r\n"):
            _fail("L4 symbol byte range does not end at a source line")
        consumed += required
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise ColdArchiveError("Symbol source range is not strict UTF-8") from exc
        lines = list(_navigation_lines(text))
        expected_lines = int(symbol["line_end"]) - int(symbol["line_start"]) + 1
        if len(lines) != expected_lines:
            _fail("L4 symbol line and byte locators disagree")
        record = dict(symbol)
        record.update({
            "position_verified": True, "source_sha256": source["sha256"],
            "source_size": source["size"],
            "index_association": "VERIFIED_AGAINST_SOURCE_PAYLOAD_RANGE",
            "_verified_bytes": required,
        })
        yield "matches", record
        if include_code:
            for line_offset, (line, ending) in enumerate(lines):
                yield "code", {
                    "symbol_id": symbol["id"], "path": symbol["path"],
                    "qualified_name": symbol["qualified_name"],
                    "line": int(symbol["line_start"]) + line_offset,
                    "text": line, "ending": ending,
                }


def _cold2_symbol_navigation(
    stream: BinaryIO, query: str, *, path: str | None,
    kinds: Iterable[str], include_code: bool, max_bytes: int,
    limit: int, offset: int, cursor: object, output_bytes: int | None,
) -> dict[str, object]:
    from . import cold_codec_v2
    if not isinstance(query, str) or not query or "\n" in query or "\r" in query:
        _fail("Symbol query must be a nonempty single-line string")
    if len(query) > NAVIGATION_LIMITS["query_chars_max"]:
        _fail("Symbol query exceeds its character limit")
    kind_tuple = tuple(kinds)
    if any(not isinstance(kind, str) or not kind for kind in kind_tuple):
        _fail("Symbol kind filters must be nonempty strings")
    maximum_bytes = _navigation_limit(max_bytes, "symbol source byte limit", NAVIGATION_LIMITS["scan_bytes_max"])
    reader = cold_codec_v2.Reader(stream)
    result: dict[str, object] = {
        "operation": "symbol", "query": query,
        "filters": {key: value for key, value in ({"path": path, "kinds": list(kind_tuple)}).items()
                    if value not in (None, [])},
        "matches": [], "code": [], "total_matches": None, "total_enumerated": False,
        "returned": 0, "limit": limit, "code_requested": include_code,
        "code_model": "ORIGINAL_LINES_WITH_EXACT_TERMINATORS_AFTER_EACH_MATCH" if include_code else "NOT_REQUESTED",
        "source_bytes_verified": 0, "completeness": "NOT_GUARANTEED",
        "warning": "Exact name, qualified name or stable identifier; homonyms are separate records.",
        "payload_scope": "SELECTIVE_SOURCE_RANGE_VERIFIED",
        "truncated": False, "complete": True,
    }
    parameters = {
        "query": query, "path": path, "kinds": list(kind_tuple),
        "code": include_code, "max_bytes": maximum_bytes,
    }
    return _finish_cold2_navigation(
        result,
        _cold2_symbol_sequence(
            reader, query, path=path, kinds=kind_tuple,
            include_code=include_code, maximum_bytes=maximum_bytes,
        ),
        ("matches", "code"), operation="symbol", parameters=parameters,
        archive_id=_cold2_reader_archive_id(reader), cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
    )


def structure_cold(
    stream: BinaryIO,
    path: str,
    *,
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Return a deterministic preorder hierarchy without reading source payloads."""
    if _is_cold2(stream):
        return _cold2_structure_navigation(
            stream, path, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    from .cold_structure import structure_symbols
    decoder, index = _l4_index_context(stream)
    entry, records = structure_symbols(index, path)
    sequence = [("elements", record) for record in records]
    result: dict[str, object] = {
        "operation": "structure", "path": path, "elements": records,
        "total": len(records), "returned": len(records), "limit": limit,
        "hierarchy": "PREORDER_DEPTH", "file": {
            key: value for key, value in entry.items() if key != "symbols"
        },
        "completeness": "NOT_GUARANTEED",
        "warning": "Recognized constructs only; absence does not prove absence from source.",
        "index_association": "VERIFIED_AGAINST_MANIFEST",
        "payload_scope": "INDEX_ONLY", "source_payload_scope": "NONE",
        "truncated": False, "complete": True,
    }
    return _finish_navigation_result(
        result, sequence, ("elements",), operation="structure", parameters={"path": path},
        archive_ids=[_navigation_archive_id(decoder)], cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
    )


def symbols_cold(
    stream: BinaryIO,
    query: str = "",
    *,
    path: str | None = None,
    kinds: Iterable[str] = (),
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Search L4 symbols by name, exact source path and repeatable kind filter."""
    if _is_cold2(stream):
        return _cold2_symbols_navigation(
            stream, query, path=path, kinds=kinds, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    from .cold_structure import SCHEMA, select_symbols
    decoder = _Decoder(stream)
    archive_id = _navigation_archive_id(decoder)
    index = level_index_cold(stream)
    kind_tuple = tuple(kinds)
    if any(not isinstance(kind, str) or not kind for kind in kind_tuple):
        _fail("Symbol kind filters must be nonempty strings")
    if index.get("schema") == SCHEMA:
        _decoder, index = _l4_index_context(stream)
        matches = select_symbols(index, query, path=path, kinds=kind_tuple)
        association = "VERIFIED_AGAINST_MANIFEST"
        stable_references = True
        coverage = index.get("coverage", {})
    else:
        # Read-only compatibility for preliminary L5/L6 archives. These records
        # predate stable L4 identifiers and are never presented as L4 results.
        if index.get("level") == "L3":
            _fail("Archive does not contain structural index data")
        folded = query.casefold()
        selected = {kind.casefold() for kind in kind_tuple}
        matches = []
        for entry in index["files"]:
            if path is not None and entry["path"] != path:
                continue
            for symbol in entry.get("symbols", []):
                if selected and str(symbol.get("kind", "")).casefold() not in selected:
                    continue
                if folded and folded not in str(symbol.get("name", "")).casefold():
                    continue
                matches.append({"path": entry["path"], **symbol})
        association = "LEGACY_INDEX_ONLY"
        stable_references = False
        coverage = {}
    sequence = [("matches", record) for record in matches]
    result: dict[str, object] = {
        "operation": "symbols", "query": query,
        "filters": {key: value for key, value in ({"path": path, "kinds": list(kind_tuple)}).items()
                    if value not in (None, [])},
        "matches": matches, "total": len(matches), "returned": len(matches), "limit": limit,
        "coverage": coverage, "completeness": "NOT_GUARANTEED",
        "warning": "Recognized constructs only; absence does not prove absence from source.",
        "index_association": association, "stable_references": stable_references,
        "payload_scope": "INDEX_ONLY", "source_payload_scope": "NONE",
        "truncated": False, "complete": True,
    }
    return _finish_navigation_result(
        result, sequence, ("matches",), operation="symbols",
        parameters={"query": query, "path": path, "kinds": list(kind_tuple)},
        archive_ids=[archive_id], cursor=cursor, output_bytes=output_bytes,
        limit=limit, initial_offset=_l4_offset(offset),
    )


def symbol_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    kinds: Iterable[str] = (),
    include_code: bool = False,
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_default"],
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Resolve stable symbols and verify their intervals against original bytes."""
    if _is_cold2(stream):
        return _cold2_symbol_navigation(
            stream, query, path=path, kinds=kinds, include_code=include_code,
            max_bytes=max_bytes, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    from .cold_structure import file_entry, select_symbols
    if not isinstance(query, str) or not query or "\n" in query or "\r" in query:
        _fail("Symbol query must be a nonempty single-line string")
    if len(query) > NAVIGATION_LIMITS["query_chars_max"]:
        _fail("Symbol query exceeds its character limit")
    kind_tuple = tuple(kinds)
    if any(not isinstance(kind, str) or not kind for kind in kind_tuple):
        _fail("Symbol kind filters must be nonempty strings")
    maximum_bytes = _navigation_limit(max_bytes, "symbol source byte limit", NAVIGATION_LIMITS["scan_bytes_max"])
    decoder, index = _l4_index_context(stream)
    matches = select_symbols(index, query, path=path, kinds=kind_tuple, exact=True)
    cache: dict[str, tuple[list[tuple[str, str]], dict[str, object], dict]] = {}
    consumed = 0
    sequence: list[tuple[str, dict[str, object]]] = []
    verified_matches: list[dict[str, object]] = []
    code_records: list[dict[str, object]] = []
    for symbol in matches:
        source_path = str(symbol["path"])
        if source_path not in cache:
            data, verification = _extract_with_report(decoder, source_path)
            consumed = _add(consumed, len(data))
            if consumed > maximum_bytes:
                _resource_fail("Symbol source byte limit exceeded; narrow the query or path")
            entry = file_entry(index, source_path)
            if verification["sha256"] != entry["sha256"] or verification["size"] != entry["size"]:
                _fail("L4 symbol source does not match its indexed digest")
            decoded = _decode_navigation_text(data, "utf-8")
            if decoded["status"] != "ok":
                _fail(f"Symbol source is not strict UTF-8 text: {source_path}")
            lines = list(_navigation_lines(str(decoded["text"])))
            cache[source_path] = (lines, verification, entry)
        lines, verification, _entry = cache[source_path]
        first = int(symbol["line_start"])
        last = int(symbol["line_end"])
        if first < 1 or last < first or last > len(lines):
            _fail(f"L4 symbol interval is outside the original source: {symbol['id']}")
        record = dict(symbol)
        record.update({
            "position_verified": True, "source_sha256": verification["sha256"],
            "source_size": verification["size"], "source_lines": len(lines),
            "index_association": "VERIFIED_AGAINST_SOURCE_PAYLOAD",
        })
        verified_matches.append(record)
        sequence.append(("matches", record))
        if include_code:
            for line_number in range(first, last + 1):
                text, ending = lines[line_number - 1]
                code = {
                    "symbol_id": symbol["id"], "path": source_path,
                    "qualified_name": symbol["qualified_name"], "line": line_number,
                    "text": text, "ending": ending,
                }
                code_records.append(code)
                sequence.append(("code", code))
    result: dict[str, object] = {
        "operation": "symbol", "query": query,
        "filters": {key: value for key, value in ({"path": path, "kinds": list(kind_tuple)}).items()
                    if value not in (None, [])},
        "matches": verified_matches, "code": code_records,
        "total_matches": len(verified_matches), "returned": len(sequence), "limit": limit,
        "code_requested": include_code,
        "code_model": "ORIGINAL_LINES_WITH_EXACT_TERMINATORS_AFTER_EACH_MATCH" if include_code else "NOT_REQUESTED",
        "source_bytes_verified": consumed, "completeness": "NOT_GUARANTEED",
        "warning": "Exact name, qualified name or stable identifier; homonyms are separate records.",
        "payload_scope": "SELECTIVE_SOURCE_VERIFIED", "truncated": False, "complete": True,
    }
    return _finish_navigation_result(
        result, sequence, ("matches", "code"), operation="symbol",
        parameters={"query": query, "path": path, "kinds": list(kind_tuple),
                    "code": include_code, "max_bytes": maximum_bytes},
        archive_ids=[_navigation_archive_id(decoder)], cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
    )


def _l5_graph_context(stream: BinaryIO) -> tuple[_Decoder, dict[str, object], dict[str, object]]:
    """Load L4/L5 metadata and bind both to the verified source inventory."""
    from .cold_levels import INDEX_PATH, GRAPH_PATH, is_cold_metadata_path, read_index
    from .cold_graph import read_graph, validate_association
    from .cold_structure import SCHEMA as STRUCTURE_SCHEMA
    decoder = _Decoder(stream)
    archive_index = decoder.validate_structure()
    inventory: dict[str, dict[str, object]] = {}
    for logical in range(archive_index.logical_count):
        path = archive_index.logical_paths[logical]
        if is_cold_metadata_path(path):
            continue
        inventory[path] = {
            "size": int(archive_index.logical_sizes[logical]),
            "sha256": archive_index.logical_hashes[logical].hex(),
        }
    structure_raw, _structure_report = _extract_with_report(decoder, INDEX_PATH)
    graph_raw, _graph_report = _extract_with_report(decoder, GRAPH_PATH)
    structure = read_index(structure_raw)
    if structure.get("schema") != STRUCTURE_SCHEMA:
        raise ValueError("L5 graph navigation requires the current L4 structural index")
    graph_metadata = json.loads(graph_raw)
    from .cold_partitions import GRAPH_SCHEMAS, PartitionedGraph
    if isinstance(graph_metadata, dict) and graph_metadata.get("schema") in GRAPH_SCHEMAS:
        graph_class = PartitionedGraph
        if graph_metadata.get("schema") == "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/2":
            from .cold_compact import CompactGraph
            graph_class = CompactGraph
        graph = graph_class(
            graph_raw, structure_raw, structure, inventory,
            lambda path: _extract_with_report(decoder, path),
        )
        # Archive requirements may be newer than those of the embedded graph.
        # The decoder already validates archive_decoder_min <= DECODER_VERSION.
        archive_decoder_min = decoder.parse_header().get("decoder_min")
        graph_decoder_min = graph.get("decoder_min")
        if _version_tuple(archive_decoder_min) < _version_tuple(graph_decoder_min):
            raise ValueError("Partitioned graph requires a newer archive decoder")
    else:
        graph = read_graph(graph_raw, structure)
        validate_association(graph, structure, inventory, structure_raw)
    return decoder, structure, graph


def _graph_navigation_result(
    stream: BinaryIO,
    operation: str,
    query: str,
    *,
    path: str | None,
    direction: str,
    depth: int | None,
    relations: Iterable[str],
    resolutions: Iterable[str],
    limit: int,
    offset: int,
    cursor: object,
    output_bytes: int | None,
) -> dict[str, object]:
    decoder, structure, graph = _l5_graph_context(stream)
    if getattr(graph, "is_partitioned", False):
        from .cold_partitions import direct_query, explore_query
    else:
        from .cold_graph import direct_query, explore_query
    relation_tuple = tuple(relations)
    resolution_tuple = tuple(resolutions)
    if operation in ("dependencies", "references"):
        selected = direct_query(
            graph, structure, query, path=path, direction=direction,
            relations=relation_tuple, resolutions=resolution_tuple,
        )
        keys = ("targets", "relations", "unresolved")
    else:
        selected = explore_query(
            graph, structure, query, path=path, direction=direction,
            depth=1 if depth is None else depth,
            relations=relation_tuple, resolutions=resolution_tuple,
        )
        keys = ("targets", "nodes", "relations", "unresolved", "frontier")
    sequence = [(key, record) for key in keys for record in selected[key]]
    parameters = {
        "query": query, "path": path, "direction": direction,
        "depth": depth, "relations": sorted(relation_tuple),
        "resolutions": sorted(resolution_tuple),
    }
    result: dict[str, object] = {
        "operation": operation,
        "query": query,
        "filters": {
            key: value for key, value in {
                "path": path, "direction": direction, "depth": depth,
                "relations": sorted(relation_tuple), "resolutions": sorted(resolution_tuple),
            }.items() if value not in (None, [])
        },
        **{key: selected[key] for key in keys},
        "stats": selected["stats"],
        "returned": len(sequence),
        "limit": limit,
        "graph_coverage": graph["coverage"],
        "graph_storage": "PARTITIONED" if getattr(graph, "is_partitioned", False) else "MONOLITHIC",
        "graph_partial": graph["partial"],
        "graph_truncated": graph["truncated"],
        "graph_limits": graph["limits"],
        "dynamic_coverage": graph["dynamic_coverage"],
        "completeness": "NOT_GUARANTEED",
        "warning": "Static evidence only; absence of an edge is not proof of absence. complete concerns pagination only.",
        "index_association": "VERIFIED_AGAINST_MANIFEST_AND_L4",
        "payload_scope": (
            "PARTITIONED_GRAPH_METADATA_ONLY" if getattr(graph, "is_partitioned", False) else "INDEX_ONLY"
        ),
        "source_payload_scope": "NONE",
        "truncated": False,
        "complete": True,
        "truncation_reasons": [],
    }
    return _finish_navigation_result(
        result, sequence, keys, operation=operation, parameters=parameters,
        archive_ids=[_navigation_archive_id(decoder)], cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
    )


def dependencies_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    direction: str = "outbound",
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Return direct outgoing or incoming typed relations for files or symbols."""
    if direction not in ("outbound", "inbound"):
        raise ValueError("Dependencies direction must be outbound or inbound")
    if _is_cold2(stream):
        from .cold_graph_v2 import graph_navigation_cold2
        return graph_navigation_cold2(
            stream, "dependencies", query, path=path, direction=direction, depth=None,
            relations=relations, resolutions=resolutions, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    from .cold_levels import GRAPH_PATH
    decoder = _Decoder(stream)
    if GRAPH_PATH not in decoder.validate_structure().logical_paths:
        # Read-only compatibility for preliminary archives; new L5 archives never
        # use this unbudgeted legacy representation.
        legacy = _index_command(
            stream, "dependencies", path=query, reverse=direction == "inbound",
            limit=limit, offset=offset,
        )
        legacy["compatibility"] = "LEGACY_READ_ONLY_UNBUDGETED"
        return legacy
    return _graph_navigation_result(
        stream, "dependencies", query, path=path, direction=direction, depth=None,
        relations=relations, resolutions=resolutions, limit=limit, offset=offset,
        cursor=cursor, output_bytes=output_bytes,
    )


def references_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Return direct incoming references and local unresolved evidence."""
    if _is_cold2(stream):
        from .cold_graph_v2 import graph_navigation_cold2
        return graph_navigation_cold2(
            stream, "references", query, path=path, direction="inbound", depth=None,
            relations=relations, resolutions=resolutions, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    return _graph_navigation_result(
        stream, "references", query, path=path, direction="inbound", depth=None,
        relations=relations, resolutions=resolutions, limit=limit, offset=offset,
        cursor=cursor, output_bytes=output_bytes,
    )


def impact_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    direction: str = "inbound",
    depth: int = 1,
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Explore potentially affected direct and indirect components with a bound."""
    if _is_cold2(stream):
        from .cold_graph_v2 import graph_navigation_cold2
        return graph_navigation_cold2(
            stream, "impact", query, path=path, direction=direction, depth=depth,
            relations=relations, resolutions=resolutions, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    return _graph_navigation_result(
        stream, "impact", query, path=path, direction=direction, depth=depth,
        relations=relations, resolutions=resolutions, limit=limit, offset=offset,
        cursor=cursor, output_bytes=output_bytes,
    )


def graph_cold(
    stream: BinaryIO,
    query: str,
    *,
    path: str | None = None,
    direction: str = "both",
    depth: int = 1,
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Return a structured text subset with stable nodes, edges and frontier."""
    if _is_cold2(stream):
        from .cold_graph_v2 import graph_navigation_cold2
        return graph_navigation_cold2(
            stream, "graph", query, path=path, direction=direction, depth=depth,
            relations=relations, resolutions=resolutions, limit=limit, offset=offset,
            cursor=cursor, output_bytes=output_bytes,
        )
    return _graph_navigation_result(
        stream, "graph", query, path=path, direction=direction, depth=depth,
        relations=relations, resolutions=resolutions, limit=limit, offset=offset,
        cursor=cursor, output_bytes=output_bytes,
    )


# L5 indexed context uses a stateless, request-bound cursor over windows of
# ranked direct source candidates. Legacy L6 keeps its v1 record-offset cursor.
_L5_CONTEXT_CURSOR_PREFIX = "l5c2:"
_L5_CONTEXT_MAX_CURSOR_BYTES = 2048


def _l5_context_cursor(request_id: str, candidate_start: int, record_start: int) -> str:
    payload = _canonical_json({
        "version": 2, "request_id": request_id,
        "candidate_start": candidate_start, "record_start": record_start,
    })
    checksum = hashlib.sha256(b"DUMP-COLD-L5-CONTEXT-CURSOR/2\x00" + payload).digest()
    return _L5_CONTEXT_CURSOR_PREFIX + base64.urlsafe_b64encode(payload + checksum).decode("ascii").rstrip("=")


def _read_l5_context_cursor(value: object, request_id: str, window_size: int) -> tuple[int, int]:
    if value is None:
        return 0, 0
    if not isinstance(value, str) or not value.startswith(_L5_CONTEXT_CURSOR_PREFIX):
        _fail("Invalid L5 context cursor")
    token = value[len(_L5_CONTEXT_CURSOR_PREFIX):]
    if len(token) > _L5_CONTEXT_MAX_CURSOR_BYTES or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        _fail("Invalid L5 context cursor encoding")
    try:
        encoded = base64.urlsafe_b64decode(token + "=" * ((-len(token)) % 4))
        if len(encoded) < 33 or base64.urlsafe_b64encode(encoded).decode("ascii").rstrip("=") != token:
            _fail("Noncanonical L5 context cursor")
        raw, checksum = encoded[:-32], encoded[-32:]
        if hashlib.sha256(b"DUMP-COLD-L5-CONTEXT-CURSOR/2\x00" + raw).digest() != checksum:
            _fail("L5 context cursor checksum mismatch")
        payload = json.loads(raw)
        if not isinstance(payload, dict) or raw != _canonical_json(payload):
            _fail("Noncanonical L5 context cursor payload")
        if payload.get("version") != 2 or payload.get("request_id") != request_id:
            _fail("L5 context cursor does not match this request and archive")
        start, row = payload.get("candidate_start"), payload.get("record_start")
        if (type(start) is not int or type(row) is not int or start < 0 or row < 0
                or start > UINT64_MAX or row > UINT64_MAX or start % window_size):
            _fail("L5 context cursor position is invalid")
        return start, row
    except (ValueError, TypeError, UnicodeError, OverflowError) as exc:
        if isinstance(exc, ColdArchiveError):
            raise
        raise ColdArchiveError("Invalid L5 context cursor") from exc


def _budget_l5_context_window(
    result: dict[str, object], items: list[dict], *, request_id: str,
    candidate_start: int, candidate_end: int, candidate_total: int,
    record_start: int, output_bytes: int, limit: int,
) -> dict[str, object]:
    """Byte-exact whole-record page with continuation across candidate windows."""
    budget = _navigation_output_bytes(output_bytes)
    assert budget is not None
    limit = _navigation_limit(limit, "context record limit", NAVIGATION_LIMITS["page_records_max"])
    if record_start > len(items):
        _fail("L5 context cursor is past the current candidate window")
    if candidate_end < candidate_total:
        next_window = candidate_end
    else:
        next_window = None

    def render(end: int) -> tuple[dict[str, object], int]:
        window_more = end < len(items)
        pending = window_more or next_window is not None
        next_cursor = (
            _l5_context_cursor(request_id, candidate_start, end) if window_more
            else _l5_context_cursor(request_id, next_window, 0)
            if next_window is not None else None
        )
        page = dict(result)
        page["items"] = items[record_start:end]
        page["returned"] = end - record_start
        page["next_cursor"] = next_cursor
        page["complete"] = not pending
        page["truncated"] = pending
        page["truncation_reasons"] = (
            ["result-limit" if end - record_start >= limit else "output-bytes"]
            if window_more else ["pending-direct-candidates"] if pending else []
        )
        page["offset"] = record_start
        page["has_more"] = pending
        page["next_offset"] = end if window_more else None
        page["output"] = {
            "unit": "UTF8_JSON_BYTES_ALL_LF", "budget_bytes": budget, "limit": limit,
            "cursor": record_start, "candidate_start": candidate_start,
            "candidate_end": candidate_end, "candidate_total": candidate_total,
            "window_records": len(items), "returned": end - record_start,
            "window_omitted": len(items) - end, "next_cursor": next_cursor,
            "complete": not pending,
        }
        return page, len(_navigation_json_output(page))

    page, size = render(record_start)
    if size > budget:
        _fail(f"Output budget {budget} cannot contain the L5 context envelope ({size} bytes)")
    if record_start == len(items):
        return page
    first, first_size = render(record_start + 1)
    if first_size > budget:
        _fail(f"Output budget {budget} cannot contain complete L5 context record {record_start} ({first_size} bytes)")
    best = first
    low, high = record_start + 2, min(len(items), record_start + limit)
    while low <= high:
        mid = (low + high) // 2
        candidate, candidate_size = render(mid)
        if candidate_size <= budget:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


def _task_context_cold(
    stream: BinaryIO,
    task: str,
    *,
    direction: str,
    depth: int,
    relations: tuple[str, ...],
    context_lines: int,
    max_bytes: int,
    max_postings: int,
    limit: int,
    offset: int,
    cursor: object,
    output_bytes: int | None,
) -> dict[str, object]:
    """Assemble a budgeted task plan from verified original source slices."""
    from .cold_context import (
        MAX_CONTEXT_LINES, MAX_SCAN_BYTES,
        build_task_context, normalize_task, task_terms,
    )
    from .cold_graph import MAX_EXPLORATION_DEPTH, RELATION_TYPES
    normalized_task = normalize_task(task)
    task_terms(normalized_task)
    if direction not in {"outbound", "inbound", "both"}:
        raise ValueError("L6 context direction must be outbound, inbound or both")
    if type(depth) is not int or not 0 <= depth <= MAX_EXPLORATION_DEPTH:
        raise ValueError(f"L6 context depth must be an integer in 0..{MAX_EXPLORATION_DEPTH}")
    if type(context_lines) is not int or not 0 <= context_lines <= MAX_CONTEXT_LINES:
        raise ValueError(f"L6 context lines must be an integer in 0..{MAX_CONTEXT_LINES}")
    if len(relations) > 32 or any(not isinstance(item, str) or not item for item in relations):
        raise ValueError("Invalid L6 relation filters")
    if any(item not in RELATION_TYPES for item in relations):
        raise ValueError("Unknown L6 relation filter")
    decoder, structure, graph = _l5_graph_context(stream)
    from .cold_levels import CONTEXT_INDEX_PATH, INDEX_PATH, GRAPH_PATH
    archive_index = decoder.validate_structure()
    _validate_product_l5_index_layout(decoder, archive_index)
    indexed = CONTEXT_INDEX_PATH in archive_index.logical_paths
    if indexed:
        from .cold_search import validate_context_index
        from .cold_context import (
            build_indexed_task_context, INDEXED_CONTEXT_WINDOW_FILES,
            MAX_INDEXED_SOURCE_BYTES, MAX_INDEXED_POSTINGS_BUDGET,
        )
        maximum_postings = _navigation_limit(
            max_postings, "L5 indexed posting work budget", MAX_INDEXED_POSTINGS_BUDGET,
        )
        maximum_bytes = _navigation_limit(
            max_bytes, "L5 selected-source byte limit", MAX_INDEXED_SOURCE_BYTES,
        )
        structure_raw, _ = _extract_with_report(decoder, INDEX_PATH)
        graph_raw, _ = _extract_with_report(decoder, GRAPH_PATH)
        context_raw, _ = _extract_with_report(decoder, CONTEXT_INDEX_PATH)
        index = validate_context_index(
            context_raw, structure_raw, graph_raw,
            lambda path: _extract_with_report(decoder, path)[0],
        )
        parameters = {
            "task": normalized_task, "direction": direction, "depth": depth,
            "relations": sorted(set(relations)), "context_lines": context_lines,
            "max_source_bytes": maximum_bytes, "max_postings": maximum_postings,
            "context_index_sha256": hashlib.sha256(context_raw).hexdigest(),
        }
        request_id = _navigation_request_id(
            "context-l5-indexed", parameters, [_navigation_archive_id(decoder)],
        )
        # Unbounded output remains supported for explicit library callers. The
        # paginated default below avoids processing all ranked direct files.
        if output_bytes is None:
            if cursor is not None:
                _fail("L5 context cursor requires an output byte budget")
            result, items = build_indexed_task_context(
                task=normalized_task, index=index,
                extract=lambda path: _extract_with_report(decoder, path)[0],
                structure=structure, graph=graph, direction=direction, depth=depth,
                relations=relations, context_lines=context_lines, max_bytes=maximum_bytes,
                max_postings=maximum_postings,
            )
            result["request_id"] = request_id
            result["navigation_version"] = NAVIGATION_VERSION
            return result
        window_size = INDEXED_CONTEXT_WINDOW_FILES
        candidate_start, record_start = _read_l5_context_cursor(cursor, request_id, window_size)
        if cursor is not None and offset:
            _fail("L5 context cursor and offset cannot be combined")
        if cursor is None:
            record_start = _l4_offset(offset)
        result, items = build_indexed_task_context(
            task=normalized_task, index=index,
            extract=lambda path: _extract_with_report(decoder, path)[0],
            structure=structure, graph=graph, direction=direction, depth=depth,
            relations=relations, context_lines=context_lines, max_bytes=maximum_bytes,
            window_start=candidate_start, window_size=window_size,
            max_postings=maximum_postings,
        )
        total = int(result["selection"]["direct_candidates_total"])
        end = int(result["selection"]["direct_window_end"])
        result["request_id"] = request_id
        result["navigation_version"] = NAVIGATION_VERSION
        result["limit"] = limit
        return _budget_l5_context_window(
            result, items, request_id=request_id,
            candidate_start=candidate_start, candidate_end=end,
            candidate_total=total, record_start=record_start,
            output_bytes=output_bytes, limit=limit,
        )
    # Only archives without the new context descriptor use the historical scanner.
    if max_postings != 2_000_000:
        raise ValueError("Historical L6 context does not support a postings work budget")
    maximum_bytes = _navigation_limit(max_bytes, "L6 source byte limit", MAX_SCAN_BYTES)
    sources: dict[str, bytes] = {}
    consumed = 0
    for entry in structure["files"]:
        path = str(entry["path"])
        data, verification = _extract_with_report(decoder, path)
        consumed = _add(consumed, len(data))
        if consumed > maximum_bytes:
            _resource_fail("L6 source byte limit exceeded; narrow the archive or increase max-bytes")
        if verification["sha256"] != entry["sha256"] or verification["size"] != entry["size"]:
            _fail(f"L6 original source does not match its L4 digest: {path}")
        sources[path] = data
    result, items = build_task_context(
        task=normalized_task, sources=sources, structure=structure, graph=graph,
        direction=direction, depth=depth, relations=relations,
        context_lines=context_lines, max_bytes=maximum_bytes,
    )
    sequence = [("items", record) for record in items]
    parameters = {
        "task": normalized_task, "direction": direction, "depth": depth,
        "relations": sorted(set(relations)), "context_lines": context_lines,
        "max_bytes": maximum_bytes,
    }
    result["limit"] = limit
    return _finish_navigation_result(
        result, sequence, ("items",), operation="context", parameters=parameters,
        archive_ids=[_navigation_archive_id(decoder)], cursor=cursor,
        output_bytes=output_bytes, limit=limit, initial_offset=_l4_offset(offset),
    )


def context_cold(
    stream: BinaryIO,
    task: str,
    *,
    direction: str = "both",
    depth: int = 1,
    relations: Iterable[str] = (),
    context_lines: int = 2,
    max_bytes: int = NAVIGATION_LIMITS["scan_bytes_default"],
    max_postings: int = 2_000_000,
    max_candidates: int = 32,
    limit: int = 100,
    offset: int = 0,
    cursor: object = None,
    output_bytes: int | None = NAVIGATION_LIMITS["output_bytes_default"],
) -> dict[str, object]:
    """Build graph-backed task context for L5 or read a historical L6 index."""
    if _cold2_has_context(stream):
        if offset:
            raise ValueError("COLD/2 L5/2 context uses keyset cursors; offset must be zero")
        from .cold_context_v2 import context_context2
        return context_context2(
            stream, task, direction=direction, depth=depth, relations=relations,
            context_lines=context_lines, max_bytes=max_bytes, max_postings=max_postings,
            max_candidates=max_candidates, limit=limit, cursor=cursor, output_bytes=output_bytes,
        )
    from .cold_levels import GRAPH_PATH
    from .cold_structure import SCHEMA as STRUCTURE_SCHEMA
    relation_tuple = tuple(relations)
    decoder = _Decoder(stream)
    logical_paths = decoder.validate_structure().logical_paths
    index = level_index_cold(stream)
    if index.get("schema") == STRUCTURE_SCHEMA and GRAPH_PATH in logical_paths:
        if max_candidates != 32:
            raise ValueError("Historical L5/L6 context does not support a candidate budget")
        return _task_context_cold(
            stream, task, direction=direction, depth=depth, relations=relation_tuple,
            context_lines=context_lines, max_bytes=max_bytes, max_postings=max_postings,
            limit=limit, offset=offset, cursor=cursor, output_bytes=output_bytes,
        )
    legacy = (
        index.get("schema") == "DUMP-COLD-LEVEL-INDEX/1"
        and index.get("level") == "L6" and GRAPH_PATH not in logical_paths
    )
    if not legacy:
        raise ValueError("L6 task context requires the current L4 index and L5 graph payloads")
    if (
        direction != "both" or depth != 1 or relation_tuple or context_lines != 2
        or max_bytes != NAVIGATION_LIMITS["scan_bytes_default"]
        or max_postings != 2_000_000
        or cursor is not None or output_bytes != NAVIGATION_LIMITS["output_bytes_default"]
    ):
        raise ValueError("Legacy context does not support L6 direction, graph, budget or cursor options")
    result = _index_command(stream, "context", query=task, limit=limit, offset=offset)
    result["compatibility"] = "LEGACY_READ_ONLY_UNBUDGETED"
    return result


def _index_command(stream: BinaryIO, operation: str, *, query: str = "", path: str = "",
                   reverse: bool = False, limit: int = 100, offset: int = 0) -> dict[str, object]:
    from .cold_levels import dependencies, context
    if not 1 <= limit <= 1000 or not 0 <= offset <= 50000:
        raise ValueError("Invalid COLD index pagination")
    if _is_cold2(stream):
        raise ValueError("Command requires L5 or L6 graph data; COLD/2 L4 has no dependency graph")
    index = level_index_cold(stream)
    if index["level"] == "L3":
        raise ValueError("Archive does not contain L4-L6 index data")
    if operation == "dependencies":
        return dependencies(index, path, reverse=reverse, limit=limit, offset=offset)
    if operation == "context":
        return context(index, query, limit=limit, offset=offset)
    raise ValueError("Unknown COLD index operation")


def main(argv: list[str] | None = None) -> int:
    requested = list(sys.argv[1:] if argv is None else argv)
    if len(requested) >= 2:
        try:
            with open(requested[1], "rb") as candidate:
                if requested[0] in ("extract-to", "extract-range") and _is_cold2(candidate):
                    from .cold_codec_v2 import main as main_v2
                    return main_v2(requested)
        except OSError:
            pass  # The existing legacy CLI reports missing/invalid archives.
    parser = argparse.ArgumentParser(prog="python -m dumpit_tool.cold_codec")
    subparsers = parser.add_subparsers(dest="operation", required=True)
    names = (
        "info", "pages", "page", "find", "extract", "verify", "grep", "extract-lines", "tree",
        "grep-count", "grep-context", "outline", "batch", "changed",
        "structure", "symbols", "symbol", "dependencies", "references", "impact", "graph", "context",
    )
    for name in names:
        sub = subparsers.add_parser(name)
        sub.add_argument("archive")
        if name == "changed":
            sub.add_argument("other", help="second COLD archive")
        elif name == "batch":
            sub.add_argument("operations", help="JSON array of read-only operation objects")
        if name == "pages":
            sub.add_argument("--offset", type=int, default=0)
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["page_records_default"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name == "page":
            sub.add_argument("page", type=int)
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["page_records_max"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name in ("find", "extract"):
            sub.add_argument("path")
        elif name in ("grep", "grep-count", "grep-context"):
            sub.add_argument("query", help="literal case-sensitive single-line string")
            sub.add_argument("--path", help="case-insensitive component-aware path prefix")
            sub.add_argument("--ext", "--extension", dest="extensions", action="append",
                             help="extension filter, with or without leading dot; repeatable")
            sub.add_argument("--encoding", default="auto",
                             help="auto or a strict Python codec; COLD/2 L5/2 accepts auto or UTF-8 only")
            sub.add_argument("--max-bytes", type=int, default=NAVIGATION_LIMITS["scan_bytes_default"])
            sub.add_argument("--max-postings", type=int, default=2_000_000)
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
            sub.add_argument("--limit", type=int, default=(
                NAVIGATION_LIMITS["context_blocks_default"] if name == "grep-context"
                else NAVIGATION_LIMITS["page_records_default"] if name == "grep-count"
                else NAVIGATION_LIMITS["grep_results_default"]
            ))
            if name == "grep":
                sub.add_argument("--max-line-chars", type=int,
                                 default=NAVIGATION_LIMITS["grep_line_chars_default"])
                sub.add_argument("--max-output-chars", type=int, default=None,
                                 help="absolute content ceiling; failure instead of partial records")
            elif name == "grep-context":
                sub.add_argument("--before", type=int, default=2)
                sub.add_argument("--after", type=int, default=2)
        elif name == "extract-lines":
            sub.add_argument("path")
            sub.add_argument("start", type=int, nargs="?", help="first 1-based line, inclusive")
            sub.add_argument("end", type=int, nargs="?", help="last 1-based line, inclusive")
            sub.add_argument("--range", dest="ranges", action="append", type=_navigation_range_arg,
                             metavar="N:M", help="1-based inclusive range; repeatable")
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["extract_lines_default"])
            sub.add_argument("--max-output-chars", type=int, default=None,
                             help="absolute content ceiling; failure instead of partial records")
            sub.add_argument("--encoding", default="auto")
            sub.add_argument("--max-bytes", type=int, default=NAVIGATION_LIMITS["scan_bytes_max"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name == "tree":
            sub.add_argument("--path", help="case-insensitive component-aware path prefix")
            sub.add_argument("--depth", type=int, help="maximum depth; top-level entries have depth 1")
            sub.add_argument("--offset", type=int, default=0)
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["tree_entries_default"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name == "outline":
            sub.add_argument("path")
            sub.add_argument("--encoding", default="auto")
            sub.add_argument("--max-marker-chars", type=int,
                             default=NAVIGATION_LIMITS["outline_marker_chars_default"])
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["outline_sections_default"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name == "batch":
            sub.add_argument("--max-bytes", type=int, default=NAVIGATION_LIMITS["scan_bytes_default"])
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["page_records_default"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name in ("structure", "symbols", "symbol"):
            if name == "structure":
                sub.add_argument("path")
            elif name == "symbols":
                sub.add_argument("query", nargs="?", default="")
            else:
                sub.add_argument("query", help="exact name, qualified name or l4: identifier")
            if name != "structure":
                sub.add_argument("--path", help="exact original source path")
                sub.add_argument("--kind", dest="kinds", action="append", default=[],
                                 help="exact element kind; repeatable")
            if name == "symbol":
                sub.add_argument("--code", action="store_true",
                                 help="include verified original lines with exact terminators")
                sub.add_argument("--max-bytes", type=int, default=NAVIGATION_LIMITS["scan_bytes_default"])
            sub.add_argument("--limit", type=int, default=100)
            sub.add_argument("--offset", type=int, default=0)
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name in ("dependencies", "references", "impact", "graph"):
            sub.add_argument("query", metavar="target", help="exact file path, symbol name, qualified name or stable identifier")
            if name == "dependencies":
                sub.add_argument("--reverse", action="store_true", help="inbound compatibility alias for references")
            if name in ("impact", "graph"):
                sub.add_argument("--direction", choices=("outbound", "inbound", "both"),
                                 default="inbound" if name == "impact" else "both")
                sub.add_argument("--depth", type=int, default=1)
            sub.add_argument("--path", help="exact source path used to disambiguate symbol homonyms")
            sub.add_argument("--relation", dest="relations", action="append", default=[],
                             help="exact relation type; repeatable")
            sub.add_argument("--resolution", dest="resolutions", action="append", default=[],
                             choices=("resolved", "candidate", "unresolved"), help="resolution state; repeatable")
            sub.add_argument("--limit", type=int, default=100)
            sub.add_argument("--offset", type=int, default=0)
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name == "context":
            sub.add_argument("task", help="technical task description")
            sub.add_argument("--direction", choices=("outbound", "inbound", "both"), default="both")
            sub.add_argument("--depth", type=int, default=1)
            sub.add_argument("--relation", dest="relations", action="append", default=[],
                             help="exact L5 relation type; repeatable")
            sub.add_argument("--context-lines", type=int, default=2)
            sub.add_argument("--max-bytes", "--max-source-bytes", dest="max_bytes", type=int,
                             default=NAVIGATION_LIMITS["scan_bytes_default"],
                             help="selected source bytes in indexed L5; whole corpus in legacy L6")
            sub.add_argument("--max-postings", type=int, default=2_000_000,
                             help="indexed L5 posting records processed per request")
            sub.add_argument("--max-candidates", type=int, default=32,
                             help="overall COLD/2 L5/2 ranked candidate budget across cursors")
            sub.add_argument("--limit", type=int, default=100)
            sub.add_argument("--offset", type=int, default=0)
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
        elif name == "changed":
            sub.add_argument("--include-unchanged", action="store_true")
            sub.add_argument("--limit", type=int, default=NAVIGATION_LIMITS["page_records_default"])
            sub.add_argument("--cursor")
            sub.add_argument("--output-bytes", type=int, default=NAVIGATION_LIMITS["output_bytes_default"])
    args = parser.parse_args(argv)
    try:
        with open(args.archive, "rb") as stream:
            if args.operation == "changed":
                with open(args.other, "rb") as other:
                    result = changed_cold(
                        stream, other, include_unchanged=args.include_unchanged,
                        cursor=args.cursor, output_bytes=args.output_bytes, limit=args.limit,
                    )
            elif args.operation == "structure":
                result = structure_cold(
                    stream, args.path, limit=args.limit, offset=args.offset,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "symbols":
                result = symbols_cold(
                    stream, args.query, path=args.path, kinds=args.kinds,
                    limit=args.limit, offset=args.offset,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "symbol":
                result = symbol_cold(
                    stream, args.query, path=args.path, kinds=args.kinds,
                    include_code=args.code, max_bytes=args.max_bytes,
                    limit=args.limit, offset=args.offset,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation in ("dependencies", "references", "impact", "graph"):
                function = {
                    "dependencies": dependencies_cold, "references": references_cold,
                    "impact": impact_cold, "graph": graph_cold,
                }[args.operation]
                kwargs = {
                    "path": args.path, "relations": args.relations,
                    "resolutions": args.resolutions, "limit": args.limit,
                    "offset": args.offset, "cursor": args.cursor,
                    "output_bytes": args.output_bytes,
                }
                if args.operation == "dependencies":
                    kwargs["direction"] = "inbound" if args.reverse else "outbound"
                elif args.operation in ("impact", "graph"):
                    kwargs["direction"] = args.direction
                    kwargs["depth"] = args.depth
                result = function(stream, args.query, **kwargs)
            elif args.operation == "context":
                result = context_cold(
                    stream, args.task, direction=args.direction, depth=args.depth,
                    relations=args.relations, context_lines=args.context_lines,
                    max_bytes=args.max_bytes, max_postings=args.max_postings,
                    max_candidates=args.max_candidates, limit=args.limit, offset=args.offset,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "info":
                result = info_cold(stream)
            elif args.operation == "pages":
                result = pages_cold(
                    stream, offset=args.offset, limit=args.limit,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "page":
                result = page_cold(
                    stream, args.page, limit=args.limit,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "find":
                result = find_cold(stream, args.path)
            elif args.operation == "verify":
                result = verify_cold(stream)
            elif args.operation == "grep":
                result = grep_cold(
                    stream, args.query, path=args.path, extensions=args.extensions,
                    limit=args.limit, max_line_chars=args.max_line_chars,
                    max_output_chars=args.max_output_chars, max_bytes=args.max_bytes,
                    max_postings=args.max_postings, encoding=args.encoding,
                    cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "grep-count":
                result = grep_count_cold(
                    stream, args.query, path=args.path, extensions=args.extensions,
                    max_bytes=args.max_bytes, max_postings=args.max_postings,
                    encoding=args.encoding, cursor=args.cursor,
                    output_bytes=args.output_bytes, limit=args.limit,
                )
            elif args.operation == "grep-context":
                result = grep_context_cold(
                    stream, args.query, before=args.before, after=args.after,
                    path=args.path, extensions=args.extensions, max_bytes=args.max_bytes,
                    max_postings=args.max_postings, encoding=args.encoding, cursor=args.cursor,
                    output_bytes=args.output_bytes, limit=args.limit,
                )
            elif args.operation == "extract-lines":
                result = extract_lines_cold(
                    stream, args.path, args.start, args.end, ranges=args.ranges,
                    limit=args.limit, max_output_chars=args.max_output_chars,
                    encoding=args.encoding, cursor=args.cursor, output_bytes=args.output_bytes,
                    max_bytes=args.max_bytes,
                )
            elif args.operation == "tree":
                result = tree_cold(
                    stream, path=args.path, depth=args.depth, offset=args.offset,
                    limit=args.limit, cursor=args.cursor, output_bytes=args.output_bytes,
                )
            elif args.operation == "outline":
                result = outline_cold(
                    stream, args.path, encoding=args.encoding,
                    max_marker_chars=args.max_marker_chars, cursor=args.cursor,
                    output_bytes=args.output_bytes, limit=args.limit,
                )
            elif args.operation == "batch":
                operations = _navigation_operations_arg(args.operations)
                result = batch_cold(
                    stream, operations, max_bytes=args.max_bytes, cursor=args.cursor,
                    output_bytes=args.output_bytes, limit=args.limit,
                )
            else:
                data, _report = extract_with_report_cold(stream, args.path)
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
                return 0
        if args.operation in (
            "pages", "page", "grep", "grep-count", "grep-context", "extract-lines", "tree",
            "outline", "batch", "changed", "structure", "symbols", "symbol",
            "dependencies", "references", "impact", "graph", "context",
        ):
            output = _navigation_json_output(result)
        else:
            # CLI reports may contain informative instructions with newlines;
            # archive canonical-string restrictions do not apply to JSON output.
            output = _navigation_json_output(result)
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
        return 0
    except MemoryError:
        print("DUMP-COLD error: memory allocation failed or external limit reached", file=sys.stderr)
        return 2
    except (ColdArchiveError, OSError, ValueError) as exc:
        print(f"DUMP-COLD error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
