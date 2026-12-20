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
import hashlib
import io
import json
import lzma
import re
import struct
import sys
import unicodedata
import zlib
from typing import BinaryIO, Callable, Iterable, Mapping, Iterator
from . import cold_unicode_15_1 as _unicode

DECODER_VERSION = "0.1.0"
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
    def __init__(self, stream: BinaryIO):
        self.archive = _Archive(stream)
        self.header: dict[str, object] | None = None
        self.limits = dict(DECODER_LIMITS)
        self.directory = _Directory()
        self.index: _Index | None = None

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
        global_index = 0
        for page in range(len(self.directory)):
            values, _lines = self.read_page(page)
            if self.directory.first[page] != global_index:
                _fail("Page first_record mismatch")
            for value in values:
                index.add(value, global_index, self.limits)
                global_index += 1
            if self.directory.last[page] != global_index - 1:
                _fail("Page last_record mismatch")
        if global_index != _uint(header["record_count"]):
            _fail("Manifest record count mismatch")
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
    index = decoder.validate_structure()
    logical = _find_logical(decoder, path)
    requested = logical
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
            "decoder_min": DECODER_VERSION,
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
    files: Mapping[str, bytes],
    stream: BinaryIO,
    *,
    method: str = "zlib",
    instructions: bytes = _DEFAULT_INSTRUCTIONS,
    limits: Mapping[str, int] | None = None,
) -> dict[str, object]:
    """Write a deterministic archive without retaining compressed payloads."""
    if method not in METHODS:
        _fail("Unknown compression method")
    selected_limits = _validate_limits(dict(limits) if limits is not None else DECODER_LIMITS)
    if not isinstance(instructions, bytes):
        raise TypeError("instructions must be bytes")
    if len(instructions) > selected_limits["instructions_bytes"]:
        _fail("Instructions exceed limit")
    try:
        instructions.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ColdArchiveError("Instructions are not strict UTF-8") from exc
    if len(files) > selected_limits["file_count"]:
        _fail("Too many logical files")

    normalized: list[tuple[str, bytes]] = []
    identities: set[str] = set()
    for raw_path, data in files.items():
        path, identity = _path_id(raw_path)
        if identity in identities:
            _fail("Unicode path identity collision")
        identities.add(identity)
        if type(data) is not bytes:
            raise TypeError(f"File data must be bytes: {path}")
        if len(data) > selected_limits["file_bytes"]:
            _fail("File exceeds approved limit")
        normalized.append((path, data))
    normalized.sort(key=lambda item: item[0])

    records: list[dict[str, object]] = []
    sources: list[memoryview] = []
    logical_sizes: list[int] = []
    dedup: dict[tuple[int, str], list[tuple[int, bytes]]] = {}
    next_id = 1
    for path, data in normalized:
        size = len(data)
        sha = hashlib.sha256(data).hexdigest()
        key = (size, sha)
        target_id: int | None = None
        for prior_id, prior_data in dedup.get(key, []):
            if prior_data == data:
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

        file_id = next_id
        next_id += 1
        dedup.setdefault(key, []).append((file_id, data))
        view = memoryview(data)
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
        for chunk_index, segment_id in enumerate(segment_ids):
            start = chunk_index * selected_limits["segment_bytes"]
            chunk = view[start:start + selected_limits["segment_bytes"]]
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
            sources.append(chunk)

    if len(records) > selected_limits["record_count"]:
        _fail("Too many manifest records")
    if sum(logical_sizes) > selected_limits["verify_bytes"]:
        _fail("Logical verification total exceeds approved limit")
    header, header_region, directory, pages, payload_offset = _layout_archive(
        records, instructions, selected_limits,
    )
    stream.write(header_region)
    stream.write(instructions)
    stream.write(directory)
    for page in pages:
        stream.write(page)
    segment_records = [record for record in records if record.get("type") == "segment"]
    for record, source in zip(segment_records, sources):
        compressed = _compress(method, source)
        if len(compressed) != record["compressed_bytes"]:
            _fail("Non-deterministic compressor output length")
        encoded, stored = _write_b85_wrapped(stream, compressed)
        if encoded != record["encoded_bytes"] or stored != record["stored_bytes"]:
            _fail("Non-deterministic Base85 output length")
    stream.write(END_MARKER)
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
    files: Mapping[str, bytes],
    *,
    method: str = "zlib",
    instructions: bytes = _DEFAULT_INSTRUCTIONS,
    limits: Mapping[str, int] | None = None,
) -> bytes:
    output = io.BytesIO()
    write_cold(files, output, method=method, instructions=instructions, limits=limits)
    return output.getvalue()


def info_cold(stream: BinaryIO) -> dict[str, object]:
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


def pages_cold(stream: BinaryIO, *, offset: int = 0, limit: int = 100) -> dict[str, object]:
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


def page_cold(stream: BinaryIO, page: int) -> dict[str, object]:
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
    return _extract_with_report(_Decoder(stream), path)[0]


def decode_cold(stream: BinaryIO) -> dict[str, bytes]:
    """Decode and fully verify all logical files with one structural index.

    Every unique segment, including an orphan, is decoded exactly once. Ref
    entries share the immutable bytes of their verified target. No filesystem
    writes are performed. Authenticity and source fidelity remain UNVERIFIED.
    """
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


def _json_output(value: object) -> bytes:
    return _canonical_json(value) + b"\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dumpit_tool.cold_codec")
    subparsers = parser.add_subparsers(dest="operation", required=True)
    for name in ("info", "pages", "page", "find", "extract", "verify"):
        sub = subparsers.add_parser(name)
        sub.add_argument("archive")
        if name == "pages":
            sub.add_argument("--offset", type=int, default=0)
            sub.add_argument("--limit", type=int, default=100)
        elif name == "page":
            sub.add_argument("page", type=int)
        elif name in ("find", "extract"):
            sub.add_argument("path")
    args = parser.parse_args(argv)
    try:
        with open(args.archive, "rb") as stream:
            if args.operation == "info":
                result = info_cold(stream)
            elif args.operation == "pages":
                result = pages_cold(stream, offset=args.offset, limit=args.limit)
            elif args.operation == "page":
                result = page_cold(stream, args.page)
            elif args.operation == "find":
                result = find_cold(stream, args.path)
            elif args.operation == "verify":
                result = verify_cold(stream)
            else:
                data, _report = extract_with_report_cold(stream, args.path)
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
                return 0
        sys.stdout.buffer.write(_json_output(result))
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
