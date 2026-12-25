"""DUMP-COLD-L5-CONTEXT-INDEX/3 streaming lexical storage and retrieval.

Source bytes are scanned in bounded frames. UTF-8 decoding, CRLF handling and
ASCII token carriage preserve logical content across frame boundaries. Line
maps contain byte locators, not resident line copies. Postings are spooled in
SQLite and published as selectively readable Merkle trees.
"""
from __future__ import annotations

import base64
import binascii
import codecs
from collections import deque
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from typing import Iterable, Iterator, Mapping

from . import cold_unicode_15_1 as _unicode
from . import cold_search as legacy
from .cold_structure_v2 import SCHEMA as STRUCTURE_SCHEMA

SCHEMA = "DUMP-COLD-L5-CONTEXT-INDEX/3"
LEGACY_SCHEMA = "DUMP-COLD-L5-CONTEXT-INDEX/2"
BUILDER_VERSION = "3.0.0"
LEGACY_BUILDER_VERSION = "2.0.0"
TOKENIZER_VERSION = "COLD-TOKENS/2"
DECODER_MIN = "0.10.0"
REFERENCE_DECODER_MIN = "0.9.0"
LEGACY_DECODER_MIN = "0.8.0"
STORAGE_MODEL = "PAGED_MERKLE_TREES_SQLITE_SORT_SPOOL_COMPACT_V3"
LEGACY_STORAGE_MODEL = "PAGED_MERKLE_TREES_SQLITE_SORT_SPOOL"
FRAME_BYTES = 1024 * 1024
MAX_TOKEN_BUFFER = 65536
MAX_TASK_TERMS = 128
MAX_CANDIDATES = 100_000
MAX_POSTINGS_PER_QUERY = 2_000_000
MAX_SOURCE_BYTES_PER_QUERY = 1024 * 1024 * 1024
MAX_LINE_PREFIX_BYTES = 65536
TERMS_KIND = "context-terms-v3"
POSTINGS_KIND = "context-postings-v3"
LINES_KIND = "context-lines-v3"
COVERAGE_KIND = "context-coverage-v3"
LEGACY_TERMS_KIND = "context-terms-v2"
LEGACY_POSTINGS_KIND = "context-postings-v2"
LEGACY_LINES_KIND = "context-lines-v2"
LEGACY_COVERAGE_KIND = "context-coverage-v2"
SEP = "\x1e"
RANGE_SEP = "\x1f"
MAX_SUFFIX = "\U0010ffff"
_TOKEN_OR_BREAK = re.compile(rb"[A-Za-z_][A-Za-z_0-9$]*|\r\n|\r|\n")
_CONTINUATION = re.compile(rb"[A-Za-z_0-9$]*")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _range(prefix: str) -> tuple[str, str]:
    return prefix, prefix + MAX_SUFFIX


def _posting_key(term: str, field: int, path: str, locator: int) -> str:
    return f"{term}{SEP}{field}{SEP}{path}{SEP}{locator:020d}"


def _line_key(path: str, line: int) -> str:
    return f"{path}{RANGE_SEP}{line:020d}"


def _posting_from_compact_key(key: str, term: str) -> dict:
    parts = key.split(SEP)
    if len(parts) != 4 or parts[0] != term or parts[1] not in {"0", "1", "2"}:
        raise ValueError("Invalid compact L5 posting key")
    field = int(parts[1])
    path = parts[2]
    locator_text = parts[3]
    if (not path or len(locator_text) != 20 or not locator_text.isdigit()
            or not locator_text.isascii()):
        raise ValueError("Invalid compact L5 posting locator")
    locator = int(locator_text)
    record = {"term": term, "field": field, "path": path, "locator": locator}
    if key != _posting_key(term, field, path, locator):
        raise ValueError("Noncanonical compact L5 posting key")
    return record


def _line_from_compact_key(path: str, key: str, record: object) -> dict:
    prefix = path + RANGE_SEP
    if not isinstance(record, list) or len(record) != 3 or not key.startswith(prefix):
        raise ValueError("Invalid compact L5 line map record")
    line_text = key[len(prefix):]
    if len(line_text) != 20 or not line_text.isascii() or not line_text.isdigit():
        raise ValueError("Invalid compact L5 line number")
    line = int(line_text)
    byte_start, content_end, byte_end = record
    terminator = (byte_end - content_end
                  if type(byte_end) is int and type(content_end) is int else -1)
    return {
        "path": path, "line": line, "byte_start": byte_start,
        "content_end": content_end, "byte_end": byte_end,
        "terminator_bytes": terminator,
    }


def _source_chunks(value: object) -> Iterator[bytes]:
    from .cold_payloads import Payload
    if isinstance(value, bytes):
        for start in range(0, len(value), FRAME_BYTES):
            yield value[start:start + FRAME_BYTES]
        return
    if isinstance(value, Path):
        handle = value.open("rb")
    elif isinstance(value, Payload):
        handle = value.open()
    else:
        raise TypeError("L5 context source must be bytes, Path or Payload")
    with handle:
        while True:
            chunk = handle.read(FRAME_BYTES)
            if not chunk:
                break
            if type(chunk) is not bytes or len(chunk) > FRAME_BYTES:
                raise ValueError("Invalid L5 context source frame")
            yield chunk


def _emit_term(connection: sqlite3.Connection, term: str, field: int,
               path: str, locator: int) -> int:
    key = _posting_key(term, field, path, locator)
    cursor = connection.execute(
        "INSERT OR IGNORE INTO postings(key, term, field, path, locator) VALUES (?, ?, ?, ?, ?)",
        (key, term, field, path, locator),
    )
    inserted = cursor.rowcount
    if inserted not in (0, 1):
        raise ValueError("Unexpected L5 posting insert rowcount")
    return inserted


class _TermAccumulator:
    """Hash and retain at most 128 bytes of one ASCII lexical component."""

    def __init__(self) -> None:
        self.digest = hashlib.sha256()
        self.size = 0
        self.raw = bytearray()

    def reset(self) -> None:
        self.__init__()

    def add(self, byte: int) -> None:
        normalized = byte + 32 if 65 <= byte <= 90 else byte
        self.digest.update(bytes((normalized,)))
        self.size += 1
        if len(self.raw) <= 128:
            self.raw.append(normalized)

    def emit(self, connection: sqlite3.Connection, path: str, line: int) -> int:
        if self.size < 2:
            return 0
        if self.size <= 128:
            term = bytes(self.raw).decode("ascii")
        else:
            term = "H:" + self.digest.hexdigest()
        return _emit_term(connection, term, 2, path, line)


def _emit_long_token(connection: sqlite3.Connection, handle, path: str, line: int) -> int:
    """Emit exactly COLD-TOKENS/1 terms without resident long-token storage.

    Whole tokens, camel variants and underscore/dollar components are hashed
    incrementally. This preserves the legacy lexical posting set even when one
    token or one component exceeds the frame and memory buffers.
    """
    handle.seek(0)
    posting_count = 0
    whole = _TermAccumulator()
    original_piece = _TermAccumulator()
    camel_variant = _TermAccumulator()
    camel_piece = _TermAccumulator()
    previous = None
    while True:
        chunk = handle.read(65536)
        if not chunk:
            break
        for byte in chunk:
            camel_boundary = (
                previous is not None
                and (97 <= previous <= 122 or 48 <= previous <= 57)
                and 65 <= byte <= 90
            )
            if camel_boundary:
                posting_count += camel_variant.emit(connection, path, line)
                posting_count += camel_piece.emit(connection, path, line)
                camel_variant.reset()
                camel_piece.reset()
            separator = byte in (95, 36)
            if separator:
                posting_count += original_piece.emit(connection, path, line)
                posting_count += camel_piece.emit(connection, path, line)
                original_piece.reset()
                camel_piece.reset()
            whole.add(byte)
            camel_variant.add(byte)
            if not separator:
                original_piece.add(byte)
                camel_piece.add(byte)
            previous = byte
    posting_count += original_piece.emit(connection, path, line)
    posting_count += camel_variant.emit(connection, path, line)
    posting_count += camel_piece.emit(connection, path, line)
    posting_count += whole.emit(connection, path, line)
    return posting_count


class _StreamingTokenizer:
    def __init__(self, connection: sqlite3.Connection, path: str) -> None:
        self.connection = connection
        self.path = path
        self.line = 1
        self.line_start = 0
        self.line_count = 0
        self.token = bytearray()
        self.token_line = 1
        self.token_spill = None
        self.token_long = False
        self.pending_cr: int | None = None
        self.enabled = True
        self.posting_count = 0

    def _append_token(self, raw: bytes) -> None:
        if not raw:
            return
        if self.token_spill is not None:
            self.token_spill.write(raw)
            return
        if len(self.token) + len(raw) > MAX_TOKEN_BUFFER:
            self.token_spill = tempfile.TemporaryFile(prefix="dumpit-cold2-long-token-")
            self.token_spill.write(self.token)
            self.token_spill.write(raw)
            self.token.clear()
            self.token_long = True
        else:
            self.token.extend(raw)

    def _finish_token(self) -> None:
        if not self.token and self.token_spill is None:
            return
        if self.token_spill is None:
            raw = bytes(self.token)
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("Invalid ASCII token state") from exc
            for term in legacy._iter_tokens(text):
                self.posting_count += _emit_term(
                    self.connection, term, 2, self.path, self.token_line,
                )
            self.token.clear()
        else:
            self.posting_count += _emit_long_token(
                self.connection, self.token_spill, self.path, self.token_line,
            )
            self.token_spill.close()
            self.token_spill = None
            self.token_long = False

    def _finish_line(self, content_end: int, end: int) -> None:
        self._finish_token()
        self.connection.execute(
            "INSERT INTO lines(key, path, line, byte_start, content_end, byte_end) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (_line_key(self.path, self.line), self.path, self.line,
             self.line_start, content_end, end),
        )
        self.line_count += 1
        self.line += 1
        self.line_start = end

    def feed(self, chunk: bytes, absolute_start: int, *, final: bool = False) -> None:
        if not self.enabled:
            return
        prefix = b""
        if self.pending_cr is not None:
            prefix = b"\r"
            absolute_start = self.pending_cr
            self.pending_cr = None
        data = prefix + chunk
        position = 0
        if self.token or self.token_spill is not None:
            continuation = _CONTINUATION.match(data)
            end = continuation.end()
            self._append_token(data[:end])
            position = end
            if position == len(data) and not final:
                return
            if position < len(data):
                self._finish_token()
        while position < len(data):
            match = _TOKEN_OR_BREAK.search(data, position)
            if match is None:
                break
            raw = match.group(0)
            absolute = absolute_start + match.start()
            if raw[:1] in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_":
                self._finish_token()
                self.token_line = self.line
                self._append_token(raw)
                position = match.end()
                if position == len(data) and not final:
                    return
                self._finish_token()
                continue
            self._finish_token()
            if raw == b"\r" and match.end() == len(data) and not final:
                self.pending_cr = absolute
                position = match.end()
                break
            self._finish_line(absolute, absolute_start + match.end())
            position = match.end()
        if final:
            self._finish_token()

    def finish(self, source_size: int) -> None:
        self.feed(b"", source_size, final=True)
        if self.enabled and self.line_start < source_size:
            self._finish_line(source_size, source_size)
        if self.token_spill is not None:
            self.token_spill.close()
            self.token_spill = None


def build_context_spool(files: Mapping[str, object], structure, graph, *, observer=None):
    """Build context /2 from the same verified L4/L5 source association."""
    if not isinstance(files, Mapping):
        raise TypeError("L5 context construction requires a reusable source Mapping")
    structure._finalize()
    temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold2-l5-context-")
    try:
        connection = sqlite3.connect(str(Path(temporary.name) / "context.sqlite"))
    except BaseException:
        temporary.cleanup()
        raise
    try:
        connection.execute("PRAGMA cache_size=-1024")
        connection.execute("PRAGMA temporary_store=FILE")
        connection.execute("PRAGMA synchronous=OFF")
        connection.execute("CREATE TABLE postings (key TEXT PRIMARY KEY, term TEXT NOT NULL, field INTEGER NOT NULL, path TEXT NOT NULL, locator INTEGER NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE INDEX postings_by_term ON postings(term, key)")
        connection.execute("CREATE TABLE lines (key TEXT PRIMARY KEY, path TEXT NOT NULL, line INTEGER NOT NULL, byte_start INTEGER NOT NULL, content_end INTEGER NOT NULL, byte_end INTEGER NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE INDEX lines_by_path ON lines(path, line)")
        connection.execute("CREATE TABLE coverage (path TEXT PRIMARY KEY, record TEXT NOT NULL) WITHOUT ROWID")
        total = int(structure._connection.execute("SELECT COUNT(*) FROM inventory").fetchone()[0])
        rows = structure._connection.execute(
            "SELECT path, size, sha256 FROM inventory ORDER BY path COLLATE BINARY",
        )
        if observer is not None:
            observer.phase_started("context_indexing", total, "files")
        for index, (path, expected_size, expected_sha) in enumerate(rows, 1):
            if observer is not None:
                observer.checkpoint()
            posting_count = 0
            for term in legacy.tokenize(path):
                posting_count += _emit_term(connection, term, 0, path, 0)
            for raw_symbol, in structure._connection.execute(
                "SELECT record FROM symbols WHERE path=? ORDER BY key COLLATE BINARY", (path,),
            ):
                symbol = json.loads(raw_symbol)
                terms = set(legacy.tokenize(symbol["name"])) | set(legacy.tokenize(symbol["qualified_name"]))
                for term in terms:
                    posting_count += _emit_term(
                        connection, term, 1, path, int(symbol["ordinal"]),
                    )
            digest = hashlib.sha256()
            size = 0
            status = "indexed"
            warnings: list[str] = []
            decoder = codecs.getincrementaldecoder("utf-8")("strict")
            tokenizer = _StreamingTokenizer(connection, path)
            for chunk in _source_chunks(files[path]):
                digest.update(chunk)
                try:
                    text = decoder.decode(chunk, final=False)
                    if _CONTROL_CHARS.search(text):
                        status = "not_indexed"
                        warnings.append("binary_control_characters")
                        tokenizer.enabled = False
                except UnicodeDecodeError:
                    status = "not_indexed"
                    warnings.append("non_utf8_source")
                    tokenizer.enabled = False
                if tokenizer.enabled:
                    tokenizer.feed(chunk, size)
                size += len(chunk)
            try:
                text = decoder.decode(b"", final=True)
                if _CONTROL_CHARS.search(text):
                    status = "not_indexed"
                    warnings.append("binary_control_characters")
                    tokenizer.enabled = False
            except UnicodeDecodeError:
                status = "not_indexed"
                warnings.append("non_utf8_source")
                tokenizer.enabled = False
            if tokenizer.enabled:
                tokenizer.finish(size)
            else:
                tokenizer.finish(size)
            posting_count += tokenizer.posting_count
            if not tokenizer.enabled:
                deleted = connection.execute(
                    "DELETE FROM postings WHERE path=? AND field=2", (path,),
                ).rowcount
                if deleted < 0:
                    raise ValueError("Unexpected L5 posting delete rowcount")
                posting_count -= deleted
                if posting_count < 0:
                    raise ValueError("Negative L5 incremental posting count")
                connection.execute("DELETE FROM lines WHERE path=?", (path,))
            actual_sha = digest.hexdigest()
            if size != int(expected_size) or actual_sha != expected_sha:
                raise ValueError(f"L5 context source changed between indexing and writing: {path}")
            structure.check_source(path, size, actual_sha)
            line_count = int(connection.execute(
                "SELECT COUNT(*) FROM lines WHERE path=?", (path,),
            ).fetchone()[0])
            coverage = {
                "path": path, "size": size, "sha256": actual_sha,
                "analyzer": "STREAMING_UTF8_LEXICAL_V2" if status == "indexed" else "NONE",
                "index_status": status, "partial": status != "indexed",
                "warnings": sorted(set(warnings)), "line_count": line_count,
                "posting_count": posting_count,
                "completeness": "RECOGNIZED_LEXICAL_TOKENS_ONLY" if status == "indexed" else "NOT_INDEXED",
            }
            connection.execute(
                "INSERT INTO coverage(path, record) VALUES (?, ?)",
                (path, _canonical(coverage).decode("utf-8")),
            )
            if observer is not None:
                observer.progress("context_indexing", index, total, "files", path)
        connection.commit()
        if observer is not None:
            observer.phase_completed("context_indexing", total, total, "files")
        spool = ContextSpool.__new__(ContextSpool)
        spool._temporary = temporary
        spool._connection = connection
        spool._structure = structure
        spool._graph = graph
        spool._written = False
        return spool
    except BaseException:
        connection.close()
        temporary.cleanup()
        raise


class ContextSpool:
    def __init__(self, temporary, connection, structure, graph) -> None:
        self._temporary = temporary
        self._connection = connection
        self._structure = structure
        self._graph = graph
        self._written = False

    def write_to(self, stream, structure_descriptor: dict, graph_descriptor: dict, *, compress: bool = False) -> dict:
        from .cold_codec_v2 import _PagedTreeWriter
        if self._written:
            raise ValueError("L5 context spool cannot be written twice")
        if not isinstance(structure_descriptor, dict) or not isinstance(graph_descriptor, dict):
            raise ValueError("L5 context requires concrete L4 and L5 descriptors")
        if (structure_descriptor.get("source_inventory_sha256") != self._structure._inventory_sha256
                or graph_descriptor.get("source_inventory_sha256") != self._structure._inventory_sha256
                or graph_descriptor.get("structure_schema") != STRUCTURE_SCHEMA):
            raise ValueError("L5 context source association differs from L4/L5 descriptors")
        from .cold_graph_v2 import (
            SCHEMA as GRAPH_SCHEMA, REFERENCE_SCHEMA as REFERENCE_GRAPH_SCHEMA,
            DECODER_MIN as GRAPH_DECODER_MIN,
            REFERENCE_DECODER_MIN as REFERENCE_GRAPH_DECODER_MIN,
        )
        graph_decoders = {
            GRAPH_SCHEMA: GRAPH_DECODER_MIN,
            REFERENCE_GRAPH_SCHEMA: REFERENCE_GRAPH_DECODER_MIN,
        }
        if (graph_descriptor.get("schema") not in graph_decoders
                or graph_descriptor.get("decoder_min") != graph_decoders[graph_descriptor.get("schema")]):
            raise ValueError("Unsupported L5 graph storage for context export")
        connection = self._connection
        terms = _PagedTreeWriter(stream, TERMS_KIND, compress=compress)
        postings = _PagedTreeWriter(stream, POSTINGS_KIND, compress=compress)
        lines = _PagedTreeWriter(stream, LINES_KIND, compress=compress)
        coverage_tree = _PagedTreeWriter(stream, COVERAGE_KIND, compress=compress)
        distinct_terms = 0
        for term, count, field0, field1, field2 in connection.execute(
            "SELECT term, COUNT(*), "
            "SUM(CASE WHEN field=0 THEN 1 ELSE 0 END), "
            "SUM(CASE WHEN field=1 THEN 1 ELSE 0 END), "
            "SUM(CASE WHEN field=2 THEN 1 ELSE 0 END) "
            "FROM postings GROUP BY term ORDER BY term COLLATE BINARY",
        ):
            terms.add(term, {
                "postings": count, "field_postings": [field0, field1, field2],
            })
            distinct_terms += 1
        posting_count = 0
        for key, term, field, path, locator in connection.execute(
            "SELECT key, term, field, path, locator FROM postings ORDER BY key COLLATE BINARY",
        ):
            record = _posting_from_compact_key(key, term)
            if (record["field"], record["path"], record["locator"]) != (field, path, locator):
                raise ValueError("L5 posting key and indexed columns differ")
            postings.add(key, None)
            posting_count += 1
        line_count = 0
        for key, path, line, byte_start, content_end, byte_end in connection.execute(
            "SELECT key, path, line, byte_start, content_end, byte_end "
            "FROM lines ORDER BY key COLLATE BINARY"
        ):
            offsets = [byte_start, content_end, byte_end]
            record = _line_from_compact_key(path, key, offsets)
            if record["line"] != line or key != _line_key(path, line):
                raise ValueError("L5 line key and indexed columns differ")
            lines.add(key, offsets)
            line_count += 1
        source_files = indexed_files = partial_files = 0
        for path, raw in connection.execute("SELECT path, record FROM coverage ORDER BY path COLLATE BINARY"):
            record = json.loads(raw)
            if record["path"] != path:
                raise ValueError("L5 coverage key and record differ")
            coverage_tree.add(path, {
                field: value for field, value in record.items()
                if field not in {"path", "size", "sha256"}
            })
            source_files += 1
            indexed_files += record["index_status"] == "indexed"
            partial_files += record["partial"]
        descriptor = {
            "schema": SCHEMA, "level": "L5", "builder_version": BUILDER_VERSION,
            "tokenizer_version": TOKENIZER_VERSION, "decoder_min": graph_descriptor["decoder_min"],
            "structure_schema": STRUCTURE_SCHEMA,
            "source_inventory_sha256": self._structure._inventory_sha256,
            "structure_sha256": _sha(_canonical(structure_descriptor)),
            "graph_sha256": _sha(_canonical(graph_descriptor)),
            "terms_index": terms.finish(), "postings_index": postings.finish(),
            "line_index": lines.finish(), "coverage_index": coverage_tree.finish(),
            "coverage": {
                "source_files": source_files, "lexically_indexed_files": indexed_files,
                "lexically_partial_files": partial_files, "distinct_terms": distinct_terms,
                "posting_records": posting_count, "indexed_source_lines": line_count,
            },
            "storage_model": STORAGE_MODEL,
            "long_token_model": "STREAMING_EXACT_COLD_TOKENS_1_ABOVE_64KIB",
            "completeness": "RECOGNIZED_LEXICAL_TOKENS_ONLY",
        }
        self._written = True
        return descriptor

    def close(self) -> None:
        self._connection.close()
        self._temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        self.close()


def validate_descriptor(reader, descriptor: object) -> dict:
    from .cold_codec_v2 import BLOCK_DECODER_MIN, _check_ref
    required = {
        "schema", "level", "builder_version", "tokenizer_version", "decoder_min",
        "structure_schema", "source_inventory_sha256", "structure_sha256", "graph_sha256",
        "terms_index", "postings_index", "line_index", "coverage_index", "coverage",
        "storage_model", "long_token_model", "completeness",
    }
    if (not isinstance(descriptor, dict) or set(descriptor) != required
            or descriptor["schema"] not in {SCHEMA, LEGACY_SCHEMA}):
        raise ValueError("Unsupported L5 context schema")
    legacy_storage = descriptor["schema"] == LEGACY_SCHEMA
    expected_builder = LEGACY_BUILDER_VERSION if legacy_storage else BUILDER_VERSION
    expected_storage = LEGACY_STORAGE_MODEL if legacy_storage else STORAGE_MODEL
    if (descriptor["level"] != "L5" or descriptor["builder_version"] != expected_builder
            or descriptor["tokenizer_version"] != TOKENIZER_VERSION
            or descriptor["structure_schema"] != STRUCTURE_SCHEMA
            or descriptor["storage_model"] != expected_storage
            or descriptor["long_token_model"] != "STREAMING_EXACT_COLD_TOKENS_1_ABOVE_64KIB"
            or descriptor["completeness"] != "RECOGNIZED_LEXICAL_TOKENS_ONLY"):
        raise ValueError("Unsupported L5 context metadata")
    structure = reader.root.get("structure_index")
    graph = reader.root.get("graph_index")
    if not isinstance(structure, dict) or not isinstance(graph, dict):
        raise ValueError("L5 context requires L4 and L5 graph descriptors")
    from .cold_graph_v2 import (
        SCHEMA as GRAPH_SCHEMA, REFERENCE_SCHEMA as REFERENCE_GRAPH_SCHEMA,
        LEGACY_SCHEMA as LEGACY_GRAPH_SCHEMA, DECODER_MIN as GRAPH_DECODER_MIN,
        REFERENCE_DECODER_MIN as REFERENCE_GRAPH_DECODER_MIN,
    )
    if legacy_storage:
        expected_graph_schema = LEGACY_GRAPH_SCHEMA
        expected_decoder = LEGACY_DECODER_MIN
    elif graph.get("schema") == REFERENCE_GRAPH_SCHEMA:
        expected_graph_schema = REFERENCE_GRAPH_SCHEMA
        expected_decoder = REFERENCE_GRAPH_DECODER_MIN
    else:
        expected_graph_schema = GRAPH_SCHEMA
        expected_decoder = GRAPH_DECODER_MIN
    root_decoder = reader.root.get("decoder_min")
    block_container = (
        root_decoder == BLOCK_DECODER_MIN
        and expected_decoder == GRAPH_DECODER_MIN
        and graph.get("schema") == GRAPH_SCHEMA
    )
    if (graph.get("schema") != expected_graph_schema
            or descriptor["decoder_min"] != expected_decoder
            or root_decoder != expected_decoder and not block_container):
        raise ValueError("L5 context and graph storage versions differ")
    if descriptor["source_inventory_sha256"] != structure.get("source_inventory_sha256"):
        raise ValueError("L5 context and source inventory differ")
    if descriptor["structure_sha256"] != _sha(_canonical(structure)):
        raise ValueError("L5 context and L4 structure association differ")
    if descriptor["graph_sha256"] != _sha(_canonical(graph)):
        raise ValueError("L5 context and graph association differ")
    for field in ("terms_index", "postings_index", "line_index", "coverage_index"):
        if descriptor[field] is not None:
            _check_ref(descriptor[field])
    coverage = descriptor["coverage"]
    coverage_fields = {
        "source_files", "lexically_indexed_files", "lexically_partial_files",
        "distinct_terms", "posting_records", "indexed_source_lines",
    }
    if not isinstance(coverage, dict) or set(coverage) != coverage_fields:
        raise ValueError("Invalid L5 context coverage")
    for field in coverage_fields:
        if type(coverage.get(field)) is not int or coverage[field] < 0:
            raise ValueError("Invalid L5 context coverage count")
    if coverage["source_files"] != (
        coverage["lexically_indexed_files"] + coverage["lexically_partial_files"]
    ):
        raise ValueError("L5 context file coverage is not exhaustive")
    return descriptor


class ContextReader:
    """Selective context reader with explicit per-operation work budgets."""

    def __init__(self, reader, *, max_postings: int = MAX_POSTINGS_PER_QUERY,
                 max_source_bytes: int = MAX_SOURCE_BYTES_PER_QUERY) -> None:
        self.reader = reader
        self.descriptor = validate_descriptor(reader, reader.root.get("context_index"))
        self.legacy_storage = self.descriptor["schema"] == LEGACY_SCHEMA
        self.terms_kind = LEGACY_TERMS_KIND if self.legacy_storage else TERMS_KIND
        self.postings_kind = LEGACY_POSTINGS_KIND if self.legacy_storage else POSTINGS_KIND
        self.lines_kind = LEGACY_LINES_KIND if self.legacy_storage else LINES_KIND
        self.coverage_kind = LEGACY_COVERAGE_KIND if self.legacy_storage else COVERAGE_KIND
        if (type(max_postings) is not int or not 1 <= max_postings <= (1 << 64) - 1
                or type(max_source_bytes) is not int
                or not 1 <= max_source_bytes <= MAX_SOURCE_BYTES_PER_QUERY):
            raise ValueError("Invalid L5 context work budget")
        self.max_postings = max_postings
        self.max_source_bytes = max_source_bytes
        self.postings_read = 0
        self.source_bytes_read = 0
        self._term_cache: dict[str, tuple[str, dict]] = {}
        self._coverage_path: str | None = None
        self._coverage_record: dict | None = None

    def _source_range(self, path: str, start: int, length: int) -> Iterator[bytes]:
        for chunk in self.reader.iter_range(path, start, length):
            self.source_bytes_read += len(chunk)
            if self.source_bytes_read > self.max_source_bytes:
                raise ValueError("L5 context source byte budget exceeded; narrow the request")
            yield chunk

    def coverage(self, path: str) -> dict:
        from .cold_codec_v2 import _path
        normalized, _ = _path(path)
        if self._coverage_path == normalized and self._coverage_record is not None:
            return self._coverage_record
        stored = self.reader._find(self.descriptor["coverage_index"], self.coverage_kind, normalized)
        required = {
            "path", "size", "sha256", "analyzer", "index_status", "partial",
            "warnings", "line_count", "posting_count", "completeness",
        }
        derived = {"path", "size", "sha256"}
        expected = required if self.legacy_storage else required - derived
        if not isinstance(stored, dict) or set(stored) != expected:
            raise ValueError("L5 context coverage not found or invalid")
        source = self.reader.file(normalized)
        record = dict(stored)
        if self.legacy_storage:
            if record.get("path") != normalized:
                raise ValueError("L5 context coverage path mismatch")
        else:
            record.update({"path": normalized, "size": source["size"], "sha256": source["sha256"]})
        if (record["size"] != source["size"] or record["sha256"] != source["sha256"]
                or record["index_status"] not in ("indexed", "not_indexed")
                or type(record["partial"]) is not bool
                or record["partial"] != (record["index_status"] != "indexed")
                or not isinstance(record["warnings"], list)
                or any(not isinstance(item, str) for item in record["warnings"])
                or not set(record["warnings"]) <= {"binary_control_characters", "non_utf8_source"}
                or type(record["line_count"]) is not int or record["line_count"] < 0
                or type(record["posting_count"]) is not int or record["posting_count"] < 0):
            raise ValueError("L5 context coverage and source descriptor differ")
        indexed = record["index_status"] == "indexed"
        expected_analyzer = "STREAMING_UTF8_LEXICAL_V2" if indexed else "NONE"
        if record["analyzer"] != expected_analyzer:
            raise ValueError("Invalid L5 context analyzer coverage")
        if indexed and (record["warnings"] or record["completeness"] != "RECOGNIZED_LEXICAL_TOKENS_ONLY"):
            raise ValueError("Invalid L5 indexed coverage")
        if not indexed and (
            record["line_count"] or not record["warnings"] or record["completeness"] != "NOT_INDEXED"
        ):
            raise ValueError("Invalid L5 non-indexed coverage")
        self._coverage_path = normalized
        self._coverage_record = record
        return record

    def term(self, term: str) -> tuple[str, dict]:
        if not isinstance(term, str) or not term:
            raise ValueError("Invalid L5 context term")
        cached = self._term_cache.get(term)
        if cached is not None:
            return cached
        normalized = term if re.fullmatch(r"H:[0-9a-f]{64}", term) else legacy._token_id(_unicode.casefold(term))
        descriptor = self.reader._find(self.descriptor["terms_index"], self.terms_kind, normalized)
        if descriptor is None:
            result = (normalized, None)
            if len(self._term_cache) < MAX_TASK_TERMS:
                self._term_cache[term] = result
            return result
        prefix = normalized + SEP
        if not self.legacy_storage:
            compact_required = {"postings", "field_postings"}
            if not isinstance(descriptor, dict) or set(descriptor) != compact_required:
                raise ValueError("Invalid compact L5 term descriptor")
            descriptor = {
                "postings": descriptor["postings"],
                "field_postings": descriptor["field_postings"],
                "first_key": prefix,
                "last_key": prefix + MAX_SUFFIX,
            }
        required = {"postings", "field_postings", "first_key", "last_key"}
        fields = descriptor.get("field_postings") if isinstance(descriptor, dict) else None
        if (not isinstance(descriptor, dict) or set(descriptor) != required
                or not isinstance(fields, list) or len(fields) != 3
                or any(type(value) is not int or value < 0 for value in fields)
                or type(descriptor["postings"]) is not int
                or descriptor["postings"] != sum(fields) or descriptor["postings"] < 1
                or not isinstance(descriptor["first_key"], str)
                or not isinstance(descriptor["last_key"], str)):
            raise ValueError("Invalid L5 term descriptor")
        if (not descriptor["first_key"].startswith(prefix)
                or not descriptor["last_key"].startswith(prefix)
                or descriptor["first_key"] > descriptor["last_key"]):
            raise ValueError("Invalid L5 term posting range")
        result = (normalized, descriptor)
        if len(self._term_cache) < MAX_TASK_TERMS:
            self._term_cache[term] = result
        return result

    def iter_postings(self, term: str, *, field: int | None = None, path: str | None = None,
                      after_locator: int = 0, max_postings: int | None = None) -> Iterator[dict]:
        normalized, descriptor = self.term(term)
        if descriptor is None:
            return
        if field is not None and (type(field) is not int or field not in (0, 1, 2)):
            raise ValueError("Invalid L5 posting field filter")
        if path is not None and field is None:
            raise ValueError("L5 path posting filter requires a field")
        if type(after_locator) is not int or after_locator < 0:
            raise ValueError("Invalid L5 posting continuation locator")
        if after_locator and (field is None or path is None):
            raise ValueError("L5 locator continuation requires both field and path filters")
        normalized_path = None
        if path is not None:
            from .cold_codec_v2 import _path
            normalized_path, _ = _path(path)
        first, last = descriptor["first_key"], descriptor["last_key"]
        if field is not None:
            prefix = f"{normalized}{SEP}{field}{SEP}"
            if normalized_path is not None:
                prefix += normalized_path + SEP
            last = prefix + MAX_SUFFIX
            if normalized_path is not None and after_locator:
                prefix += f"{after_locator + 1:020d}"
            first = prefix
        count = 0
        budget = self.max_postings - self.postings_read if max_postings is None else max_postings
        minimum = 0 if max_postings is None else 1
        if type(budget) is not int or not minimum <= budget <= self.max_postings:
            raise ValueError("Invalid L5 posting budget")
        for key, record in self.reader._iter_range(
            self.descriptor["postings_index"], self.postings_kind, first, last,
        ):
            if not self.legacy_storage:
                if record is not None:
                    raise ValueError("Compact L5 posting must derive its record from the key")
                record = _posting_from_compact_key(key, normalized)
            if not isinstance(record, dict) or set(record) != {"term", "field", "path", "locator"}:
                raise ValueError("Invalid L5 posting record")
            if (record["term"] != normalized
                    or key != _posting_key(record["term"], record["field"], record["path"], record["locator"])
                    or record["field"] not in (0, 1, 2)
                    or type(record["locator"]) is not int or record["locator"] < 0
                    or field is not None and record["field"] != field
                    or normalized_path is not None and record["path"] != normalized_path
                    or after_locator and record["locator"] <= after_locator):
                raise ValueError("L5 posting identity mismatch")
            coverage = self.coverage(record["path"])
            if record["field"] == 0 and record["locator"] != 0:
                raise ValueError("Invalid L5 path posting locator")
            if record["field"] == 2 and (
                coverage["index_status"] != "indexed"
                or not 1 <= record["locator"] <= coverage["line_count"]
            ):
                raise ValueError("L5 source posting outside line map")
            if count >= budget or self.postings_read >= self.max_postings:
                raise ValueError("L5 posting work budget exceeded; narrow the task")
            count += 1
            self.postings_read += 1
            yield record
        if (path is None and not after_locator
                and count != (descriptor["postings"] if field is None else descriptor["field_postings"][field])):
            raise ValueError("L5 term posting count mismatch")

    def _validate_line(self, path: str, key: str, record: object, coverage: dict) -> dict:
        if (not isinstance(record, dict)
                or set(record) != {"path", "line", "byte_start", "content_end", "byte_end", "terminator_bytes"}
                or key != _line_key(path, record["line"])):
            raise ValueError("Invalid L5 line map record")
        if (record["path"] != path or type(record["line"]) is not int or record["line"] < 1
                or type(record["byte_start"]) is not int or record["byte_start"] < 0
                or type(record["content_end"]) is not int
                or record["content_end"] < record["byte_start"]
                or type(record["byte_end"]) is not int
                or record["byte_end"] < record["content_end"]
                or record["byte_end"] > coverage["size"]
                or record["terminator_bytes"] != record["byte_end"] - record["content_end"]
                or record["terminator_bytes"] not in (0, 1, 2)):
            raise ValueError("Invalid L5 line byte range")
        return record

    def iter_lines(self, path: str, first: int = 1, last: int | None = None) -> Iterator[dict]:
        coverage = self.coverage(path)
        if coverage["index_status"] != "indexed":
            return
        if last is None:
            last = coverage["line_count"]
        if (type(first) is not int or type(last) is not int
                or first < 1 or last < first or first > coverage["line_count"]):
            return
        last = min(last, coverage["line_count"])
        for key, record in self.reader._iter_range(
            self.descriptor["line_index"], self.lines_kind,
            _line_key(path, first), _line_key(path, last),
        ):
            if not self.legacy_storage:
                record = _line_from_compact_key(path, key, record)
            validated = self._validate_line(path, key, record, coverage)
            if not first <= validated["line"] <= last:
                raise ValueError("L5 line map range mismatch")
            yield validated

    def line(self, path: str, number: int) -> dict:
        for record in self.iter_lines(path, number, number):
            if record["line"] == number:
                return record
        raise ValueError("L5 line map entry not found")

    def read_line_prefix(self, path: str, record: Mapping[str, object],
                         max_bytes: int = MAX_LINE_PREFIX_BYTES,
                         byte_offset: int = 0, *, skip_bom: bool = False) -> dict:
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_LINE_PREFIX_BYTES:
            raise ValueError("Invalid line prefix budget")
        coverage = self.coverage(path)
        validated = self._validate_line(path, _line_key(path, record["line"]), record, coverage)
        line_start = int(validated["byte_start"])
        content_end = int(validated["content_end"])
        end = int(validated["byte_end"])
        if type(byte_offset) is not int or not 0 <= byte_offset <= content_end - line_start:
            raise ValueError("Invalid line continuation offset")
        start = line_start + byte_offset + (3 if skip_bom and byte_offset == 0 else 0)
        if skip_bom and (byte_offset != 0 or content_end < start):
            raise ValueError("Invalid L5 UTF-8 BOM continuation")
        if skip_bom and b"".join(self._source_range(path, line_start, 3)) != codecs.BOM_UTF8:
            raise ValueError("L5 line BOM skip requested without a UTF-8 BOM")
        if start > line_start:
            first = b"".join(self._source_range(path, start, 1))
            if first and first[0] & 0xC0 == 0x80:
                raise ValueError("L5 line continuation is not a UTF-8 boundary")
        content = b""
        next_offset = None
        if start < content_end:
            raw = b"".join(self._source_range(path, start, min(max_bytes + 3, content_end - start)))
            cut = min(max_bytes, len(raw))
            attempts = 0
            while True:
                try:
                    text = raw[:cut].decode("utf-8", "strict")
                    break
                except UnicodeDecodeError:
                    if cut == 0 or attempts >= 3:
                        raise ValueError("Invalid UTF-8 at L5 line continuation")
                    cut -= 1
                    attempts += 1
            if not text and cut == 0:
                raise ValueError("L5 line prefix budget cannot contain one UTF-8 character")
            content = raw[:cut]
            if start + cut < content_end:
                next_offset = start - line_start + cut
        else:
            text = ""
        ending = b""
        if next_offset is None and start + len(content) == content_end:
            ending = b"".join(self._source_range(path, content_end, end - content_end))
            try:
                ending_text = ending.decode("ascii", "strict")
            except UnicodeDecodeError as exc:
                raise ValueError("Invalid L5 line terminator") from exc
            if ending_text not in ("", "\n", "\r", "\r\n"):
                raise ValueError("Invalid L5 line terminator")
        else:
            ending_text = ""
        return {
            "line": validated["line"], "text": text, "ending": ending_text,
            "line_byte_start": line_start, "byte_start": start,
            "byte_end": start + len(content) + len(ending),
            "content_byte_end": start + len(content), "source_byte_end": end,
            "truncated": next_offset is not None, "next_byte_offset": next_offset,
            "sha256": _sha(content + ending),
        }

    def _decoded_line_chunks(self, path: str, record: Mapping[str, object],
                             *, skip_bom: bool) -> Iterator[str]:
        start = int(record["byte_start"]) + (3 if skip_bom else 0)
        length = int(record["content_end"]) - start
        if length < 0:
            raise ValueError("Invalid L5 UTF-8 BOM range")
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        for chunk in self._source_range(path, start, length):
            text = decoder.decode(chunk, final=False)
            if text:
                yield text
        text = decoder.decode(b"", final=True)
        if text:
            yield text

    def has_utf8_bom(self, path: str, record: Mapping[str, object]) -> bool:
        if int(record["line"]) != 1 or int(record["byte_start"]) != 0 or int(record["content_end"]) < 3:
            return False
        return b"".join(self._source_range(path, 0, 3)) == codecs.BOM_UTF8

    def scan_line(self, path: str, record: Mapping[str, object], query: str,
                  *, skip_bom: bool = False) -> dict:
        """Count non-overlapping literal matches with bounded decoder state."""
        if not query or "\n" in query or "\r" in query:
            raise ValueError("Invalid literal line query")
        tail = ""
        position = 0
        next_allowed = 0
        first_column = None
        count = 0
        query_length = len(query)
        for text in self._decoded_line_chunks(path, record, skip_bom=skip_bom):
            combined = tail + text
            base = position - len(tail)
            search = 0
            while True:
                found = combined.find(query, search)
                if found < 0:
                    break
                absolute_start = base + found
                absolute_end = absolute_start + query_length
                if absolute_end > position and absolute_start >= next_allowed:
                    if first_column is None:
                        first_column = absolute_start
                    count += 1
                    next_allowed = absolute_end
                search = found + 1
            position += len(text)
            tail = combined[-(query_length - 1):] if query_length > 1 else ""
        return {"first_column": first_column, "count": count, "char_length": position}

    def read_line_char_range(self, path: str, record: Mapping[str, object],
                             first: int, last: int, *, skip_bom: bool = False) -> str:
        if type(first) is not int or type(last) is not int or not 0 <= first <= last:
            raise ValueError("Invalid L5 line character range")
        if first == last:
            return ""
        pieces: list[str] = []
        position = 0
        for text in self._decoded_line_chunks(path, record, skip_bom=skip_bom):
            local_first = max(0, first - position)
            local_last = min(len(text), last - position)
            if local_first < local_last:
                pieces.append(text[local_first:local_last])
            position += len(text)
            if position >= last:
                break
        result = "".join(pieces)
        if len(result) != last - first:
            raise ValueError("L5 line character range exceeds the source line")
        return result


def verify_context(reader) -> dict:
    """Verify all context metadata with constant resident catalog state."""
    context = ContextReader(reader, max_postings=(1 << 64) - 1,
                            max_source_bytes=MAX_SOURCE_BYTES_PER_QUERY)
    terms = postings = lines = files = 0
    for term, descriptor in reader._iter_tree(context.descriptor["terms_index"], context.terms_kind):
        normalized, validated = context.term(term)
        if normalized != term or validated is None:
            raise ValueError("L5 context term verification failed")
        field_counts = [0, 0, 0]
        for record in context.iter_postings(term, max_postings=(1 << 64) - 1):
            field_counts[record["field"]] += 1
        if field_counts != validated["field_postings"]:
            raise ValueError("L5 context term count verification failed")
        terms += 1
        postings += sum(field_counts)
    if context.postings_read != context.descriptor["coverage"]["posting_records"]:
        raise ValueError("L5 context posting total differs")
    for path, record in reader._iter_tree(context.descriptor["coverage_index"], context.coverage_kind):
        coverage = context.coverage(path)
        expected_line = 1
        expected_byte = 0
        file_lines = 0
        if coverage["index_status"] == "indexed":
            for key, raw in reader._iter_range(
                context.descriptor["line_index"], context.lines_kind,
                _line_key(path, 1), _line_key(path, coverage["line_count"]),
            ):
                if not context.legacy_storage:
                    raw = _line_from_compact_key(path, key, raw)
                line = context._validate_line(path, key, raw, coverage)
                if line["line"] != expected_line or line["byte_start"] != expected_byte:
                    raise ValueError("L5 context line map is discontinuous")
                expected_line += 1
                expected_byte = line["byte_end"]
                file_lines += 1
        if file_lines != coverage["line_count"] or expected_byte != (coverage["size"] if file_lines else 0):
            raise ValueError("L5 context file line coverage mismatch")
        lines += file_lines
        files += 1
    coverage = context.descriptor["coverage"]
    if (terms, postings, lines, files) != (
        coverage["distinct_terms"], coverage["posting_records"],
        coverage["indexed_source_lines"], coverage["source_files"],
    ):
        raise ValueError("L5 context coverage totals differ")
    return {"schema": context.descriptor["schema"], "terms": terms, "postings": postings,
            "lines": lines, "files": files, "integrity": "VERIFIED",
            "completeness": "RECOGNIZED_LEXICAL_TOKENS_ONLY"}


# Bounded COLD/2 L5/2 navigation. Default pages use keyset continuations and
# never materialize a posting list, source file or complete result set in RAM.
NAVIGATION_VERSION = "0.4.0"
OUTPUT_BYTES_DEFAULT = 64 * 1024
OUTPUT_BYTES_MAX = 1024 * 1024
UNBOUNDED_RECORDS_MAX = 100_000
UNBOUNDED_RECORD_BYTES_MAX = 64 * 1024 * 1024
RESULTS_MAX = 1000
CONTEXT_CANDIDATES_DEFAULT = 32
CONTEXT_CANDIDATES_MAX = 10_000
CONTEXT_BLOCK_LINES_MAX = 256
_CURSOR_PREFIX = "v2:"


def _limit(value: object, maximum: int, name: str = "result limit") -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"Invalid {name}: expected 1..{maximum}")
    return value


def _output_limit(value: object) -> int | None:
    if value is None:
        return None
    return _limit(value, OUTPUT_BYTES_MAX, "output byte budget")


def _query(value: object) -> str:
    if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
        raise ValueError("Query must be a nonempty single-line string")
    if len(value) > 4096:
        raise ValueError("Query exceeds 4096 characters")
    try:
        value.encode("utf-8", "strict")
    except UnicodeError as exc:
        raise ValueError("Query is not strict UTF-8") from exc
    return value


def _encoding(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Invalid text encoding")
    if value == "auto":
        return value
    try:
        normalized = codecs.lookup(value).name
    except (LookupError, TypeError) as exc:
        raise ValueError("Unknown text encoding") from exc
    if normalized != "utf-8":
        raise ValueError("L5/2 contextual navigation supports auto or UTF-8 only")
    return normalized


def _path_prefix(value: object) -> str | None:
    if value is None:
        return None
    from .cold_codec_v2 import _path
    return _path(value)[1]


def _extensions(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, bytes)):
        raise ValueError("Extensions must be an iterable of strings")
    result: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise ValueError("Invalid empty extension")
        normalized = _unicode.nfc(value)
        if not normalized.startswith("."):
            normalized = "." + normalized
        if (normalized == "." or "/" in normalized or "\\" in normalized
                or any(_unicode.category(char) in ("Cc", "Cf") for char in normalized)):
            raise ValueError("Invalid extension filter")
        normalized = _unicode.nfc(_unicode.casefold(normalized))
        if normalized not in result:
            result.append(normalized)
    return tuple(result)


def _path_matches(path: str, prefix: str | None, suffixes: tuple[str, ...]) -> bool:
    from .cold_codec_v2 import _path
    identity = _path(path)[1]
    return ((prefix is None or identity == prefix or identity.startswith(prefix + "/"))
            and (not suffixes or any(identity.endswith(item) for item in suffixes)))


def _request_id(operation: str, parameters: Mapping[str, object], reader) -> str:
    digest = hashlib.sha256(b"DUMP-COLD2-L5-CONTEXT-NAVIGATION/2\x00")
    digest.update(_canonical({"operation": operation, "parameters": parameters, "root": reader.root}))
    return digest.hexdigest()


def _cursor(request_id: str, state: Mapping[str, object]) -> str:
    encoded = base64.urlsafe_b64encode(_canonical(state)).decode("ascii").rstrip("=")
    value = f"{_CURSOR_PREFIX}{request_id}:{encoded}"
    if len(value) > 2048:
        raise ValueError("L5 navigation cursor exceeds its bounded size")
    return value


def _cursor_state(value: object, request_id: str, fields: set[str]) -> dict:
    if value is None or value == 0:
        return {}
    if not isinstance(value, str):
        raise ValueError("Invalid L5 navigation cursor")
    parts = value.split(":", 2)
    if len(parts) != 3 or parts[0] != "v2" or parts[1] != request_id or not parts[2]:
        raise ValueError("L5 navigation cursor does not match this operation and archive")
    try:
        encoded = parts[2] + "=" * (-len(parts[2]) % 4)
        raw = base64.b64decode(encoded, altchars=b"-_", validate=True)
        state = json.loads(raw.decode("utf-8", "strict"),
                           parse_constant=lambda item: (_ for _ in ()).throw(ValueError(item)))
    except (ValueError, UnicodeError, binascii.Error, json.JSONDecodeError) as exc:
        raise ValueError("Invalid L5 navigation cursor payload") from exc
    if not isinstance(state, dict) or set(state) != fields:
        raise ValueError("Invalid L5 navigation cursor state")
    canonical = base64.urlsafe_b64encode(_canonical(state)).decode("ascii").rstrip("=")
    if raw != _canonical(state) or parts[2] != canonical:
        raise ValueError("Noncanonical L5 navigation cursor payload")
    return state


def _file_cursor(state: Mapping[str, object], *, content: bool = False) -> tuple[str, int, bool, int]:
    fields = {"path", "line", "skip_file"} | ({"content_chars"} if content else set())
    if set(state) != fields and state:
        raise ValueError("Invalid L5 file cursor fields")
    if not state:
        return "", 0, False, 0
    path = state["path"]
    line = state["line"]
    skip = state["skip_file"]
    chars = state.get("content_chars", 0)
    if (not isinstance(path, str) or not path or type(line) is not int or line < 0
            or type(skip) is not bool or type(chars) is not int or chars < 0):
        raise ValueError("Invalid L5 file cursor values")
    return path, line, skip, chars


class _Page:
    def __init__(self, base: dict, keys: tuple[str, ...], request_id: str, *,
                 limit: int, output_bytes: int | None, finalize=None) -> None:
        self.base = base
        self.keys = keys
        self.request_id = request_id
        self.limit = limit
        self.output_bytes = output_bytes
        self.finalize = finalize

    def _render(self, groups: dict[str, list], states: list[dict], has_more: bool) -> dict:
        result = dict(self.base)
        for key in self.keys:
            result[key] = list(groups[key])
        returned = len(states)
        next_cursor = _cursor(self.request_id, states[-1]) if has_more and states else None
        result.update({
            "request_id": self.request_id, "navigation_version": NAVIGATION_VERSION,
            "returned": returned, "limit": self.limit,
            "has_more": has_more, "next_cursor": next_cursor,
            "truncated": has_more, "complete": not has_more,
            "truncation_reasons": (
                [] if not has_more else
                ["result-limit"] if returned >= self.limit else ["output-bytes"]
            ),
        })
        if self.finalize is not None:
            self.finalize(result, groups, has_more)
        if self.output_bytes is not None:
            result["output"] = {
                "unit": "UTF8_JSON_BYTES_ALL_LF", "budget_bytes": self.output_bytes,
                "returned": returned, "has_more": has_more,
                "next_cursor": next_cursor, "complete": not has_more,
                "total_enumerated": False,
            }
        return result

    def run(self, records: Iterable[tuple[str, dict, dict]]) -> dict:
        """Explicit unbounded compatibility path with fixed operational ceilings."""
        if self.output_bytes is not None:
            raise AssertionError("bounded pages must use _run_page")
        groups = {key: [] for key in self.keys}
        states: list[dict] = []
        record_bytes = 0
        for key, record, state in records:
            if key not in groups:
                raise ValueError("Invalid L5 navigation record key")
            if len(states) >= UNBOUNDED_RECORDS_MAX:
                raise ValueError("L5 unbounded compatibility record ceiling exceeded")
            record_bytes += len(_canonical(record)) + len(_canonical(state))
            if record_bytes > UNBOUNDED_RECORD_BYTES_MAX:
                raise ValueError("L5 unbounded compatibility record byte ceiling exceeded")
            groups[key].append(record)
            states.append(state)
        result = self._render(groups, states, False)
        result["limit"] = len(states)
        result["storage_scope"] = "EXPLICIT_UNBOUNDED_CALLER_CONVENIENCE"
        result["operational_ceilings"] = {
            "records": UNBOUNDED_RECORDS_MAX,
            "record_bytes": UNBOUNDED_RECORD_BYTES_MAX,
        }
        return result


def _run_page(base: dict, keys: tuple[str, ...], request_id: str, *,
              limit: int, output_bytes: int | None, records: Iterable[tuple[str, dict, dict]],
              finalize=None) -> dict:
    """Run a page while preserving exact cross-key sequence order on shrink."""
    page = _Page(base, keys, request_id, limit=limit, output_bytes=output_bytes, finalize=finalize)
    if output_bytes is None:
        return page.run(records)
    groups = {key: [] for key in keys}
    sequence: list[tuple[str, dict, dict]] = []
    iterator = iter(records)
    has_more = False
    while True:
        try:
            item = next(iterator)
        except StopIteration:
            break
        if len(sequence) >= limit:
            has_more = True
            break
        key, record, state = item
        if key not in groups:
            raise ValueError("Invalid L5 navigation record key")
        sequence.append(item)
        groups[key].append(record)
        candidate = page._render(groups, [entry[2] for entry in sequence], True)
        if len(_canonical(candidate) + b"\n") > output_bytes:
            sequence.pop()
            groups[key].pop()
            has_more = True
            break
    if has_more and not sequence:
        raise ValueError("L5 output budget cannot contain the response envelope and first complete record")
    while True:
        states = [entry[2] for entry in sequence]
        result = page._render(groups, states, has_more)
        size = len(_canonical(result) + b"\n")
        if size <= output_bytes:
            result["output"]["bytes"] = size
            return result
        if not sequence:
            raise ValueError("L5 output budget cannot contain the response envelope or first record")
        key, _record, _state = sequence.pop()
        groups[key].pop()
        has_more = True


def _coverage(context: ContextReader, prefix: str | None, suffixes: tuple[str, ...],
              state: Mapping[str, object] | None = None) -> Iterator[tuple[str, dict]]:
    resume_path = ""
    if state:
        resume_path = str(state["path"])
        first = resume_path + "\x00" if state["skip_file"] else resume_path
    else:
        first = ""
    for key, _raw in context.reader._iter_range(
        context.descriptor["coverage_index"], context.coverage_kind, first, MAX_SUFFIX,
    ):
        if not _path_matches(key, prefix, suffixes):
            continue
        coverage = context.coverage(key)
        yield key, coverage


def _selected_file_count(context: ContextReader, prefix: str | None,
                         suffixes: tuple[str, ...]) -> int:
    if prefix is None and not suffixes:
        return int(context.descriptor["coverage"]["source_files"])
    count = 0
    for _source_path, _record in _coverage(context, prefix, suffixes):
        count += 1
    return count


def _skip_status(coverage: Mapping[str, object]) -> tuple[str, str]:
    warnings = coverage["warnings"]
    if "binary_control_characters" in warnings:
        return "binary", "NUL or disallowed control character detected"
    return "unsupported-encoding", "No recognized BOM and payload is not strict UTF-8"


def _select_source_term(context: ContextReader, query: str) -> str | None:
    """Select a posting superset only when literal token boundaries are proven.

    An edge token can extend into adjacent source text, and tokens above 128
    bytes are hashed. Without non-token literal edges no exact term is a proven
    superset, so the caller must scan lines instead of risking false negatives.
    """
    token_bytes = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$"
    if query[0].encode("utf-8")[0] in token_bytes or query[-1].encode("utf-8")[0] in token_bytes:
        return None
    terms = legacy.tokenize(query)
    if len(terms) > MAX_TASK_TERMS:
        return None
    selected: tuple[int, str] | None = None
    for term in terms:
        normalized, descriptor = context.term(term)
        if descriptor is None or not descriptor["field_postings"][2]:
            continue
        candidate = (descriptor["field_postings"][2], normalized)
        if selected is None or candidate < selected:
            selected = candidate
    return selected[1] if selected is not None else None


def _candidate_lines(context: ContextReader, path: str, term: str | None,
                     after_line: int = 0) -> Iterator[dict]:
    if term is None:
        yield from context.iter_lines(path, after_line + 1)
        return
    for posting in context.iter_postings(term, field=2, path=path, after_locator=after_line):
        yield context.line(path, posting["locator"])


def _skip_bom(context: ContextReader, path: str, line: Mapping[str, object], encoding: str) -> bool:
    return encoding == "auto" and int(line["line"]) == 1 and context.has_utf8_bom(path, line)


def _scope(context: ContextReader) -> dict:
    return {
        "decoder": context.descriptor["decoder_min"], "verification_scope": "SELECTIVE",
        "structural_scope": "FULL", "payload_scope": "SELECTIVE_SOURCE_RANGES",
        "authenticity": "UNVERIFIED", "source_fidelity": "UNVERIFIED",
        "context_coverage": context.descriptor["coverage"],
        "completeness": "RECOGNIZED_LEXICAL_TOKENS_ONLY",
        "storage_model": (
            "KEYSET_PAGINATED_MERKLE_TREES_SQLITE_BUILD_SPOOL"
            if context.legacy_storage else context.descriptor["storage_model"]
        ),
    }


def grep_context2(stream, query: str, *, path: str | None = None,
                  extensions: Iterable[str] | None = None,
                  limit: int = 100, max_line_chars: int = 2048,
                  max_output_chars: int | None = None,
                  max_bytes: int = 64 * 1024 * 1024, max_postings: int = 2_000_000,
                  encoding: str = "auto", cursor: object = None,
                  output_bytes: int | None = OUTPUT_BYTES_DEFAULT) -> dict:
    """Literal case-sensitive grep, first match per line, with keyset pages."""
    from .cold_codec_v2 import Reader
    query = _query(query)
    limit = _limit(limit, RESULTS_MAX)
    max_line_chars = _limit(max_line_chars, 16 * 1024, "line character limit")
    if max_output_chars is not None:
        max_output_chars = _limit(max_output_chars, 1024 * 1024, "absolute content limit")
    max_bytes = _limit(max_bytes, MAX_SOURCE_BYTES_PER_QUERY, "source byte budget")
    max_postings = _limit(max_postings, 50_000_000, "posting work budget")
    encoding = _encoding(encoding)
    output_bytes = _output_limit(output_bytes)
    prefix = _path_prefix(path)
    suffixes = _extensions(extensions)
    reader = Reader(stream)
    context = ContextReader(reader, max_postings=max_postings, max_source_bytes=max_bytes)
    parameters = {"query": query, "path": path, "extensions": suffixes,
                  "max_line_chars": max_line_chars, "max_output_chars": max_output_chars,
                  "encoding": encoding}
    request_id = _request_id("grep", parameters, reader)
    state = _cursor_state(cursor, request_id, {"path", "line", "skip_file", "content_chars"})
    resume_path, resume_line, resume_skip, initial_chars = _file_cursor(state, content=True)
    term = _select_source_term(context, query)
    files_selected = _selected_file_count(context, prefix, suffixes)

    def records():
        content_chars = initial_chars
        for source_path, coverage in _coverage(context, prefix, suffixes, state):
            if coverage["index_status"] != "indexed":
                status, detail = _skip_status(coverage)
                record = {"path": source_path, "status": status,
                          "encoding": "unknown", "detail": detail}
                next_state = {"path": source_path, "line": 0, "skip_file": True,
                              "content_chars": content_chars}
                yield "skipped", record, next_state
                continue
            after = resume_line if source_path == resume_path and not resume_skip else 0
            for line in _candidate_lines(context, source_path, term, after):
                skip_bom = _skip_bom(context, source_path, line, encoding)
                scan = context.scan_line(source_path, line, query, skip_bom=skip_bom)
                column = scan["first_column"]
                if column is None:
                    continue
                char_length = int(scan["char_length"])
                if char_length <= max_line_chars:
                    text_offset = 0
                    text_last = char_length
                else:
                    center = column + len(query) // 2
                    text_offset = max(0, center - max_line_chars // 2)
                    text_offset = min(text_offset, char_length - max_line_chars)
                    text_last = text_offset + max_line_chars
                text = context.read_line_char_range(
                    source_path, line, text_offset, text_last, skip_bom=skip_bom,
                )
                content_chars += len(text)
                if max_output_chars is not None and content_chars > max_output_chars:
                    raise ValueError("Grep absolute content limit exceeded; use output-bytes pagination")
                record = {"path": source_path, "line": line["line"], "column": column + 1,
                          "text": text, "text_offset": text_offset,
                          "text_truncated": char_length > max_line_chars, "encoding": "utf-8"}
                next_state = {"path": source_path, "line": line["line"], "skip_file": False,
                              "content_chars": content_chars}
                yield "matches", record, next_state

    def finalize(result, groups, has_more):
        matches = groups["matches"]
        skipped = groups["skipped"]
        result["summary"] = {
            "files_selected": files_selected,
            "files_with_matches_returned": len({item["path"] for item in matches}),
            "files_skipped_returned": len(skipped), "matches_returned": len(matches),
            "postings_read": context.postings_read, "source_bytes_read": context.source_bytes_read,
            "content_chars_returned": sum(len(item["text"]) for item in matches),
            "scope": "CURRENT_PAGE_PLUS_READ_AHEAD_WORK",
        }
        result["skipped_truncated"] = has_more and bool(groups["skipped"])

    base = {"operation": "grep", "query": query,
            "filters": {"path": path, "extensions": list(suffixes)},
            "encoding": encoding, "match_semantics": "LITERAL_CASE_SENSITIVE_FIRST_MATCH_PER_LINE",
            "candidate_term": term,
            "candidate_model": "PROVEN_BOUNDED_TOKEN_SUPERSET_ELSE_FULL_LINE_SCAN_THEN_EXACT_UTF8",
            **_scope(context)}
    return _run_page(base, ("matches", "skipped"), request_id, limit=limit,
                     output_bytes=output_bytes, records=records(), finalize=finalize)


def grep_count_context2(stream, query: str, *, path: str | None = None,
                        extensions: Iterable[str] | None = None,
                        max_bytes: int = 64 * 1024 * 1024, max_postings: int = 2_000_000,
                        encoding: str = "auto", cursor: object = None,
                        output_bytes: int | None = OUTPUT_BYTES_DEFAULT,
                        limit: int = 100) -> dict:
    """Count every non-overlapping literal occurrence, one record per file."""
    from .cold_codec_v2 import Reader
    query = _query(query)
    limit = _limit(limit, RESULTS_MAX)
    max_bytes = _limit(max_bytes, MAX_SOURCE_BYTES_PER_QUERY, "source byte budget")
    max_postings = _limit(max_postings, 50_000_000, "posting work budget")
    encoding = _encoding(encoding)
    output_bytes = _output_limit(output_bytes)
    prefix = _path_prefix(path)
    suffixes = _extensions(extensions)
    reader = Reader(stream)
    context = ContextReader(reader, max_postings=max_postings, max_source_bytes=max_bytes)
    parameters = {"query": query, "path": path, "extensions": suffixes, "encoding": encoding}
    request_id = _request_id("grep-count", parameters, reader)
    state = _cursor_state(cursor, request_id, {"path", "line", "skip_file"})
    _file_cursor(state)
    term = _select_source_term(context, query)
    files_selected = _selected_file_count(context, prefix, suffixes)

    def records():
        for source_path, coverage in _coverage(context, prefix, suffixes, state):
            next_state = {"path": source_path, "line": 0, "skip_file": True}
            if coverage["index_status"] != "indexed":
                status, _detail = _skip_status(coverage)
                yield "files", {"path": source_path, "status": status, "matches": 0}, next_state
                continue
            total = 0
            for line in _candidate_lines(context, source_path, term):
                skip_bom = _skip_bom(context, source_path, line, encoding)
                total += int(context.scan_line(source_path, line, query, skip_bom=skip_bom)["count"])
            if total:
                yield "files", {"path": source_path, "matches": total}, next_state

    def finalize(result, groups, has_more):
        files = groups["files"]
        result["total_matches"] = sum(int(item["matches"]) for item in files)
        result["files_with_matches"] = sum("status" not in item for item in files)
        result["files_skipped"] = sum("status" in item for item in files)
        result["files_selected"] = files_selected
        result["summary"] = {"postings_read": context.postings_read,
                             "source_bytes_read": context.source_bytes_read,
                             "scope": "CURRENT_PAGE_PLUS_READ_AHEAD_WORK"}

    base = {"operation": "grep-count", "query": query,
            "filters": {"path": path, "extensions": list(suffixes)},
            "encoding": encoding, "match_semantics": "LITERAL_CASE_NON_OVERLAPPING",
            "record_model": "MATCHING_AND_SKIPPED_FILES", "candidate_term": term,
            "candidate_model": "PROVEN_BOUNDED_TOKEN_SUPERSET_ELSE_FULL_LINE_SCAN_THEN_EXACT_UTF8",
            "total_enumerated": False, **_scope(context)}
    return _run_page(base, ("files",), request_id, limit=limit,
                     output_bytes=output_bytes, records=records(), finalize=finalize)


def _ranges(start: int | None, end: int | None,
            ranges: Iterable[tuple[int, int]] | None) -> list[tuple[int, int]]:
    if ranges is None:
        if start is None or end is None:
            raise ValueError("Extract-lines requires start/end or at least one range")
        raw = [(start, end)]
    else:
        if start is not None or end is not None or isinstance(ranges, (str, bytes)):
            raise ValueError("Invalid extract-lines ranges")
        raw = list(ranges)
    if not 1 <= len(raw) <= 100:
        raise ValueError("Invalid extract-lines range count")
    validated: list[tuple[int, int]] = []
    for item in raw:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError("Invalid extract-lines range")
        first, last = item
        if (type(first) is not int or type(last) is not int
                or not 1 <= first <= last or last > (1 << 64) - 1):
            raise ValueError("Invalid extract-lines range bounds")
        validated.append((first, last))
    validated.sort()
    merged: list[tuple[int, int]] = []
    for first, last in validated:
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
        else:
            merged.append((first, last))
    return merged


def extract_lines_context2(stream, path: str, start: int | None = None, end: int | None = None,
                           *, ranges: Iterable[tuple[int, int]] | None = None,
                           limit: int = 1000, max_output_chars: int | None = None,
                           encoding: str = "auto", cursor: object = None,
                           output_bytes: int | None = OUTPUT_BYTES_DEFAULT,
                           max_bytes: int = MAX_SOURCE_BYTES_PER_QUERY) -> dict:
    """Extract exact line ranges; long lines continue at UTF-8 byte boundaries."""
    from .cold_codec_v2 import Reader, _path
    selected = _ranges(start, end, ranges)
    limit = _limit(limit, 10_000, "extract-lines limit")
    if max_output_chars is not None:
        max_output_chars = _limit(max_output_chars, 1024 * 1024, "absolute content limit")
    encoding = _encoding(encoding)
    output_bytes = _output_limit(output_bytes)
    max_bytes = _limit(max_bytes, MAX_SOURCE_BYTES_PER_QUERY, "source byte budget")
    reader = Reader(stream)
    normalized, _ = _path(path)
    source = reader.file(normalized)
    context = ContextReader(reader, max_postings=1, max_source_bytes=max_bytes)
    coverage = context.coverage(normalized)
    parameters = {"path": normalized, "ranges": selected,
                  "max_output_chars": max_output_chars, "encoding": encoding}
    request_id = _request_id("extract-lines", parameters, reader)
    state = _cursor_state(cursor, request_id, {"range", "line", "offset", "content_chars"})
    if state:
        if (type(state["range"]) is not int or not 0 <= state["range"] <= len(selected)
                or type(state["line"]) is not int or state["line"] < 1
                or type(state["offset"]) is not int or state["offset"] < 0
                or type(state["content_chars"]) is not int or state["content_chars"] < 0):
            raise ValueError("Invalid extract-lines cursor values")
    status = "ok" if coverage["index_status"] == "indexed" else _skip_status(coverage)[0]
    detail = None if status == "ok" else _skip_status(coverage)[1]
    prefix_bytes = min(
        MAX_LINE_PREFIX_BYTES,
        max(1024, (OUTPUT_BYTES_DEFAULT if output_bytes is None else output_bytes) // 4),
    )

    def records():
        if status != "ok":
            return
        resume_range = state.get("range", 0)
        resume_line = state.get("line", 1)
        resume_offset = state.get("offset", 0)
        content_chars = state.get("content_chars", 0)
        for range_index, (first, last) in enumerate(selected):
            if range_index < resume_range:
                continue
            first_line = max(first, resume_line) if range_index == resume_range else first
            if first_line > last:
                continue
            for line in context.iter_lines(normalized, first_line, last):
                offset = resume_offset if range_index == resume_range and line["line"] == resume_line else 0
                skip_bom = _skip_bom(context, normalized, line, encoding) if offset == 0 else False
                while True:
                    piece = context.read_line_prefix(
                        normalized, line, max_bytes=prefix_bytes,
                        byte_offset=offset, skip_bom=skip_bom,
                    )
                    content_chars += len(piece["text"]) + len(piece["ending"])
                    if max_output_chars is not None and content_chars > max_output_chars:
                        raise ValueError("Extract-lines absolute content limit exceeded; use output-bytes pagination")
                    record = dict(piece)
                    next_offset = piece["next_byte_offset"]
                    if next_offset is not None:
                        next_state = {"range": range_index, "line": line["line"],
                                      "offset": next_offset, "content_chars": content_chars}
                    elif line["line"] < last:
                        next_state = {"range": range_index, "line": line["line"] + 1,
                                      "offset": 0, "content_chars": content_chars}
                    else:
                        next_state = {"range": range_index + 1, "line": 1,
                                      "offset": 0, "content_chars": content_chars}
                    yield "lines", record, next_state
                    if next_offset is None:
                        break
                    offset = next_offset
                    skip_bom = False

    def finalize(result, groups, has_more):
        lines = groups["lines"]
        result["selected_lines"] = len(lines)
        result["returned_lines"] = len(lines)
        result["output_chars"] = sum(len(item["text"]) + len(item["ending"]) for item in lines)
        result["summary"] = {"source_bytes_read": context.source_bytes_read,
                             "scope": "CURRENT_PAGE_PLUS_READ_AHEAD_WORK"}

    base = {"operation": "extract-lines", "path": normalized, "status": status,
            "encoding": "utf-8" if status == "ok" else "unknown",
            "bom": bool(encoding == "auto" and status == "ok" and coverage["size"] >= 3
                        and b"".join(context._source_range(normalized, 0, 3)) == codecs.BOM_UTF8),
            "detail": detail, "ranges": selected,
            "total_lines": coverage["line_count"] if status == "ok" else None,
            "line_model": "LF_CRLF_CR_SPLIT_UTF8_BYTE_CONTINUATION",
            "verification": {"path": normalized, "size": source["size"], "sha256": source["sha256"],
                             "verification_scope": "SELECTIVE_RANGES",
                             "payload_scope": "SELECTIVE_SOURCE_RANGES"},
            **_scope(context)}
    return _run_page(base, ("lines",), request_id, limit=limit,
                     output_bytes=output_bytes, records=records(), finalize=finalize)


def grep_context_blocks_context2(stream, query: str, *, before: int = 2, after: int = 2,
                                 path: str | None = None,
                                 extensions: Iterable[str] | None = None,
                                 max_bytes: int = 64 * 1024 * 1024,
                                 max_postings: int = 2_000_000,
                                 encoding: str = "auto", cursor: object = None,
                                 output_bytes: int | None = OUTPUT_BYTES_DEFAULT,
                                 limit: int = 20) -> dict:
    """Return merged lexical intervals with bounded lines and exact match counts."""
    from .cold_codec_v2 import Reader
    query = _query(query)
    if type(before) is not int or not 0 <= before <= 64:
        raise ValueError("Invalid preceding context line count")
    if type(after) is not int or not 0 <= after <= 64:
        raise ValueError("Invalid following context line count")
    limit = _limit(limit, RESULTS_MAX)
    max_bytes = _limit(max_bytes, MAX_SOURCE_BYTES_PER_QUERY, "source byte budget")
    max_postings = _limit(max_postings, 50_000_000, "posting work budget")
    encoding = _encoding(encoding)
    output_bytes = _output_limit(output_bytes)
    prefix = _path_prefix(path)
    suffixes = _extensions(extensions)
    reader = Reader(stream)
    context = ContextReader(reader, max_postings=max_postings, max_source_bytes=max_bytes)
    parameters = {"query": query, "before": before, "after": after,
                  "path": path, "extensions": suffixes, "encoding": encoding}
    request_id = _request_id("grep-context", parameters, reader)
    state = _cursor_state(cursor, request_id, {"path", "line", "skip_file"})
    resume_path, resume_line, resume_skip, _ = _file_cursor(state)
    term = _select_source_term(context, query)
    files_selected = _selected_file_count(context, prefix, suffixes)
    prefix_bytes = min(
        MAX_LINE_PREFIX_BYTES,
        max(1024, (OUTPUT_BYTES_DEFAULT if output_bytes is None else output_bytes) // 8),
    )

    def materialize(source_path: str, coverage: dict, interval: dict) -> dict:
        first = max(1, int(interval["start_line"]))
        last = min(int(coverage["line_count"]), int(interval["end_line"]))
        if last - first + 1 > CONTEXT_BLOCK_LINES_MAX:
            raise ValueError("Grep-context block line budget exceeded; narrow the query or context size")
        lines = []
        truncated = False
        for line in context.iter_lines(source_path, first, last):
            skip_bom = _skip_bom(context, source_path, line, encoding)
            piece = context.read_line_prefix(
                source_path, line, max_bytes=prefix_bytes, skip_bom=skip_bom,
            )
            truncated = truncated or bool(piece["truncated"])
            lines.append({
                "line": piece["line"], "text": piece["text"], "ending": piece["ending"],
                "truncated": piece["truncated"], "next_byte_offset": piece["next_byte_offset"],
                "byte_start": piece["byte_start"], "byte_end": piece["byte_end"],
            })
        if len(lines) != last - first + 1:
            raise ValueError("L5 context block line map is incomplete")
        return {
            "path": source_path, "start_line": first, "end_line": last,
            "match_lines": interval["match_lines"], "match_count": interval["match_count"],
            "last_match_line": interval["last_match"], "lines": lines,
            "source_truncated": truncated,
            "context_truncated": bool(interval.get("context_truncated", False)),
            "long_line_continuation": "extract-lines" if truncated else None,
        }

    def records():
        for source_path, coverage in _coverage(context, prefix, suffixes, state):
            if coverage["index_status"] != "indexed":
                status, detail = _skip_status(coverage)
                record = {"path": source_path, "status": status,
                          "encoding": "unknown", "detail": detail}
                yield "skipped", record, {"path": source_path, "line": 0, "skip_file": True}
                continue
            after_line = resume_line if source_path == resume_path and not resume_skip else 0
            current = None
            current_bucket = None
            for line in _candidate_lines(context, source_path, term, after_line):
                skip_bom = _skip_bom(context, source_path, line, encoding)
                count = int(context.scan_line(source_path, line, query, skip_bom=skip_bom)["count"])
                if not count:
                    continue
                number = int(line["line"])
                bucket = (number - 1) // CONTEXT_BLOCK_LINES_MAX
                bucket_first = bucket * CONTEXT_BLOCK_LINES_MAX + 1
                bucket_last = min(int(coverage["line_count"]), bucket_first + CONTEXT_BLOCK_LINES_MAX - 1)
                desired_first = max(bucket_first, number - before)
                desired_last = min(bucket_last, number + after)
                truncated = desired_first > number - before or desired_last < number + after
                if (current is not None and bucket == current_bucket
                        and desired_first <= int(current["end_line"]) + 1):
                    current["end_line"] = max(int(current["end_line"]), desired_last)
                    current["match_lines"].append(number)
                    current["match_count"] += count
                    current["last_match"] = number
                    current["context_truncated"] = bool(current["context_truncated"]) or truncated
                    continue
                if current is not None:
                    record = materialize(source_path, coverage, current)
                    next_state = {"path": source_path, "line": current["last_match"], "skip_file": False}
                    yield "contexts", record, next_state
                current = {
                    "start_line": desired_first, "end_line": desired_last,
                    "match_lines": [number], "match_count": count, "last_match": number,
                    "context_truncated": truncated,
                }
                current_bucket = bucket
            if current is not None:
                record = materialize(source_path, coverage, current)
                next_state = {"path": source_path, "line": current["last_match"], "skip_file": False}
                yield "contexts", record, next_state

    def finalize(result, groups, has_more):
        contexts = groups["contexts"]
        result["total_matches"] = sum(int(item["match_count"]) for item in contexts)
        result["files_with_matches"] = len({item["path"] for item in contexts})
        result["files_selected"] = files_selected
        result["files_skipped"] = len(groups["skipped"])
        result["context_blocks"] = len(contexts)
        result["summary"] = {"postings_read": context.postings_read,
                             "source_bytes_read": context.source_bytes_read,
                             "scope": "CURRENT_PAGE_PLUS_READ_AHEAD_WORK"}

    base = {"operation": "grep-context", "query": query,
            "filters": {"path": path, "extensions": list(suffixes)},
            "encoding": encoding, "match_semantics": "LITERAL_CASE_NON_OVERLAPPING",
            "context_model": "FIXED_256_LINE_BUCKETS_MERGE_WITHIN_BUCKET_WITHOUT_LINE_DUPLICATION",
            "candidate_model": "PROVEN_BOUNDED_TOKEN_SUPERSET_ELSE_FULL_LINE_SCAN_THEN_EXACT_UTF8",
            "line_model": "LF_CRLF_CR_SPLIT_BOUNDED_UTF8_PREFIX",
            "context_block_lines_max": CONTEXT_BLOCK_LINES_MAX,
            "candidate_term": term, "total_enumerated": False, **_scope(context)}
    return _run_page(base, ("contexts", "skipped"), request_id, limit=limit,
                     output_bytes=output_bytes, records=records(), finalize=finalize)


def _symbol_matches(reader, path: str, terms: tuple[str, ...], *, cap: int = 32) -> list[dict]:
    from .cold_structure_v2 import iter_symbols
    selected = set(terms)
    folded_terms = {_unicode.casefold(term) for term in terms}
    matches: list[dict] = []
    for symbol in iter_symbols(reader, path=path):
        if symbol["kind"] == "module":
            continue
        name = str(symbol["name"])
        qualified = str(symbol["qualified_name"])
        folded_name = _unicode.casefold(name)
        folded_qualified = _unicode.casefold(qualified)
        matched = selected & (set(legacy.tokenize(name)) | set(legacy.tokenize(qualified)))
        exact = any(term in {folded_name, folded_qualified} for term in folded_terms)
        phrase = any(len(term) >= 3 and term in folded_qualified for term in folded_terms)
        if not matched and not exact and not phrase:
            continue
        score = 6 * len(matched) + (20 if exact else 0) + (10 if phrase else 0)
        matches.append({"symbol": symbol, "score": score,
                        "matched_terms": sorted(matched), "exact": exact, "phrase": phrase})
        matches.sort(key=lambda item: (-int(item["score"]), int(item["symbol"]["line_start"]),
                                       int(item["symbol"]["line_end"]), str(item["symbol"]["id"])))
        if len(matches) > cap:
            matches.pop()
    return matches


def _interval(first: int, last: int, tier: int, score: int, reason: str) -> dict:
    return {"first": first, "last": last, "tier": tier, "score": int(score),
            "reasons": {reason}}


def _merge_intervals(intervals: list[dict], *, cap: int = 64) -> tuple[list[dict], int]:
    intervals.sort(key=lambda item: (int(item["first"]), int(item["last"]),
                                     int(item["tier"]), -int(item["score"])))
    merged: list[dict] = []
    for interval in intervals:
        if merged and int(interval["first"]) <= int(merged[-1]["last"]) + 1:
            target = merged[-1]
            target["first"] = min(int(target["first"]), int(interval["first"]))
            target["last"] = max(int(target["last"]), int(interval["last"]))
            target["tier"] = min(int(target["tier"]), int(interval["tier"]))
            target["score"] = max(int(target["score"]), int(interval["score"]))
            target["reasons"].update(interval["reasons"])
        else:
            merged.append(interval)
    merged.sort(key=lambda item: (int(item["tier"]), -int(item["score"]),
                                  int(item["first"]), int(item["last"])))
    omitted = max(0, len(merged) - cap)
    return merged[:cap], omitted


def context_context2(stream, task: str, *, direction: str = "both", depth: int = 1,
                     relations: Iterable[str] = (), context_lines: int = 2,
                     max_bytes: int = 64 * 1024 * 1024, max_postings: int = 2_000_000,
                     max_candidates: int = CONTEXT_CANDIDATES_DEFAULT,
                     limit: int = 100, cursor: object = None,
                     output_bytes: int | None = OUTPUT_BYTES_DEFAULT) -> dict:
    """Assemble ranked task context from postings, L4 symbols and L5 graph edges.

    Query aggregation uses a temporary SQLite spool. Candidate keyset pages and
    per-file excerpt ceilings bound resident memory; ranking remains heuristic.
    """
    from .cold_codec_v2 import Reader
    from .cold_context import normalize_task, MAX_CONTEXT_LINES
    from .cold_graph import RELATION_TYPES, file_node_id
    from .cold_graph_v2 import GraphReader
    normalized_task = normalize_task(task)
    terms = tuple(sorted(set(legacy.tokenize(normalized_task))))
    if not terms:
        raise ValueError("L5 context task must include searchable terms")
    if len(terms) > MAX_TASK_TERMS:
        raise ValueError("L5 context task exceeds its distinct term budget")
    if direction not in ("outbound", "inbound", "both"):
        raise ValueError("Invalid L5 context direction")
    if type(depth) is not int or not 0 <= depth <= 4:
        raise ValueError("L5 context depth must be between 0 and 4")
    if type(context_lines) is not int or not 0 <= context_lines <= MAX_CONTEXT_LINES:
        raise ValueError("Invalid L5 context line count")
    relation_tuple = tuple(sorted(set(relations)))
    if len(relation_tuple) > 32 or any(item not in RELATION_TYPES for item in relation_tuple):
        raise ValueError("Invalid L5 context relation filter")
    limit = _limit(limit, RESULTS_MAX)
    max_candidates = _limit(max_candidates, CONTEXT_CANDIDATES_MAX, "candidate budget")
    max_bytes = _limit(max_bytes, MAX_SOURCE_BYTES_PER_QUERY, "source byte budget")
    max_postings = _limit(max_postings, 50_000_000, "posting work budget")
    output_bytes = _output_limit(output_bytes)
    reader = Reader(stream)
    context = ContextReader(reader, max_postings=max_postings, max_source_bytes=max_bytes)
    graph = GraphReader(reader)
    parameters = {"task": normalized_task, "direction": direction, "depth": depth,
                  "relations": relation_tuple, "context_lines": context_lines,
                  "max_bytes": max_bytes, "max_postings": max_postings,
                  "max_candidates": max_candidates}
    request_id = _request_id("context", parameters, reader)
    state = _cursor_state(cursor, request_id, {"score", "path", "count"})
    if state and (type(state["score"]) is not int
                  or not isinstance(state["path"], str) or not state["path"]
                  or type(state["count"]) is not int
                  or not 0 <= state["count"] < max_candidates):
        raise ValueError("Invalid L5 context cursor values")
    initial_candidate_count = int(state["count"]) if state else 0
    prefix_bytes = min(
        MAX_LINE_PREFIX_BYTES,
        max(1024, (OUTPUT_BYTES_DEFAULT if output_bytes is None else output_bytes) // 8),
    )
    temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold2-context-query-")
    try:
        connection = sqlite3.connect(str(Path(temporary.name) / "query.sqlite"))
    except BaseException:
        temporary.cleanup()
        raise
    try:
        connection.execute("PRAGMA cache_size=-1024")
        connection.execute("PRAGMA temporary_store=FILE")
        connection.execute(
            "CREATE TABLE scores (path TEXT PRIMARY KEY, path_score INTEGER NOT NULL DEFAULT 0, "
            "symbol_score INTEGER NOT NULL DEFAULT 0, lexical_score INTEGER NOT NULL DEFAULT 0, "
            "graph_score INTEGER NOT NULL DEFAULT 0, explicit_score INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID"
        )
        connection.execute("CREATE TABLE lexical_lines (path TEXT NOT NULL, line INTEGER NOT NULL, PRIMARY KEY(path, line)) WITHOUT ROWID")
        connection.execute(
            "CREATE TABLE graph_nodes (id TEXT PRIMARY KEY, path TEXT NOT NULL, depth INTEGER NOT NULL, "
            "kind TEXT NOT NULL, line_start INTEGER NOT NULL, line_end INTEGER NOT NULL) WITHOUT ROWID"
        )
        connection.execute("CREATE INDEX graph_nodes_by_path ON graph_nodes(path, depth, id)")

        def ensure(path: str) -> None:
            connection.execute("INSERT OR IGNORE INTO scores(path) VALUES (?)", (path,))

        def add_posting(record: dict) -> None:
            path = record["path"]
            field = record["field"]
            ensure(path)
            if field == 0:
                connection.execute("UPDATE scores SET path_score=MIN(64, path_score+8) WHERE path=?", (path,))
            elif field == 1:
                connection.execute("UPDATE scores SET symbol_score=MIN(64, symbol_score+6) WHERE path=?", (path,))
            else:
                connection.execute("UPDATE scores SET lexical_score=MIN(20, lexical_score+2) WHERE path=?", (path,))
                connection.execute("INSERT OR IGNORE INTO lexical_lines(path, line) VALUES (?, ?)",
                                   (path, record["locator"]))

        for term in terms:
            for posting in context.iter_postings(term):
                add_posting(posting)

        def row_for(path: str) -> dict:
            row = connection.execute(
                "SELECT path, path_score, symbol_score, lexical_score, graph_score, explicit_score "
                "FROM scores WHERE path=?", (path,),
            ).fetchone()
            if row is None:
                raise ValueError("L5 context candidate score not found")
            keys = ("path", "path_score", "symbol_score", "lexical_score", "graph_score", "explicit_score")
            result = dict(zip(keys, row))
            result["score"] = sum(int(result[key]) for key in keys[1:])
            return result

        def direct_rows(cap: int) -> list[dict]:
            rows = connection.execute(
                "SELECT path, path_score+symbol_score+lexical_score+explicit_score AS score "
                "FROM scores WHERE path_score+symbol_score+lexical_score+explicit_score>0 "
                "ORDER BY score DESC, path COLLATE BINARY LIMIT ?", (cap,),
            ).fetchall()
            return [{"path": row[0], "score": int(row[1])} for row in rows]

        def add_graph_node(identifier: str, current_depth: int, summary: dict | None = None) -> None:
            node = summary or graph.node_summary(identifier)
            path = str(node["path"])
            kind = str(node["type"])
            line_start = int(node.get("line_start", 1 if kind == "file" else 0))
            line_end = int(node.get("line_end", 24 if kind == "file" else line_start))
            connection.execute(
                "INSERT OR REPLACE INTO graph_nodes(id, path, depth, kind, line_start, line_end) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (identifier, path, current_depth, kind, line_start, line_end),
            )
            ensure(path)
            score = max(1, 90 - 4 * current_depth) if current_depth else 0
            connection.execute("UPDATE scores SET graph_score=MAX(graph_score, ?) WHERE path=?", (score, path))

        explicit_targets: list[dict] = []
        if re.fullmatch(r"(?:l4:|l5f:)[0-9a-f]{64}", normalized_task):
            explicit_targets = graph.resolve_targets(normalized_task)
            for target in explicit_targets:
                ensure(str(target["path"]))
                connection.execute("UPDATE scores SET explicit_score=100 WHERE path=?", (target["path"],))
                add_graph_node(str(target["id"]), 0, target)
            seeds = [(str(target["id"]), 100) for target in explicit_targets]
        else:
            seeds: list[tuple[str, int]] = []
            for candidate in direct_rows(32):
                path = str(candidate["path"])
                matches = _symbol_matches(reader, path, terms, cap=8)
                if matches:
                    for match in matches:
                        symbol = match["symbol"]
                        seeds.append((str(symbol["id"]), int(candidate["score"]) + int(match["score"])))
                        if len(seeds) >= 32:
                            break
                else:
                    seeds.append((file_node_id(path), int(candidate["score"])))
                if len(seeds) >= 32:
                    break
            seeds = seeds[:32]
            for identifier, _score in seeds:
                add_graph_node(identifier, 0)

        queue = deque((identifier, 0) for identifier, _score in seeds)
        visited = {identifier: 0 for identifier, _score in seeds}
        directions = ("outgoing", "incoming") if direction == "both" else (
            "outgoing" if direction == "outbound" else "incoming",
        )
        while queue and depth > 0:
            identifier, current_depth = queue.popleft()
            if current_depth >= depth:
                continue
            if len(visited) > 5000:
                raise ValueError("L5 context graph node budget exceeded; narrow the task")
            for item_direction in directions:
                for edge in graph.incident(identifier, item_direction, relation_tuple):
                    other = edge["target"] if item_direction == "outgoing" else edge["source"]
                    if other is None:
                        continue
                    next_depth = current_depth + 1
                    if other not in visited:
                        if len(visited) >= 5000:
                            raise ValueError("L5 context graph node budget exceeded; narrow the task")
                        visited[other] = next_depth
                        add_graph_node(other, next_depth)
                        queue.append((other, next_depth))
        connection.commit()

        unbounded_more = False

        def candidate_rows() -> Iterator[dict]:
            nonlocal unbounded_more
            score_expression = "path_score+symbol_score+lexical_score+graph_score+explicit_score"
            sql = f"SELECT * FROM (SELECT path, {score_expression} AS score FROM scores)"
            values: list[object] = []
            if state:
                sql += " WHERE score<? OR (score=? AND path>?)"
                values.extend((state["score"], state["score"], state["path"]))
            sql += " ORDER BY score DESC, path COLLATE BINARY LIMIT ?"
            remaining = max_candidates - initial_candidate_count
            values.append(remaining + 1)
            for index, (path, score) in enumerate(connection.execute(sql, values)):
                if output_bytes is None and index >= remaining:
                    unbounded_more = True
                    break
                yield row_for(str(path))

        def materialize(candidate: dict) -> dict:
            path = str(candidate["path"])
            coverage = context.coverage(path)
            components = {key: int(candidate[key]) for key in (
                "path_score", "symbol_score", "lexical_score", "graph_score", "explicit_score",
            )}
            reasons = {name for key, name in (
                ("path_score", "PATH_MATCH"), ("symbol_score", "SYMBOL_MATCH"),
                ("lexical_score", "LEXICAL_SOURCE_MATCH"), ("graph_score", "GRAPH_EXPANSION"),
                ("explicit_score", "EXPLICIT_STABLE_TARGET"),
            ) if components[key] > 0}
            intervals: list[dict] = []
            omissions: list[dict] = []
            symbols = _symbol_matches(reader, path, terms)
            for match in symbols:
                symbol = match["symbol"]
                intervals.append(_interval(int(symbol["line_start"]), int(symbol["line_end"]),
                                           0, int(candidate["score"]) + int(match["score"]), "SYMBOL_MATCH"))
            for line, in connection.execute(
                "SELECT line FROM lexical_lines WHERE path=? ORDER BY line LIMIT 64", (path,),
            ):
                intervals.append(_interval(max(1, int(line) - context_lines), int(line) + context_lines,
                                           0, int(candidate["score"]), "LEXICAL_SOURCE_MATCH"))
            graph_rows = connection.execute(
                "SELECT id, depth, kind, line_start, line_end FROM graph_nodes "
                "WHERE path=? AND depth>0 ORDER BY depth, id LIMIT 64", (path,),
            ).fetchall()
            for identifier, node_depth, kind, line_start, line_end in graph_rows:
                intervals.append(_interval(int(line_start), int(line_end), 1,
                                           max(1, 90 - 4 * int(node_depth)), "GRAPH_EXPANSION"))
            if connection.execute("SELECT COUNT(*) FROM graph_nodes WHERE path=? AND depth>0", (path,)).fetchone()[0] > 64:
                omissions.append({"reason": "graph_node_excerpt_limit", "count": 64})
            for target in explicit_targets:
                if target["path"] != path:
                    continue
                if target["type"] == "symbol":
                    intervals.append(_interval(int(target["line_start"]), int(target["line_end"]),
                                               0, 100, "EXPLICIT_STABLE_TARGET"))
                else:
                    intervals.append(_interval(1, 48, 0, 100, "EXPLICIT_STABLE_TARGET"))
            if coverage["index_status"] == "indexed":
                clamped = []
                for interval in intervals:
                    first = max(1, int(interval["first"]))
                    last = min(int(coverage["line_count"]), int(interval["last"]))
                    if first > last:
                        omissions.append({"reason": "interval_out_of_range",
                                          "requested_line_start": interval["first"],
                                          "requested_line_end": interval["last"]})
                        continue
                    if last != interval["last"]:
                        omissions.append({"reason": "interval_clamped",
                                          "requested_line_end": interval["last"], "line_end": last})
                        interval = dict(interval, last=last)
                    clamped.append(interval)
                intervals = clamped
            merged, omitted = _merge_intervals(intervals)
            if omitted:
                omissions.append({"reason": "interval_limit", "count": omitted})
            lines: list[dict] = []
            truncated = False
            excerpt_lines = 0
            if coverage["index_status"] != "indexed":
                omissions.append({"reason": "source_not_text", "detail": _skip_status(coverage)[0]})
            else:
                for interval in merged:
                    first = max(1, int(interval["first"]))
                    last = min(int(coverage["line_count"]), int(interval["last"]))
                    if first > last:
                        continue
                    if excerpt_lines + last - first + 1 > 256:
                        omissions.append({"reason": "excerpt_line_budget", "count": last - first + 1})
                        continue
                    for line in context.iter_lines(path, first, last):
                        skip_bom = _skip_bom(context, path, line, "auto")
                        piece = context.read_line_prefix(
                            path, line, max_bytes=prefix_bytes, skip_bom=skip_bom,
                        )
                        truncated = truncated or bool(piece["truncated"])
                        lines.append({
                            "line": piece["line"], "text": piece["text"], "ending": piece["ending"],
                            "truncated": piece["truncated"], "next_byte_offset": piece["next_byte_offset"],
                            "byte_start": piece["byte_start"], "byte_end": piece["byte_end"],
                        })
                        excerpt_lines += 1
            serial_intervals = []
            for interval in merged:
                serial_intervals.append({
                    "start_line": interval["first"], "end_line": interval["last"],
                    "tier": interval["tier"], "score": interval["score"],
                    "reasons": sorted(interval["reasons"]),
                })
            return {
                "path": path, "score": int(candidate["score"]), "components": components,
                "reasons": sorted(reasons), "intervals": serial_intervals,
                "lines": lines, "source_truncated": truncated,
                "long_line_continuation": "extract-lines" if truncated else None,
                "omissions": omissions, "symbol_matches": [item["symbol"]["id"] for item in symbols],
                "coverage": coverage,
            }

        def records():
            for index, candidate in enumerate(candidate_rows(), 1):
                record = materialize(candidate)
                next_state = {
                    "score": int(candidate["score"]), "path": str(candidate["path"]),
                    "count": initial_candidate_count + index,
                }
                yield "items", record, next_state

        def finalize(result, groups, has_more):
            returned_total = initial_candidate_count + len(groups["items"])
            budget_exhausted = returned_total >= max_candidates and (has_more or unbounded_more)
            if budget_exhausted:
                result["has_more"] = True
                result["next_cursor"] = None
                result["complete"] = False
                result["truncated"] = True
                result["truncation_reasons"] = ["candidate-budget"]
                result["continuation_available"] = False
                if "output" in result:
                    result["output"].update({
                        "next_cursor": None, "complete": False, "has_more": True,
                    })
            result["summary"] = {
                "candidates_returned": len(groups["items"]),
                "candidates_returned_total": returned_total,
                "candidate_budget": max_candidates,
                "candidate_budget_exhausted": budget_exhausted,
                "postings_read": context.postings_read, "source_bytes_read": context.source_bytes_read,
                "graph_edges_scanned": graph.scanned_edges,
                "scope": "CURRENT_PAGE_PLUS_READ_AHEAD_WORK",
            }

        base = {
            "operation": "context", "task": normalized_task,
            "filters": {"direction": direction, "depth": depth, "relations": list(relation_tuple)},
            "context_lines": context_lines, "selection_model": "DISK_SPOOL_LEXICAL_L4_L5_RANKED_KEYSET",
            "ranking_model": "PATH_8_SYMBOL_6_SOURCE_2_GRAPH_AND_EXPLICIT_HEURISTIC",
            "completeness": "NOT_GUARANTEED", "total_enumerated": False,
            "warning": "Static heuristic evidence only; absence of a result is not proof of absence.",
            "graph_coverage": graph.descriptor["coverage"],
            "index_association": "VERIFIED_AGAINST_MANIFEST_L4_AND_L5",
            **_scope(context),
            "completeness": "NOT_GUARANTEED",
        }
        return _run_page(
            base, ("items",), request_id,
            limit=min(limit, max_candidates - initial_candidate_count),
            output_bytes=output_bytes, records=records(), finalize=finalize,
        )
    finally:
        connection.close()
        temporary.cleanup()
