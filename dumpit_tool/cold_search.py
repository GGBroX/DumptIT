"""DUMP-COLD-L5-CONTEXT-INDEX/1: deterministic, partitioned lexical source index.

This module builds L5 postings and exact byte line maps during export.
Query-time retrieval uses the validated directory and loads only needed chunks.
Original COLD source bytes, not index contents, remain authoritative.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import nullcontext
import hashlib
import heapq
import json
from pathlib import Path
import re
import time
from typing import Callable, Iterable, Iterator, Mapping

from . import cold_unicode_15_1 as _unicode
from .cold_levels import CONTEXT_INDEX_PATH, CONTEXT_INDEX_SCHEMA, CONTEXT_PREFIX
from .cold_payloads import FilePayload, Payload
from .cold_structure import validate_association, validate_structure_index

BUILDER_VERSION = "1.0.0"
TOKENIZER_VERSION = "COLD-TOKENS/1"
STORAGE_VERSION = "1.0.0"
LEXICON_ENCODING = "LEXICON_V1"
POSTINGS_ENCODING = "DELTA_ULEB128_V1"
LINE_MAP_ENCODING = "LINE_MAP_V1"
FILE_ID_MODEL = "L4_SORTED_PATH_ORDINAL"
MAX_DESCRIPTOR_BYTES = 4 * 1024 * 1024
MAX_CHUNK_BYTES = 4 * 1024 * 1024
MAX_POSTING_SEGMENT_BYTES = 1024 * 1024
MAX_LINE_SEGMENT_BYTES = 1024 * 1024
MAX_SORT_RUN_ITEMS = 65536
MAX_MERGE_FANIN = 32
MAX_TASK_TERMS = 128
MAX_CACHE_CHUNKS = 2
MAX_SOURCE_LINE_DEDUP_TERMS = 8192
_MAX_UINT = (1 << 64) - 1
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z_0-9$]*")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_LINE_BREAK = re.compile(br"\r\n|\r|\n")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")
_CHUNK_MAGIC = {"lexicon": b"D5L1", "postings": b"D5P1", "lines": b"D5M1"}
_STATUS = {0: "INDEXED", 1: "non_utf8_source", 2: "binary_control_characters"}
_SHA_RE = re.compile(r"[0-9a-f]{64}\Z")


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _measure(observer, name: str):
    return observer.measure(name) if observer is not None else nullcontext()


def _record_elapsed(observer, name: str, started_ns: int) -> None:
    if observer is not None and observer.metrics is not None:
        observer.metrics.record_ns(name, time.perf_counter_ns() - started_ns)


def _uint(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= _MAX_UINT:
        raise ValueError("Invalid L5 unsigned integer")
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def _read_uint(raw: bytes, pos: int, end: int) -> tuple[int, int]:
    start = pos
    value = 0
    for index in range(10):
        if pos >= end:
            raise ValueError("Truncated L5 unsigned integer")
        byte = raw[pos]
        pos += 1
        if index == 9 and byte > 1:
            raise ValueError("L5 unsigned integer overflow")
        value |= (byte & 127) << (7 * index)
        if not (byte & 128):
            if pos - start > 1 and byte == 0:
                raise ValueError("Noncanonical L5 unsigned integer")
            return value, pos
    raise ValueError("Unterminated L5 unsigned integer")


def _token_id(term: str) -> str:
    encoded = term.encode("utf-8", errors="strict")
    return term if len(encoded) <= 128 else "H:" + _sha(encoded)


def _iter_tokens(value: str) -> Iterator[str]:
    for match in _TOKEN.finditer(value):
        original = match.group(0)
        for variant in (original, *_CAMEL_BOUNDARY.sub(" ", original).split()):
            for piece in (variant, *variant.replace("$", "_").split("_")):
                normalized = _unicode.casefold(piece)
                if len(normalized) >= 2:
                    yield _token_id(normalized)


def tokenize(value: str) -> tuple[str, ...]:
    """Versioned lexical tokens, including whole and camel/underscore components."""
    if not isinstance(value, str):
        raise TypeError("L5 tokenizer requires a string")
    return tuple(sorted(set(_iter_tokens(value)), key=lambda term: term.encode("utf-8")))


def _line_slices(data: bytes) -> Iterator[tuple[int, int, int, bytes]]:
    """Yield start/content-end/end and original line content, CR/LF aware."""
    start = 0
    for match in _LINE_BREAK.finditer(data):
        yield start, match.start(), match.end(), data[start:match.start()]
        start = match.end()
    if start < len(data):
        yield start, len(data), len(data), data[start:]


def _text_status(data: bytes) -> int:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return 1
    return 2 if _CONTROL_CHARS.search(text) else 0


class _Sink:
    """Write deterministic sized chunks with first/last searchable record keys."""

    def __init__(self, kind: str, spool: Path):
        self.kind = kind
        self.magic = _CHUNK_MAGIC[kind]
        self.spool = spool
        self.buffer = bytearray(self.magic)
        self.count = 0
        self.first = None
        self.last = None
        self.chunks: list[dict] = []
        self.payloads: dict[str, Payload] = {}

    def add(self, key: str, frame: bytes) -> tuple[int, int, int]:
        if len(frame) + len(self.magic) > MAX_CHUNK_BYTES:
            raise ValueError("Indivisible L5 context index frame exceeds chunk limit")
        if len(self.buffer) + len(frame) > MAX_CHUNK_BYTES:
            self.flush()
        index = len(self.chunks)
        offset = len(self.buffer)
        self.buffer.extend(frame)
        self.count += 1
        if self.first is None:
            self.first = key
        if self.last is not None and key < self.last:
            raise ValueError("L5 context index records are not sorted")
        self.last = key
        return index, offset, len(frame)

    def flush(self) -> None:
        if not self.count:
            return
        raw = bytes(self.buffer)
        index = len(self.chunks)
        path = f"{CONTEXT_PREFIX}{self.kind}-{index:06d}.bin"
        target = self.spool / f"{self.kind}-{index:06d}.bin"
        target.write_bytes(raw)
        self.payloads[path] = FilePayload(target)
        self.chunks.append({
            "path": path, "bytes": len(raw), "sha256": _sha(raw),
            "records": self.count, "first_key": self.first, "last_key": self.last,
        })
        self.buffer = bytearray(self.magic)
        self.count = 0
        self.first = self.last = None

    def finish(self) -> None:
        self.flush()


def _flush_run(
    items: list[tuple[str, int, int, int]], spool: Path, number: int, observer=None,
) -> Path:
    with _measure(observer, "context_sort_ns"):
        items.sort()
    path = spool / f"run-{number:07d}.txt"
    with _measure(observer, "context_temp_write_ns"):
        with path.open("w", encoding="ascii", newline="\n") as output:
            previous = None
            for item in items:
                if item != previous:
                    output.write(f"{item[0]}\t{item[1]}\t{item[2]}\t{item[3]}\n")
                previous = item
    items.clear()
    if observer is not None:
        observer.add_metric("context_sort_run_count")
        observer.add_metric("context_temp_bytes_written", path.stat().st_size)
        observer.checkpoint()
    return path


def _read_run(path: Path, observer=None) -> Iterator[tuple[str, int, int, int]]:
    bytes_read = 0
    line_count = 0
    with path.open("r", encoding="ascii", newline="") as source:
        for line in source:
            bytes_read += len(line)
            line_count += 1
            if observer is not None and line_count % 4096 == 0:
                observer.checkpoint()
            fields = line.rstrip("\n").split("\t")
            if len(fields) != 4:
                raise ValueError("Invalid context temporary posting run")
            yield fields[0], int(fields[1]), int(fields[2]), int(fields[3])
    if observer is not None:
        observer.add_metric("context_temp_bytes_read", bytes_read)


def _merge_runs(paths: list[Path], spool: Path, observer=None) -> Iterator[tuple[str, int, int, int]]:
    stage = 0
    paths = list(paths)
    while len(paths) > MAX_MERGE_FANIN:
        new_paths = []
        for start in range(0, len(paths), MAX_MERGE_FANIN):
            group = paths[start:start + MAX_MERGE_FANIN]
            target = spool / f"merge-{stage:04d}-{start:07d}.txt"
            write_started_ns = (
                time.perf_counter_ns()
                if observer is not None and observer.metrics is not None else None
            )
            with target.open("w", encoding="ascii", newline="\n") as output:
                previous = None
                for item_index, item in enumerate(
                    heapq.merge(*(_read_run(path, observer) for path in group)), 1
                ):
                    if observer is not None and item_index % 4096 == 0:
                        observer.checkpoint()
                    if item != previous:
                        output.write(f"{item[0]}\t{item[1]}\t{item[2]}\t{item[3]}\n")
                    previous = item
            if write_started_ns is not None:
                _record_elapsed(observer, "context_temp_write_ns", write_started_ns)
            if observer is not None:
                observer.add_metric("context_temp_bytes_written", target.stat().st_size)
            for path in group:
                path.unlink()
            new_paths.append(target)
        paths = new_paths
        stage += 1
    previous = None
    for item_index, item in enumerate(
        heapq.merge(*(_read_run(path, observer) for path in paths)), 1
    ):
        if observer is not None and item_index % 4096 == 0:
            observer.checkpoint()
        if item != previous:
            yield item
        previous = item
    for path in paths:
        path.unlink()


def _encode_posting(field: int, file_id: int, locator: int,
                    previous: tuple[int, int, int] | None) -> bytes:
    prev_field, prev_file, prev_locator = previous or (0, 0, 0)
    if field < prev_field or (field == prev_field and file_id < prev_file) or (
        field == prev_field and file_id == prev_file and locator <= prev_locator and previous is not None
    ):
        raise ValueError("Out-of-order L5 context posting")
    return (
        _uint(field - prev_field)
        + _uint(file_id - (prev_file if field == prev_field else 0))
        + _uint(locator - (prev_locator if field == prev_field and file_id == prev_file else 0))
    )


def _build_postings(
    sorted_items: Iterable[tuple[str, int, int, int]], spool: Path, observer=None,
) -> tuple[_Sink, _Sink, int, int]:
    postings = _Sink("postings", spool)
    lexicon = _Sink("lexicon", spool)
    current_term: str | None = None
    body = bytearray()
    count = 0
    previous = None
    total_postings = 0
    distinct_terms = 0

    def flush_segment() -> None:
        nonlocal body, count, previous
        if not count:
            return
        assert current_term is not None
        term = current_term.encode("ascii")
        frame = (_uint(len(term)) + term + _uint(count) + _uint(len(body)) + bytes(body))
        chunk_index, offset, length = postings.add(current_term, frame)
        reference = (
            _uint(len(term)) + term + _uint(chunk_index) + _uint(offset)
            + _uint(length) + _uint(count)
        )
        lexicon.add(current_term, reference)
        body = bytearray()
        count = 0
        previous = None

    for item_index, (term, field, file_id, locator) in enumerate(sorted_items, 1):
        if observer is not None and item_index % 4096 == 0:
            observer.checkpoint()
        if term != current_term:
            flush_segment()
            current_term = term
            distinct_terms += 1
        piece = _encode_posting(field, file_id, locator, previous)
        if count and len(body) + len(piece) > MAX_POSTING_SEGMENT_BYTES:
            flush_segment()
            piece = _encode_posting(field, file_id, locator, None)
        body.extend(piece)
        count += 1
        previous = (field, file_id, locator)
        total_postings += 1
    flush_segment()
    postings.finish()
    lexicon.finish()
    return lexicon, postings, distinct_terms, total_postings


def _emit_line_part(lines: _Sink, file_id: int, first_line: int, first_byte: int,
                    body: bytearray, count: int) -> None:
    if not count:
        return
    frame = (
        _uint(file_id) + _uint(first_line) + _uint(first_byte)
        + _uint(count) + _uint(len(body)) + bytes(body)
    )
    lines.add(f"{file_id:08d}:{first_line:012d}", frame)


def build_context_index(
    files: Mapping[str, bytes], structure_raw: bytes, graph_raw: bytes, spool: Path,
    *, observer=None,
) -> tuple[dict[str, Payload | bytes], dict]:
    """Build source-token, L4-symbol, path and exact-byte line-map index.

    Sort runs and index chunks live in the caller's temporary export directory.
    Caller retains that directory until the COLD writer has consumed payloads.
    """
    if not isinstance(graph_raw, bytes) or not graph_raw:
        raise ValueError("L5 context index requires graph manifest bytes")
    structure = validate_structure_index(json.loads(structure_raw))
    inventory = {p: {"size": len(data), "sha256": _sha(data)} for p, data in files.items()}
    validate_association(structure, inventory)
    entries = structure["files"]
    if [entry["path"] for entry in entries] != sorted(files):
        raise ValueError("L5 context file IDs require sorted L4 inventory")
    spool.mkdir(parents=True, exist_ok=True)
    runs_dir = spool / "runs"
    runs_dir.mkdir(exist_ok=True)
    records: list[tuple[str, int, int, int]] = []
    runs: list[Path] = []
    line_maps = _Sink("lines", spool)
    if observer is not None:
        observer.checkpoint()
        observer.set_metric("source_file_count", len(entries))
        observer.set_metric("source_total_bytes", sum(len(data) for data in files.values()))
    statuses: list[int] = []
    file_line_counts: list[int] = []
    indexed_lines = 0

    def add(term: str, field: int, file_id: int, locator: int) -> None:
        records.append((term, field, file_id, locator))
        if len(records) >= MAX_SORT_RUN_ITEMS:
            runs.append(_flush_run(records, runs_dir, len(runs), observer))

    for file_id, entry in enumerate(entries):
        if observer is not None:
            observer.checkpoint()
        path = entry["path"]
        data = files[path]
        with _measure(observer, "context_tokenize_ns"):
            path_terms = tokenize(path)
            symbol_terms = [
                (ordinal, set(tokenize(symbol["name"])) | set(tokenize(symbol["qualified_name"])))
                for ordinal, symbol in enumerate(entry["symbols"])
            ]
        for term in path_terms:
            add(term, 0, file_id, 0)
        for ordinal, terms in symbol_terms:
            for term in terms:
                add(term, 1, file_id, ordinal)
        status = _text_status(data)
        statuses.append(status)
        if status:
            file_line_counts.append(0)
            continue
        part = bytearray()
        part_line = 1
        part_byte = 0
        line_number = 0
        line_started_ns = (
            time.perf_counter_ns()
            if observer is not None and observer.metrics is not None else None
        )
        for start, content_end, end, content in _line_slices(data):
            line_number += 1
            if observer is not None and line_number % 256 == 0:
                observer.checkpoint()
            encoded = _uint(content_end - start) + _uint(end - content_end)
            if part and len(part) + len(encoded) > MAX_LINE_SEGMENT_BYTES:
                _emit_line_part(line_maps, file_id, part_line, part_byte, part, line_number - part_line)
                part = bytearray()
                part_line = line_number
                part_byte = start
            part.extend(encoded)
            # Limit per-line dedup RAM; external run sorting removes remaining
            # duplicates without discarding any distinct source terms.
            seen: set[str] = set()
            decoded_line = content.decode("utf-8", errors="strict")
            for token_index, term in enumerate(_iter_tokens(decoded_line), 1):
                if observer is not None and token_index % 4096 == 0:
                    observer.checkpoint()
                if term in seen:
                    continue
                if len(seen) < MAX_SOURCE_LINE_DEDUP_TERMS:
                    seen.add(term)
                add(term, 2, file_id, line_number)
        if line_started_ns is not None:
            _record_elapsed(observer, "context_line_processing_ns", line_started_ns)
        _emit_line_part(line_maps, file_id, part_line, part_byte, part, line_number - part_line + 1)
        file_line_counts.append(line_number)
        indexed_lines += line_number
        if observer is not None:
            observer.progress("context_indexing", file_id + 1, len(entries), "files", path)
    if records:
        runs.append(_flush_run(records, runs_dir, len(runs), observer))
    merged_items = _merge_runs(runs, runs_dir, observer)
    with _measure(observer, "context_merge_encode_ns"):
        lexicon, postings, distinct_terms, posting_count = _build_postings(
            merged_items, spool, observer,
        )
    line_maps.finish()
    coverage = {
        "source_files_total": len(entries),
        "lexically_indexed_files": statuses.count(0),
        "lexically_partial_files": 0,
        "lexically_not_indexed_files": len(statuses) - statuses.count(0),
        "indexed_source_lines": indexed_lines,
        "distinct_terms": distinct_terms,
        "posting_records": posting_count,
        "line_map_files": sum(status == 0 for status in statuses),
    }
    descriptor = {
        "schema": CONTEXT_INDEX_SCHEMA,
        "level": "L5",
        "builder_version": BUILDER_VERSION,
        "tokenizer_version": TOKENIZER_VERSION,
        "storage_version": STORAGE_VERSION,
        "source_inventory_sha256": structure["source_inventory_sha256"],
        "structure_sha256": _sha(structure_raw),
        "graph_sha256": _sha(graph_raw),
        "file_id_model": FILE_ID_MODEL,
        "postings_encoding": POSTINGS_ENCODING,
        "lexicon_encoding": LEXICON_ENCODING,
        "line_map_encoding": LINE_MAP_ENCODING,
        "file_statuses": statuses,
        "file_line_counts": file_line_counts,
        "coverage": coverage,
        "lexicon_chunks": lexicon.chunks,
        "posting_chunks": postings.chunks,
        "line_map_chunks": line_maps.chunks,
    }
    raw = _canonical(descriptor) + b"\n"
    if len(raw) > MAX_DESCRIPTOR_BYTES:
        raise ValueError("L5 context descriptor exceeds its bounded size")
    payloads: dict[str, Payload | bytes] = {CONTEXT_INDEX_PATH: raw}
    for sink in (lexicon, postings, line_maps):
        payloads.update(sink.payloads)
    if observer is not None:
        for metric, sink in (
            ("context_lexicon_bytes", lexicon),
            ("context_postings_bytes", postings),
            ("context_line_map_bytes", line_maps),
        ):
            observer.set_metric(metric, sum(
                int(value.size) if isinstance(value, Payload) else len(value)
                for value in sink.payloads.values()
            ))
        observer.set_metric("context_line_count", indexed_lines)
        observer.checkpoint()
    return payloads, descriptor


class ContextIndex:
    """Validated directory and lazy source-index reader for L5 retrieval."""

    def __init__(self, raw: bytes, structure_raw: bytes, graph_raw: bytes,
                 extract: Callable[[str], bytes]):
        if len(raw) > MAX_DESCRIPTOR_BYTES:
            raise ValueError("L5 context descriptor exceeds its bounded size")
        try:
            descriptor = json.loads(raw)
        except (UnicodeError, ValueError, TypeError) as exc:
            raise ValueError("Invalid L5 context descriptor") from exc
        if type(descriptor) is not dict or raw != _canonical(descriptor) + b"\n":
            raise ValueError("Noncanonical L5 context descriptor")
        structure = validate_structure_index(json.loads(structure_raw))
        expected = {
            "schema": CONTEXT_INDEX_SCHEMA, "level": "L5", "builder_version": BUILDER_VERSION,
            "tokenizer_version": TOKENIZER_VERSION, "storage_version": STORAGE_VERSION,
            "source_inventory_sha256": structure["source_inventory_sha256"],
            "structure_sha256": _sha(structure_raw), "graph_sha256": _sha(graph_raw),
            "file_id_model": FILE_ID_MODEL, "postings_encoding": POSTINGS_ENCODING,
            "lexicon_encoding": LEXICON_ENCODING, "line_map_encoding": LINE_MAP_ENCODING,
        }
        if any(descriptor.get(k) != v for k, v in expected.items()):
            raise ValueError("L5 context index does not match L4/graph or schema")
        statuses = descriptor.get("file_statuses")
        if type(statuses) is not list or len(statuses) != len(structure["files"]) or any(
            type(status) is not int or status not in _STATUS for status in statuses
        ):
            raise ValueError("Invalid L5 context file coverage")
        line_counts = descriptor.get("file_line_counts")
        if type(line_counts) is not list or len(line_counts) != len(statuses) or any(
            type(count) is not int or count < 0 or count > _MAX_UINT for count in line_counts
        ) or any(status != 0 and count != 0 for status, count in zip(statuses, line_counts)):
            raise ValueError("Invalid L5 context per-file line counts")
        if [entry["path"] for entry in structure["files"]] != sorted(
            entry["path"] for entry in structure["files"]
        ):
            raise ValueError("Noncanonical L5 context L4 file order")
        cov = descriptor.get("coverage")
        if type(cov) is not dict or cov.get("source_files_total") != len(statuses) or (
            cov.get("indexed_source_lines") != sum(line_counts)
            or cov.get("lexically_indexed_files") != statuses.count(0)
            or cov.get("lexically_partial_files") != 0
            or cov.get("lexically_not_indexed_files") != len(statuses) - statuses.count(0)
            or cov.get("line_map_files") != statuses.count(0)
        ):
            raise ValueError("Invalid L5 context coverage totals")
        self.entries = structure["files"]
        self.extract = extract
        self.descriptor = descriptor
        self.statuses = statuses
        self.line_counts = line_counts
        self.groups: dict[str, list[dict]] = {}
        all_paths: set[str] = set()
        for kind, field in (("lexicon", "lexicon_chunks"), ("postings", "posting_chunks"),
                            ("lines", "line_map_chunks")):
            chunks = descriptor.get(field)
            if type(chunks) is not list:
                raise ValueError("Missing L5 context index chunk inventory")
            prior = None
            for idx, chunk in enumerate(chunks):
                path = f"{CONTEXT_PREFIX}{kind}-{idx:06d}.bin"
                if type(chunk) is not dict or chunk.get("path") != path or path in all_paths:
                    raise ValueError("Invalid L5 context chunk path")
                all_paths.add(path)
                size, count = chunk.get("bytes"), chunk.get("records")
                if type(size) is not int or not 4 <= size <= MAX_CHUNK_BYTES or type(count) is not int or count < 1:
                    raise ValueError("Invalid L5 context chunk size or count")
                if not isinstance(chunk.get("sha256"), str) or not _SHA_RE.fullmatch(chunk["sha256"]):
                    raise ValueError("Invalid L5 context chunk SHA-256")
                first, last = chunk.get("first_key"), chunk.get("last_key")
                if not isinstance(first, str) or not isinstance(last, str) or not first or last < first:
                    raise ValueError("Invalid L5 context chunk key interval")
                if prior is not None and first < prior:
                    raise ValueError("Noncanonical L5 context chunk order")
                prior = last
            self.groups[kind] = chunks
        self._cache: OrderedDict[str, bytes] = OrderedDict()
        self.index_chunks_read = 0
        self.index_bytes_read = 0
        self.index_cache_hits = 0

    def _chunk(self, kind: str, number: int) -> bytes:
        chunks = self.groups[kind]
        if type(number) is not int or not 0 <= number < len(chunks):
            raise ValueError("L5 context chunk reference outside inventory")
        meta = chunks[number]
        path = meta["path"]
        if path in self._cache:
            self.index_cache_hits += 1
            self._cache.move_to_end(path)
            return self._cache[path]
        raw = self.extract(path)
        if type(raw) is not bytes or len(raw) != meta["bytes"] or _sha(raw) != meta["sha256"]:
            raise ValueError("Invalid L5 context chunk integrity")
        if raw[:4] != _CHUNK_MAGIC[kind]:
            raise ValueError("Invalid L5 context chunk magic")
        self.index_chunks_read += 1
        self.index_bytes_read += len(raw)
        self._cache[path] = raw
        if len(self._cache) > MAX_CACHE_CHUNKS:
            self._cache.popitem(last=False)
        return raw

    def iter_postings(self, term: str) -> Iterator[tuple[int, int, int]]:
        """Yield (field, L4 file ordinal, symbol ordinal/line); no source reads."""
        normalized = (
            term if re.fullmatch(r"H:[0-9a-f]{64}", term)
            else _token_id(_unicode.casefold(term))
        )
        for idx, chunk in enumerate(self.groups["lexicon"]):
            if not (chunk["first_key"] <= normalized <= chunk["last_key"]):
                continue
            raw = self._chunk("lexicon", idx)
            end = len(raw)
            pos = 4
            count = 0
            prior_lexicon = None
            while pos < end:
                size, pos = _read_uint(raw, pos, end)
                if size > 128 or pos + size > end:
                    raise ValueError("Invalid L5 lexicon term")
                try:
                    token = raw[pos:pos + size].decode("ascii")
                except UnicodeDecodeError as exc:
                    raise ValueError("Invalid L5 lexicon encoding") from exc
                pos += size
                chunk_index, pos = _read_uint(raw, pos, end)
                offset, pos = _read_uint(raw, pos, end)
                length, pos = _read_uint(raw, pos, end)
                expected_count, pos = _read_uint(raw, pos, end)
                count += 1
                if prior_lexicon is not None and token < prior_lexicon:
                    raise ValueError("Noncanonical L5 lexicon order")
                prior_lexicon = token
                if token != normalized:
                    continue
                if type(expected_count) is not int or expected_count < 1:
                    raise ValueError("Invalid L5 posting count")
                posting = self._chunk("postings", chunk_index)
                if offset < 4 or length < 1 or offset + length > len(posting):
                    raise ValueError("Invalid L5 posting byte range")
                frame = posting[offset:offset + length]
                fpos = 0
                fsize, fpos = _read_uint(frame, fpos, len(frame))
                if fsize != len(normalized) or frame[fpos:fpos + fsize] != normalized.encode("ascii"):
                    raise ValueError("L5 lexicon/posting term mismatch")
                fpos += fsize
                actual_count, fpos = _read_uint(frame, fpos, len(frame))
                body_len, fpos = _read_uint(frame, fpos, len(frame))
                if actual_count != expected_count or fpos + body_len != len(frame):
                    raise ValueError("L5 lexicon/posting frame mismatch")
                previous = None
                for _ in range(actual_count):
                    delta_field, fpos = _read_uint(frame, fpos, len(frame))
                    delta_file, fpos = _read_uint(frame, fpos, len(frame))
                    delta_locator, fpos = _read_uint(frame, fpos, len(frame))
                    prev_field, prev_file, prev_locator = previous or (0, 0, 0)
                    field = prev_field + delta_field
                    file_id = (prev_file if field == prev_field else 0) + delta_file
                    locator = (prev_locator if field == prev_field and file_id == prev_file else 0) + delta_locator
                    if field > 2 or file_id >= len(self.entries) or (
                        field == 0 and locator != 0
                    ) or (field == 1 and locator >= len(self.entries[file_id]["symbols"])) or (
                        field == 2 and (locator < 1 or locator > self.line_counts[file_id]
                                        or self.statuses[file_id] != 0)
                    ):
                        raise ValueError("L5 posting locator outside source inventory")
                    if previous is not None and (field, file_id, locator) <= previous:
                        raise ValueError("L5 posting order invalid")
                    previous = (field, file_id, locator)
                    yield field, file_id, locator
                if fpos != len(frame):
                    raise ValueError("Trailing L5 posting bytes")
            if count != chunk["records"]:
                raise ValueError("L5 lexicon chunk record count mismatch")

    def iter_line_ranges(self, file_id: int) -> Iterator[tuple[int, int, int, int]]:
        """Yield (line, start, content_end, end) with original byte offsets."""
        if type(file_id) is not int or not 0 <= file_id < len(self.entries):
            raise ValueError("Invalid L5 line map file ordinal")
        if self.statuses[file_id] != 0:
            return
        next_line = 1
        next_byte = 0
        for idx, chunk in enumerate(self.groups["lines"]):
            if not (chunk["first_key"][:8] <= f"{file_id:08d}" <= chunk["last_key"][:8]):
                continue
            raw = self._chunk("lines", idx)
            pos = 4
            count = 0
            while pos < len(raw):
                source_id, pos = _read_uint(raw, pos, len(raw))
                first_line, pos = _read_uint(raw, pos, len(raw))
                first_byte, pos = _read_uint(raw, pos, len(raw))
                line_count, pos = _read_uint(raw, pos, len(raw))
                body_size, pos = _read_uint(raw, pos, len(raw))
                if not line_count or pos + body_size > len(raw):
                    raise ValueError("Invalid L5 line map frame")
                end = pos + body_size
                count += 1
                if source_id != file_id:
                    pos = end
                    continue
                if first_line != next_line or first_byte != next_byte:
                    raise ValueError("Discontinuous L5 line map")
                for _ in range(line_count):
                    content_length, pos = _read_uint(raw, pos, end)
                    terminator_length, pos = _read_uint(raw, pos, end)
                    if terminator_length > 2:
                        raise ValueError("Invalid L5 line map terminator")
                    content_end = next_byte + content_length
                    line_end = content_end + terminator_length
                    if line_end > self.entries[file_id]["size"]:
                        raise ValueError("L5 line map exceeds original source")
                    yield next_line, next_byte, content_end, line_end
                    next_byte = line_end
                    next_line += 1
                if pos != end:
                    raise ValueError("L5 line map trailing frame data")
            if count != chunk["records"]:
                raise ValueError("L5 line map record count mismatch")
        if next_byte != self.entries[file_id]["size"] or next_line != self.line_counts[file_id] + 1:
            raise ValueError("Incomplete L5 line map")


def validate_context_index(raw: bytes, structure_raw: bytes, graph_raw: bytes,
                           extract: Callable[[str], bytes]) -> ContextIndex:
    """Read and validate the cross-index directory without extracting all chunks."""
    return ContextIndex(raw, structure_raw, graph_raw, extract)
