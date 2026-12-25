"""Paginated DUMP-COLD-L4-STRUCTURE/2 builder and lazy reader APIs.

Source storage is independent from parser coverage. Large or unsupported sources
remain in the inventory even when progressive analysis is unavailable. Symbol
identity and locators derive from logical source content, never physical chunks.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
from typing import Iterable, Iterator, Mapping

from .cold_payloads import Payload

SCHEMA = "DUMP-COLD-L4-STRUCTURE/2"
ANALYZER_VERSION = "2.1.1"
COMPATIBLE_ANALYZER_VERSIONS = frozenset({"2.0.0", "2.1.0", "2.1.1"})
MAX_UINT64 = (1 << 64) - 1
INVENTORY_KIND = "l4-inventory"
COVERAGE_KIND = "l4-coverage"
SYMBOLS_KIND = "l4-symbols"
LOCATORS_KIND = "l4-locators"
SUMMARY_FIELDS = (
    "exported_files", "indexable_files", "analyzed_files", "partial_files",
    "not_indexed_files", "recognized_symbols",
)
COVERAGE_FIELDS = {
    "path", "size", "sha256", "exportable", "indexable", "language", "analyzer",
    "evidence", "index_status", "partial", "warnings", "completeness", "symbol_count",
}
SYMBOL_META_FIELDS = {
    "id", "path", "kind", "name", "qualified_name", "line_start", "line_end",
    "container_id", "recognition", "evidence", "confidence", "range_kind", "depth",
    "byte_start", "byte_end", "ordinal",
}


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def _open_source(value: object):
    if isinstance(value, bytes):
        import io
        return io.BytesIO(value)
    if isinstance(value, Payload):
        return value.open()
    if isinstance(value, Path):
        return value.open("rb")
    raise TypeError("L4 source must be bytes, Path or Payload")


def _pairs(files: Mapping[str, object] | Iterable[tuple[str, object]]):
    if isinstance(files, Mapping):
        for key in sorted(files):
            yield key, files[key]
    else:
        yield from files


def _update_inventory_digest(digest, path: str, size: int, sha256: str) -> None:
    row = _canonical({"path": path, "size": size, "sha256": sha256})
    digest.update(len(row).to_bytes(8, "big"))
    digest.update(row)


def symbol_key(path: str, symbol: Mapping[str, object]) -> str:
    return path + "\x00" + f"{int(symbol['ordinal']):020d}:{symbol['id']}"


class StructureSpool:
    """Disk-backed L4 records awaiting integration into a COLD/2 writer."""

    def __init__(self, folder: str, connection: sqlite3.Connection) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix=folder)
        self._connection = connection
        self._summary: dict[str, int] | None = None
        self._inventory_sha256: str | None = None
        self._written = False

    def check_source(self, path: str, size: int, sha256: str) -> None:
        row = self._connection.execute(
            "SELECT size, sha256 FROM inventory WHERE path = ?", (path,),
        ).fetchone()
        if row is None or int(row[0]) != size or row[1] != sha256:
            raise ValueError(f"L4 source changed between indexing and writing: {path}")

    def _finalize(self) -> None:
        if self._summary is not None:
            return
        summary = {field: 0 for field in SUMMARY_FIELDS}
        digest = hashlib.sha256(b"DUMP-COLD-L4-SOURCE-INVENTORY/2\x00")
        count = 0
        for path, size, sha256 in self._connection.execute(
            "SELECT path, size, sha256 FROM inventory ORDER BY path COLLATE BINARY"
        ):
            count += 1
            _update_inventory_digest(digest, path, int(size), sha256)
        for (raw,) in self._connection.execute("SELECT record FROM coverage ORDER BY path COLLATE BINARY"):
            record = json.loads(raw)
            summary["exported_files"] += 1
            summary["indexable_files"] += bool(record["indexable"])
            summary["analyzed_files"] += record["analyzer"] != "none"
            summary["partial_files"] += bool(record["partial"])
            summary["not_indexed_files"] += record["index_status"] == "not_indexed"
            summary["recognized_symbols"] += int(record["symbol_count"])
        if count != summary["exported_files"]:
            raise ValueError("L4 inventory and coverage cardinalities differ")
        self._summary = summary
        self._inventory_sha256 = digest.hexdigest()

    def write_to(self, stream, *, compress: bool = False) -> dict[str, object]:
        if self._written:
            raise ValueError("L4 spool cannot be written twice")
        from .cold_codec_v2 import _PagedTreeWriter

        self._finalize()
        inventory = _PagedTreeWriter(stream, INVENTORY_KIND, compress=compress)
        coverage = _PagedTreeWriter(stream, COVERAGE_KIND, compress=compress)
        symbols = _PagedTreeWriter(stream, SYMBOLS_KIND, compress=compress)
        locators = _PagedTreeWriter(stream, LOCATORS_KIND, compress=compress)
        for path, size, sha256 in self._connection.execute(
            "SELECT path, size, sha256 FROM inventory ORDER BY path COLLATE BINARY"
        ):
            inventory.add(path, {"size": int(size), "sha256": sha256})
        for path, raw in self._connection.execute(
            "SELECT path, record FROM coverage ORDER BY path COLLATE BINARY"
        ):
            coverage.add(path, json.loads(raw))
        for key, identifier, path, raw in self._connection.execute(
            "SELECT key, id, path, record FROM symbols ORDER BY key COLLATE BINARY"
        ):
            symbols.add(key, json.loads(raw))
        for key, identifier, path, raw in self._connection.execute(
            "SELECT key, id, path, record FROM symbols ORDER BY id COLLATE BINARY"
        ):
            locators.add(identifier, {"path": path, "key": key})
        assert self._summary is not None and self._inventory_sha256 is not None
        descriptor = {
            "schema": SCHEMA, "analyzer_version": ANALYZER_VERSION,
            "source_files": self._summary["exported_files"],
            "source_inventory_sha256": self._inventory_sha256,
            "inventory_index": inventory.finish(),
            "coverage_index": coverage.finish(),
            "symbol_index": symbols.finish(),
            "locator_index": locators.finish(),
            "coverage": self._summary,
            "completeness": "NOT_GUARANTEED",
        }
        self._written = True
        return descriptor

    def close(self) -> None:
        self._connection.close()
        self._temporary.cleanup()

    def __enter__(self) -> "StructureSpool":
        return self

    def __exit__(self, *args) -> None:
        self.close()


def build_structure_spool(
    files: Mapping[str, object] | Iterable[tuple[str, object]], *, observer=None,
) -> StructureSpool:
    """Index sources with bounded resident catalog data and explicit coverage."""
    from .cold_codec_v2 import _path

    temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold2-l4-")
    connection = sqlite3.connect(str(Path(temporary.name) / "structure.sqlite"))
    try:
        connection.execute("PRAGMA cache_size=-1024")
        connection.execute("PRAGMA temporary_store=FILE")
        connection.execute("CREATE TABLE inventory (path TEXT PRIMARY KEY, size TEXT NOT NULL, sha256 TEXT NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE TABLE coverage (path TEXT PRIMARY KEY, record TEXT NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE TABLE symbols (key TEXT PRIMARY KEY, id TEXT NOT NULL, path TEXT NOT NULL, record TEXT NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE INDEX symbols_by_id ON symbols(id)")
        from . import cold_structure_stream as stream
        stream.ensure_schema(connection)
        if observer is not None:
            observer.checkpoint()
            observer.phase_started("structural_indexing", unit_name="files")
        count = 0
        for raw_path, source in _pairs(files):
            if observer is not None:
                observer.checkpoint()
            path, _identity = _path(raw_path)
            digest = hashlib.sha256()
            size = 0
            analysis = tempfile.TemporaryFile(prefix="dumpit-cold2-l4-source-")
            try:
                with _open_source(source) as handle:
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        if type(chunk) is not bytes:
                            raise ValueError("L4 source stream returned a non-bytes chunk")
                        size += len(chunk)
                        if size > MAX_UINT64:
                            raise ValueError("L4 source exceeds unsigned 64-bit size")
                        digest.update(chunk)
                        analysis.write(chunk)
                sha256 = digest.hexdigest()
                if isinstance(source, Payload) and (
                    size != source.size or sha256 != source.sha256
                ):
                    raise ValueError(f"L4 source differs from its export snapshot: {path}")
                connection.execute(
                    "INSERT INTO inventory(path, size, sha256) VALUES (?, ?, ?)",
                    (path, str(size), sha256),
                )

                def emit(symbol: dict) -> None:
                    key = symbol_key(path, symbol)
                    connection.execute(
                        "INSERT INTO symbols(key, id, path, record) VALUES (?, ?, ?, ?)",
                        (key, symbol["id"], path, _canonical(symbol).decode("utf-8")),
                    )

                from . import cold_structure as legacy
                language = legacy._LANGUAGES.get(Path(path).suffix.lower(), "unknown")
                analysis.seek(0)
                entry = stream.analyze(
                    connection, path, analysis, size, sha256, language, emit,
                )
                if entry["symbol_count"] == 0:
                    connection.execute("DELETE FROM symbols WHERE path = ?", (path,))
                connection.execute(
                    "INSERT INTO coverage(path, record) VALUES (?, ?)",
                    (path, _canonical(entry).decode("utf-8")),
                )
                count += 1
                if observer is not None:
                    observer.progress("structural_indexing", count, None, "files", path)
            finally:
                analysis.close()
                stream.cleanup(connection)
        connection.execute("CREATE INDEX symbols_by_path_key ON symbols(path, key)")
        connection.commit()
        if observer is not None:
            observer.phase_completed("structural_indexing", count, count, "files")
        spool = StructureSpool.__new__(StructureSpool)
        spool._temporary = temporary
        spool._connection = connection
        spool._summary = None
        spool._inventory_sha256 = None
        spool._written = False
        return spool
    except BaseException:
        connection.close()
        temporary.cleanup()
        raise


def validate_descriptor(reader, descriptor: object) -> dict:
    from .cold_codec_v2 import _check_ref, _sha

    if type(descriptor) is not dict or set(descriptor) != {
        "schema", "analyzer_version", "source_files", "source_inventory_sha256",
        "inventory_index", "coverage_index", "symbol_index", "locator_index",
        "coverage", "completeness",
    }:
        raise ValueError("Invalid L4/2 root descriptor")
    if descriptor["schema"] != SCHEMA or not isinstance(descriptor["analyzer_version"], str):
        raise ValueError("Unsupported L4 structural schema")
    if type(descriptor["source_files"]) is not int or not 0 <= descriptor["source_files"] <= MAX_UINT64:
        raise ValueError("Invalid L4 source count")
    _sha(descriptor["source_inventory_sha256"])
    for name in ("inventory_index", "coverage_index", "symbol_index", "locator_index"):
        if descriptor[name] is not None:
            _check_ref(descriptor[name])
    coverage = descriptor["coverage"]
    if type(coverage) is not dict or set(coverage) != set(SUMMARY_FIELDS):
        raise ValueError("Invalid L4 coverage summary")
    if any(type(coverage[field]) is not int or not 0 <= coverage[field] <= MAX_UINT64 for field in SUMMARY_FIELDS):
        raise ValueError("Invalid L4 coverage count")
    if descriptor["source_files"] != coverage["exported_files"]:
        raise ValueError("L4 root and coverage file counts differ")
    if descriptor["source_files"] and (descriptor["inventory_index"] is None or descriptor["coverage_index"] is None):
        raise ValueError("Missing L4 inventory pages")
    if (descriptor["symbol_index"] is None) != (coverage["recognized_symbols"] == 0):
        raise ValueError("L4 symbol directory mismatch")
    if (descriptor["locator_index"] is None) != (coverage["recognized_symbols"] == 0):
        raise ValueError("L4 locator directory mismatch")
    if descriptor["completeness"] != "NOT_GUARANTEED":
        raise ValueError("Invalid L4 completeness declaration")
    return descriptor


def _descriptor(reader) -> dict:
    descriptor = reader.root.get("structure_index")
    if descriptor is None:
        raise ValueError("Archive does not contain an L4/2 structural index")
    return validate_descriptor(reader, descriptor)


def _validate_symbol(key: str, record: object) -> dict:
    from .cold_structure import _symbol_identifier

    if type(record) is not dict:
        raise ValueError("Invalid L4 symbol record")
    required = (
        "id", "path", "kind", "name", "qualified_name", "recognition", "evidence",
        "confidence", "range_kind",
    )
    if any(not isinstance(record.get(field), str) or not record[field] for field in required):
        raise ValueError("Invalid L4 symbol fields")
    for field in ("line_start", "line_end", "byte_start", "byte_end", "depth", "ordinal"):
        if type(record.get(field)) is not int or not 0 <= record[field] <= MAX_UINT64:
            raise ValueError("Invalid L4 symbol locator")
    if record["line_start"] < 1 or record["line_end"] < record["line_start"] or record["byte_end"] < record["byte_start"]:
        raise ValueError("Invalid L4 symbol interval")
    container = record.get("container_id")
    if container is not None and not isinstance(container, str):
        raise ValueError("Invalid L4 symbol container")
    details = {field: value for field, value in record.items() if field not in SYMBOL_META_FIELDS}
    if _symbol_identifier(record, details) != record["id"]:
        raise ValueError("L4 symbol identifier is not deterministic")
    if symbol_key(record["path"], record) != key:
        raise ValueError("L4 symbol locator key mismatch")
    return record


def structure_file(reader, path: str) -> dict:
    from .cold_codec_v2 import _path

    descriptor = _descriptor(reader)
    normalized, _identity = _path(path)
    inventory = reader._find(descriptor["inventory_index"], INVENTORY_KIND, normalized)
    coverage = reader._find(descriptor["coverage_index"], COVERAGE_KIND, normalized)
    if inventory is None or coverage is None:
        raise ValueError("File not present in L4/2 inventory")
    source = reader.file(normalized)
    if inventory != {"size": source["size"], "sha256": source["sha256"]}:
        raise ValueError("L4/2 inventory does not match the source descriptor")
    if set(coverage) != COVERAGE_FIELDS or coverage["path"] != normalized:
        raise ValueError("Invalid L4/2 coverage record")
    if coverage["size"] != source["size"] or coverage["sha256"] != source["sha256"]:
        raise ValueError("L4/2 coverage does not match the source descriptor")
    result = dict(coverage)
    result["index_association"] = "VERIFIED_AGAINST_SOURCE_DESCRIPTOR"
    return result


def iter_symbols(
    reader, *, path: str | None = None, query: str = "",
    kinds: Iterable[str] = (), exact: bool = False,
) -> Iterator[dict]:
    from .cold_codec_v2 import _path

    descriptor = _descriptor(reader)
    kind_tuple = tuple(kinds)
    if any(not isinstance(kind, str) or not kind for kind in kind_tuple):
        raise ValueError("Symbol kind filters must be nonempty strings")
    selected = {kind.casefold() for kind in kind_tuple}
    folded = query.casefold()
    normalized = None
    if path is None:
        records = reader._iter_tree(descriptor["symbol_index"], SYMBOLS_KIND)
    else:
        normalized, _identity = _path(path)
        records = reader._iter_range(
            descriptor["symbol_index"], SYMBOLS_KIND,
            normalized + "\x00", normalized + "\x01",
        )
    for key, raw in records:
        record = _validate_symbol(key, raw)
        if normalized is not None and record["path"] != normalized:
            raise ValueError("L4 symbol path range mismatch")
        if selected and record["kind"].casefold() not in selected:
            continue
        if folded:
            names = [record["name"].casefold(), record["qualified_name"].casefold()]
            if exact:
                names.append(record["id"].casefold())
                if folded not in names:
                    continue
            elif not any(folded in name for name in names):
                continue
        yield record


def symbol_by_id(reader, identifier: str) -> dict:
    descriptor = _descriptor(reader)
    locator = reader._find(descriptor["locator_index"], LOCATORS_KIND, identifier)
    if locator is None or set(locator) != {"path", "key"}:
        raise ValueError("L4 symbol locator not found")
    record = reader._find(descriptor["symbol_index"], SYMBOLS_KIND, locator["key"])
    if record is None:
        raise ValueError("L4 symbol locator target not found")
    validated = _validate_symbol(locator["key"], record)
    if validated["id"] != identifier or validated["path"] != locator["path"]:
        raise ValueError("L4 symbol locator identity mismatch")
    return validated


def verify_structure(reader) -> dict:
    """Full metadata verification with disk-backed counts and no payload reads."""
    descriptor = _descriptor(reader)
    sources = iter(reader.files())
    inventory_rows = iter(reader._iter_tree(descriptor["inventory_index"], INVENTORY_KIND))
    digest = hashlib.sha256(b"DUMP-COLD-L4-SOURCE-INVENTORY/2\x00")
    source_count = 0
    while True:
        source = next(sources, None)
        inventory = next(inventory_rows, None)
        if source is None or inventory is None:
            if source is not None or inventory is not None:
                raise ValueError("L4/2 inventory and source catalogs differ")
            break
        path, source_desc = source
        inventory_path, inventory_desc = inventory
        if path != inventory_path or inventory_desc != {"size": source_desc["size"], "sha256": source_desc["sha256"]}:
            raise ValueError("L4/2 inventory association mismatch")
        _update_inventory_digest(digest, path, source_desc["size"], source_desc["sha256"])
        source_count += 1
    if source_count != descriptor["source_files"] or digest.hexdigest() != descriptor["source_inventory_sha256"]:
        raise ValueError("L4/2 source inventory digest mismatch")

    with tempfile.TemporaryDirectory(prefix="dumpit-cold2-l4-verify-") as folder:
        connection = sqlite3.connect(str(Path(folder) / "counts.sqlite"))
        try:
            connection.execute("PRAGMA cache_size=-1024")
            connection.execute("CREATE TABLE counts (path TEXT PRIMARY KEY, amount INTEGER NOT NULL) WITHOUT ROWID")
            symbol_count = 0
            for key, raw in reader._iter_tree(descriptor["symbol_index"], SYMBOLS_KIND):
                record = _validate_symbol(key, raw)
                locator = reader._find(descriptor["locator_index"], LOCATORS_KIND, record["id"])
                if locator != {"path": record["path"], "key": key}:
                    raise ValueError("L4/2 locator association mismatch")
                container = record["container_id"]
                if container is not None:
                    parent_locator = reader._find(descriptor["locator_index"], LOCATORS_KIND, container)
                    if parent_locator is None or parent_locator["path"] != record["path"]:
                        raise ValueError("L4/2 symbol container is outside its file")
                    parent = reader._find(descriptor["symbol_index"], SYMBOLS_KIND, parent_locator["key"])
                    if parent is None:
                        raise ValueError("L4/2 symbol container target not found")
                    parent = _validate_symbol(parent_locator["key"], parent)
                    if record["depth"] != parent["depth"] + 1:
                        raise ValueError("L4/2 symbol hierarchy mismatch")
                elif record["depth"] != 0:
                    raise ValueError("L4/2 root symbol depth mismatch")
                connection.execute(
                    "INSERT INTO counts(path, amount) VALUES (?, 1) "
                    "ON CONFLICT(path) DO UPDATE SET amount = amount + 1",
                    (record["path"],),
                )
                symbol_count += 1
            locator_count = 0
            for identifier, locator in reader._iter_tree(descriptor["locator_index"], LOCATORS_KIND):
                if not isinstance(identifier, str) or type(locator) is not dict or set(locator) != {"path", "key"}:
                    raise ValueError("Invalid L4/2 locator record")
                locator_count += 1
            if locator_count != symbol_count:
                raise ValueError("L4/2 locator and symbol counts differ")
            summary = {field: 0 for field in SUMMARY_FIELDS}
            coverage_count = 0
            for path, raw in reader._iter_tree(descriptor["coverage_index"], COVERAGE_KIND):
                if type(raw) is not dict or set(raw) != COVERAGE_FIELDS or raw["path"] != path:
                    raise ValueError("Invalid L4/2 coverage record")
                expected = connection.execute("SELECT amount FROM counts WHERE path = ?", (path,)).fetchone()
                actual = 0 if expected is None else int(expected[0])
                if raw["symbol_count"] != actual:
                    raise ValueError("L4/2 per-file symbol count mismatch")
                coverage_count += 1
                summary["exported_files"] += 1
                summary["indexable_files"] += bool(raw["indexable"])
                summary["analyzed_files"] += raw["analyzer"] != "none"
                summary["partial_files"] += bool(raw["partial"])
                summary["not_indexed_files"] += raw["index_status"] == "not_indexed"
            summary["recognized_symbols"] = symbol_count
            if coverage_count != source_count or summary != descriptor["coverage"]:
                raise ValueError("L4/2 coverage summary mismatch")
        finally:
            connection.close()
    return {
        "schema": SCHEMA, "files": source_count, "symbols": symbol_count,
        "coverage": descriptor["coverage"], "association": "VERIFIED_AGAINST_SOURCES",
        "source_payload_scope": "NONE",
    }
