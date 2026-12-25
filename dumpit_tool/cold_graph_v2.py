"""DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/3 streaming construction.

Logical partitions are derived from source byte ranges and symbol ordinals, not
from physical COLD/2 segments. Nodes, partitions and both edge directions are
stored in verified Merkle trees. Construction uses SQLite spool and sorting;
navigation reads only the partitions containing the requested endpoints.
"""
from __future__ import annotations

import __future__
import ast
from collections import OrderedDict, deque
from contextlib import nullcontext
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Iterable, Iterator, Mapping

from . import cold_graph as legacy
from .cold_graph import RELATION_TYPES, RESOLUTION_STATES, file_node_id
from .cold_structure_v2 import (
    SCHEMA as STRUCTURE_SCHEMA,
    ANALYZER_VERSION,
    COMPATIBLE_ANALYZER_VERSIONS,
)

SCHEMA = "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/5"
REFERENCE_SCHEMA = "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/4"
LEGACY_SCHEMA = "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/3"
PARTITION_SCHEMA = "DUMP-COLD-L5-PARTITION/3"
PARTITIONER_VERSION = "3.0.0"
DECODER_MIN = "0.10.0"
REFERENCE_DECODER_MIN = "0.9.0"
LEGACY_DECODER_MIN = "0.7.0"
MAX_PARTITION_SOURCE_BYTES = 4 * 1024 * 1024
MAX_PARTITION_NODES = 8192
MAX_SCANNED_EDGES_PER_OPERATION = 2_000_000
MAX_EXPLORED_NODES_PER_OPERATION = 5000
MAX_EXPLORED_RELATIONS_PER_OPERATION = 20_000
MAX_TARGETS_PER_QUERY = 64
MAX_NODE_CACHE_ENTRIES = 2048
MAX_NODE_CACHE_BYTES = 4 * 1024 * 1024
NODE_KIND = "graph-nodes-v4"
PARTITION_KIND = "graph-partitions-v4"
OUTGOING_KIND = "graph-outgoing-v4"
INCOMING_KIND = "graph-incoming-v5"
REFERENCE_INCOMING_KIND = "graph-incoming-v4"
LEGACY_NODE_KIND = "graph-nodes-v3"
LEGACY_PARTITION_KIND = "graph-partitions-v3"
LEGACY_OUTGOING_KIND = "graph-outgoing-v3"
LEGACY_INCOMING_KIND = "graph-incoming-v3"
KEY_SEPARATOR = "\x1e"
RANGE_SEPARATOR = "\x1f"
MAX_KEY_SUFFIX = "\U0010ffff"


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _advance_graph_future(tree: ast.AST, flags: int) -> int:
    """Propagate flags after a fragment, as ast.parse does for later source."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            for alias in node.names:
                feature = getattr(__future__, alias.name, None)
                if feature is not None:
                    flags |= feature.compiler_flag
    return flags


def _partition_key(path: str, byte_index: int, symbol_slice: int) -> str:
    return f"{path}{RANGE_SEPARATOR}{byte_index:020d}:{symbol_slice:020d}"


def _partition_id(key: str) -> str:
    return "l5p:" + _sha(b"DUMP-COLD-L5-PARTITION/3\x00" + key.encode("utf-8"))


def _edge_key(partition: str, identifier: str) -> str:
    return partition + KEY_SEPARATOR + identifier


EDGE_STORED_FIELDS = frozenset({
    "source", "target", "relation", "line", "column", "detection",
    "resolution", "details",
})
EDGE_DERIVED_FIELDS = frozenset({
    "id", "path", "source_partition", "source_path", "target_partition", "target_path",
})


def _compact_edge(record: dict) -> dict:
    if not EDGE_STORED_FIELDS <= set(record):
        raise ValueError("L5 edge lacks required evidence fields")
    return {field: record[field] for field in EDGE_STORED_FIELDS}


def _split_edge_key(key: str) -> tuple[str, str]:
    if not isinstance(key, str) or KEY_SEPARATOR not in key:
        raise ValueError("Invalid L5 edge key")
    partition, identifier = key.rsplit(KEY_SEPARATOR, 1)
    if not partition or not identifier:
        raise ValueError("Invalid L5 edge key identity")
    return partition, identifier


def _key_range(prefix: str) -> tuple[str, str]:
    return prefix, prefix + MAX_KEY_SUFFIX


class _SymbolSequence:
    """Lazy per-file symbol sequence over the L4 SQLite spool."""

    def __init__(self, connection: sqlite3.Connection, path: str) -> None:
        self.connection = connection
        self.path = path

    def __iter__(self) -> Iterator[dict]:
        for (raw,) in self.connection.execute(
            "SELECT record FROM symbols WHERE path=? ORDER BY key COLLATE BINARY", (self.path,),
        ):
            yield json.loads(raw)

    def __len__(self) -> int:
        return int(self.connection.execute(
            "SELECT COUNT(*) FROM symbols WHERE path=?", (self.path,),
        ).fetchone()[0])

    def __getitem__(self, index):
        if isinstance(index, slice):
            return list(self)[index]
        if index < 0:
            return list(self)[index]
        row = self.connection.execute(
            "SELECT record FROM symbols WHERE path=? ORDER BY key COLLATE BINARY LIMIT 1 OFFSET ?",
            (self.path, index),
        ).fetchone()
        if row is None:
            raise IndexError(index)
        return json.loads(row[0])


class _Entries:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def __getitem__(self, path: str) -> dict:
        row = self.connection.execute(
            "SELECT record FROM coverage WHERE path=?", (path,),
        ).fetchone()
        if row is None:
            raise KeyError(path)
        record = json.loads(row[0])
        record["symbols"] = _SymbolSequence(self.connection, path)
        return record

    def __contains__(self, path: object) -> bool:
        if not isinstance(path, str):
            return False
        return self.connection.execute(
            "SELECT 1 FROM coverage WHERE path=?", (path,),
        ).fetchone() is not None

    def __iter__(self) -> Iterator[str]:
        for (path,) in self.connection.execute(
            "SELECT path FROM inventory ORDER BY path COLLATE BINARY",
        ):
            yield path


class _Symbols:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def __getitem__(self, identifier: str) -> dict:
        row = self.connection.execute(
            "SELECT record FROM symbols WHERE id=?", (identifier,),
        ).fetchone()
        if row is None:
            raise KeyError(identifier)
        return json.loads(row[0])

    def __contains__(self, identifier: object) -> bool:
        return isinstance(identifier, str) and self.connection.execute(
            "SELECT 1 FROM symbols WHERE id=?", (identifier,),
        ).fetchone() is not None

    def get(self, identifier: str, default=None):
        try:
            return self[identifier]
        except KeyError:
            return default

    def values(self) -> Iterator[dict]:
        for (raw,) in self.connection.execute(
            "SELECT record FROM symbols ORDER BY key COLLATE BINARY",
        ):
            yield json.loads(raw)


class _Nodes:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def __getitem__(self, identifier: str) -> dict:
        row = self.connection.execute(
            "SELECT path, type FROM nodes WHERE id=?", (identifier,),
        ).fetchone()
        if row is None:
            raise KeyError(identifier)
        return {"id": identifier, "path": row[0], "type": row[1]}

    def __contains__(self, identifier: object) -> bool:
        return isinstance(identifier, str) and self.connection.execute(
            "SELECT 1 FROM nodes WHERE id=?", (identifier,),
        ).fetchone() is not None


class _FileNodes:
    def __init__(self, entries: _Entries) -> None:
        self.entries = entries

    def __getitem__(self, path: str) -> str:
        if path not in self.entries:
            raise KeyError(path)
        return file_node_id(path)


class _ModulePaths:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def get(self, module: str, default=None):
        rows = list(self.connection.execute(
            "SELECT path FROM module_paths WHERE module=? ORDER BY path COLLATE BINARY", (module,),
        ))
        return [row[0] for row in rows] if rows else default

    def items(self) -> Iterator[tuple[str, list[str]]]:
        current = None
        paths: list[str] = []
        for module, path in self.connection.execute(
            "SELECT module, path FROM module_paths ORDER BY module COLLATE BINARY, path COLLATE BINARY",
        ):
            if module != current:
                if current is not None:
                    yield current, paths
                current, paths = module, []
            paths.append(path)
        if current is not None:
            yield current, paths


class _GlobalDefinitions:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def get(self, name: str, default=None):
        rows = list(self.connection.execute(
            "SELECT id FROM definitions WHERE name=? ORDER BY id COLLATE BINARY", (name,),
        ))
        return [row[0] for row in rows] if rows else default


class _StreamingGraphBuilder(legacy._GraphBuilder):
    """Reuse conservative analyzers with disk-backed catalogs and edge spool."""

    def __init__(self, files, structure_connection, graph_connection) -> None:
        self.files = files
        self.entries = _Entries(structure_connection)
        self.symbols = _Symbols(structure_connection)
        self.file_nodes = _FileNodes(self.entries)
        self.nodes = _Nodes(graph_connection)
        self.module_paths = _ModulePaths(graph_connection)
        self.global_definitions = _GlobalDefinitions(graph_connection)
        self.graph_connection = graph_connection
        self.direct_imports = {}
        self.module_imports = {}
        self.edge_counts = {}
        self.warnings = {}
        self.current_path = None

    def module_id(self, path: str) -> str | None:
        row = self.graph_connection.execute(
            "SELECT id FROM definition_index "
            "WHERE path=? AND kind='module' AND container_id IS NULL LIMIT 1",
            (path,),
        ).fetchone()
        return None if row is None else str(row[0])

    def definition_id(self, node, name: str, kind: str) -> str:
        path = self.current_path
        rows = list(self.graph_connection.execute(
            "SELECT id FROM definition_index "
            "WHERE path=? AND name=? AND kind=? AND line_start=? LIMIT 2",
            (path, name, kind, getattr(node, "lineno", None)),
        ))
        return str(rows[0][0]) if len(rows) == 1 else self.file_nodes[path]

    def _container_symbol_ids(
        self, path: str, container: str, name: str, kinds: set[str],
    ) -> list[str]:
        if not kinds:
            return []
        placeholders = ",".join("?" for _ in kinds)
        return [str(row[0]) for row in self.graph_connection.execute(
            "SELECT DISTINCT id FROM definition_index WHERE path=? AND container_id=? "
            f"AND name=? AND kind IN ({placeholders}) ORDER BY id COLLATE BINARY",
            (path, container, name, *sorted(kinds)),
        )]

    def top_level_symbols(self, path: str, name: str) -> list[str]:
        module = self.module_id(path)
        if module is None:
            return []
        return self._container_symbol_ids(path, module, name, legacy._REFERENCE_KINDS)

    def symbol_path(self, path: str, parts: list[str], kinds: set[str]) -> list[str]:
        if not parts:
            return []
        container = self.module_id(path)
        if container is None:
            return []
        current = [container]
        for index, part in enumerate(parts):
            if not current:
                break
            containers = set(current)
            rows = list(self.graph_connection.execute(
                "SELECT DISTINCT id, kind, container_id FROM definition_index "
                "WHERE path=? AND name=?",
                (path, part),
            ))
            accepted = kinds if index == len(parts) - 1 else legacy._CONTAINER_KINDS
            current = sorted({
                str(identifier) for identifier, kind, container in rows
                if container in containers and kind in accepted
            })
        return current

    def local_candidates(self, path: str, scope: str, name: str, kinds: set[str]) -> list[str]:
        ancestors = self.ancestors(scope)
        visible: set[str] = set()
        for identifier in ancestors:
            kind = self.symbols[identifier]["kind"]
            if kind in {"module", "function", "method"} or (
                identifier == scope and kind in {"class", "struct", "trait"}
            ):
                visible.add(identifier)
        module = self.module_id(path)
        if module is not None:
            visible.add(module)
        local: set[str] = set()
        if visible and kinds:
            accepted = ",".join("?" for _ in kinds)
            local = {
                str(identifier) for identifier, container in self.graph_connection.execute(
                    "SELECT DISTINCT id, container_id FROM definition_index "
                    f"WHERE path=? AND name=? AND kind IN ({accepted})",
                    (path, name, *sorted(kinds)),
                ) if container in visible
            }
        imported = self.direct_imports[path].get(name, set())
        return sorted(local | imported)

    def resolve_attribute(
        self,
        source: str,
        scope: str,
        parts: list[str],
        relation: str,
        line: int,
        column: int,
        kinds: set[str],
    ) -> None:
        path = self.current_path
        if parts[0] in {"self", "cls"} and len(parts) == 2:
            class_id = self.nearest_class(scope)
            matches = [] if class_id is None else self._container_symbol_ids(
                path, class_id, parts[1], kinds,
            )
            self.add_candidate_edges(
                source, matches, relation, path, line, column, "python_ast_self_attribute",
                {"receiver": parts[0], "name": parts[1]}, unresolved_if_empty=True,
            )
            return
        matched_module = False
        matches: set[str] = set()
        for alias, _module, paths in self.module_imports[path]:
            alias_parts = alias.split(".")
            if parts[:len(alias_parts)] != alias_parts or len(parts) <= len(alias_parts):
                continue
            matched_module = True
            remainder = parts[len(alias_parts):]
            for target_path in paths:
                matches.update(self.symbol_path(target_path, remainder, kinds))
        if matched_module:
            self.add_candidate_edges(
                source, matches, relation, path, line, column, "python_ast_import_attribute",
                {"qualified_reference": ".".join(parts)}, unresolved_if_empty=True,
            )
            return
        class_id = self.nearest_class(scope)
        class_matches = [] if class_id is None or len(parts) != 2 else self._container_symbol_ids(
            path, class_id, parts[-1], kinds,
        )
        if class_matches:
            self.add_candidate_edges(
                source, class_matches, relation, path, line, column, "python_ast_receiver_candidate",
                {"qualified_reference": ".".join(parts), "reason": "receiver_type_unresolved"},
            )
            return
        if relation == "calls":
            global_matches = [
                identifier for identifier in self.global_definitions.get(parts[-1], [])
                if self.symbols[identifier]["kind"] in kinds
            ]
            self.add_candidate_edges(
                source, global_matches, relation, path, line, column, "python_ast_name_candidate",
                {"qualified_reference": ".".join(parts), "match_model": "NAME_ONLY_NOT_CALL_PROOF"},
                unresolved_if_empty=True,
            )

    def scan_python_stream(self, path: str, raw, connection: sqlite3.Connection) -> None:
        """Parse reusable top-level fragments without a monolithic source AST."""
        import tokenize
        from . import cold_structure_stream as stream

        self.current_path = path
        raw.seek(0)
        wrapper = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
        try:
            total_lines = sum(1 for _line in wrapper)
        finally:
            wrapper.detach()
            raw.seek(0)
        if total_lines == 0:
            self.scan_python(path, "")
            return
        module = stream._module_candidate(path, total_lines)
        connection.execute("DELETE FROM python_blocks")
        flags = 0
        try:
            stream._python_spans(connection, raw, total_lines)
            for start, text in stream._python_blocks(connection, raw):
                flag_state = [flags]
                for _candidates, tree, _root, _skip, _offset in stream._python_fragments(
                    text, path, start, flags, module, flag_state,
                ):
                    flags = _advance_graph_future(tree, flags)
                    flag_state[0] = flags
        except (
            stream._PythonParseFailed, SyntaxError, ValueError, RecursionError,
            MemoryError, tokenize.TokenError,
        ):
            connection.execute("DELETE FROM python_blocks")
            self.warnings[path].add("python_parse_failed")
            return

        self.warnings[path].update({
            "static_resolution_conservative", "dynamic_analysis_not_exhaustive",
        })
        flags = 0
        for start, text in stream._python_blocks(connection, raw):
            flag_state = [flags]
            for candidates, tree, class_root, skip_class, line_offset in stream._python_fragments(
                text, path, start, flags, module, flag_state,
            ):
                flags = _advance_graph_future(tree, flags)
                flag_state[0] = flags
                scope = None
                if skip_class:
                    if class_root is None:
                        raise ValueError("Missing synthetic Python class root")
                    actual = candidates[class_root]
                    rows = list(connection.execute(
                        "SELECT id FROM definition_index "
                        "WHERE path=? AND kind='class' AND name=? AND line_start=? LIMIT 2",
                        (path, actual["name"], actual["line_start"]),
                    ))
                    scope = str(rows[0][0]) if len(rows) == 1 else self.file_nodes[path]
                self.scan_python(
                    path, "", tree=tree, line_offset=line_offset,
                    scope=scope, class_scope=scope, skip_root_class=skip_class,
                )
        connection.execute("DELETE FROM python_blocks")

    def add_edge(self, source, target, relation, path, line, column, detection,
                 resolution, details=None) -> None:
        if relation not in RELATION_TYPES or resolution not in RESOLUTION_STATES:
            raise ValueError("Invalid L5 relationship metadata")
        if source not in self.nodes or (target is not None and target not in self.nodes):
            raise ValueError("L5 relationship endpoint is outside the graph")
        record = {
            "source": source, "target": target, "relation": relation, "path": path,
            "line": max(1, int(line)), "column": max(0, int(column)),
            "detection": detection, "resolution": resolution, "details": dict(details or {}),
        }
        record["id"] = legacy._edge_id(record)
        source_row = self.graph_connection.execute(
            "SELECT partition, path FROM nodes WHERE id=?", (source,),
        ).fetchone()
        target_row = None if target is None else self.graph_connection.execute(
            "SELECT partition, path FROM nodes WHERE id=?", (target,),
        ).fetchone()
        record.update({
            "source_partition": source_row[0], "source_path": source_row[1],
            "target_partition": target_row[0] if target_row else None,
            "target_path": target_row[1] if target_row else None,
        })
        outgoing = _edge_key(source_row[0], record["id"])
        incoming = _edge_key(target_row[0], record["id"]) if target_row else None
        cursor = self.graph_connection.execute(
            "INSERT OR IGNORE INTO edges(id, source_key, target_key, record) VALUES (?, ?, ?, ?)",
            (record["id"], outgoing, incoming, _canonical(record).decode("utf-8")),
        )
        if cursor.rowcount:
            self.graph_connection.execute(
                "UPDATE partitions SET outgoing_edges=outgoing_edges+1 WHERE key=?", (source_row[0],),
            )
            if target_row:
                self.graph_connection.execute(
                    "UPDATE partitions SET incoming_edges=incoming_edges+1 WHERE key=?", (target_row[0],),
                )
            self.edge_counts[path] += 1


def _ensure_partition(connection: sqlite3.Connection, path: str, size: int,
                      byte_index: int, symbol_slice: int) -> str:
    key = _partition_key(path, byte_index, symbol_slice)
    byte_start = byte_index * MAX_PARTITION_SOURCE_BYTES
    byte_end = min(size, byte_start + MAX_PARTITION_SOURCE_BYTES)
    connection.execute(
        "INSERT OR IGNORE INTO partitions("
        "key, id, path, byte_index, symbol_slice, byte_start, byte_end, "
        "symbol_ordinal_start, symbol_ordinal_end, node_count, outgoing_edges, incoming_edges"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, 0, 0)",
        (key, _partition_id(key), path, byte_index, symbol_slice, byte_start, byte_end),
    )
    return key


def _catalog_nodes(
    structure: sqlite3.Connection, graph: sqlite3.Connection, *,
    observer=None, total_units: int | None = None,
) -> None:
    coverage_rows = structure.execute(
        "SELECT path, record FROM coverage ORDER BY path COLLATE BINARY",
    )
    for index, (path, raw_coverage) in enumerate(coverage_rows, 1):
        if observer is not None:
            observer.checkpoint()
        coverage = json.loads(raw_coverage)
        size = int(structure.execute(
            "SELECT size FROM inventory WHERE path=?", (path,),
        ).fetchone()[0])
        byte_partitions = max(1, (size + MAX_PARTITION_SOURCE_BYTES - 1) // MAX_PARTITION_SOURCE_BYTES)
        for byte_index in range(byte_partitions):
            _ensure_partition(graph, path, size, byte_index, 0)
        first_key = _partition_key(path, 0, 0)
        identifier = file_node_id(path)
        graph.execute(
            "INSERT INTO nodes(id, path, type, partition) VALUES (?, ?, 'file', ?)",
            (identifier, path, first_key),
        )
        graph.execute(
            "UPDATE partitions SET node_count=node_count+1 WHERE key=?",
            (first_key,),
        )
        module = legacy._module_name(path)
        if module is not None:
            graph.execute("INSERT INTO module_paths(module, path) VALUES (?, ?)", (module, path))
        counts: dict[int, int] = {}
        for raw_symbol, in structure.execute(
            "SELECT record FROM symbols WHERE path=? ORDER BY key COLLATE BINARY", (path,),
        ):
            symbol = json.loads(raw_symbol)
            graph.execute(
                "INSERT INTO definition_index("
                "id, path, name, kind, line_start, line_end, container_id"
                ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    symbol["id"], path, symbol["name"], symbol["kind"],
                    int(symbol["line_start"]), int(symbol["line_end"]), symbol["container_id"],
                ),
            )
            byte_index = min(int(symbol["byte_start"]) // MAX_PARTITION_SOURCE_BYTES, byte_partitions - 1)
            ordinal_in_byte_range = counts.get(byte_index, 0)
            counts[byte_index] = ordinal_in_byte_range + 1
            symbol_slice = ordinal_in_byte_range // (MAX_PARTITION_NODES - 1)
            key = _ensure_partition(graph, path, size, byte_index, symbol_slice)
            graph.execute(
                "INSERT INTO nodes(id, path, type, partition) VALUES (?, ?, 'symbol', ?)",
                (symbol["id"], path, key),
            )
            graph.execute(
                "UPDATE partitions SET node_count=node_count+1, "
                "symbol_ordinal_start=COALESCE(symbol_ordinal_start, ?), symbol_ordinal_end=? WHERE key=?",
                (int(symbol["ordinal"]), int(symbol["ordinal"]), key),
            )
            if symbol["kind"] in legacy._REFERENCE_KINDS:
                graph.execute(
                    "INSERT INTO definitions(name, id, kind) VALUES (?, ?, ?)",
                    (symbol["name"], symbol["id"], symbol["kind"]),
                )
        if observer is not None:
            observer.progress(
                "dependency_graph_catalog", index, total_units, "files", path,
            )


def build_graph_spool(files: Mapping[str, object], structure, *, observer=None):
    """Build a disk-backed L5/3 graph associated with an L4/2 spool."""
    if not isinstance(files, Mapping):
        raise TypeError("L5 graph construction requires a reusable source Mapping")
    structure._finalize()
    temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold2-l5-graph-")
    connection = sqlite3.connect(str(Path(temporary.name) / "graph.sqlite"))
    try:
        connection.execute("PRAGMA cache_size=-1024")
        connection.execute("PRAGMA temporary_store=FILE")
        connection.execute("PRAGMA synchronous=OFF")
        connection.execute("CREATE TABLE nodes (id TEXT PRIMARY KEY, path TEXT NOT NULL, type TEXT NOT NULL, partition TEXT NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE INDEX nodes_by_partition ON nodes(partition, id)")
        connection.execute("CREATE TABLE definition_index (id TEXT PRIMARY KEY, path TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, line_start INTEGER NOT NULL, line_end INTEGER NOT NULL, container_id TEXT) WITHOUT ROWID")
        connection.execute("CREATE INDEX definition_lookup ON definition_index(path, name, kind, line_start)")
        connection.execute("CREATE INDEX definition_container ON definition_index(path, container_id, name, kind)")
        connection.execute("CREATE TABLE python_blocks (start_line INTEGER PRIMARY KEY, end_line INTEGER NOT NULL)")
        connection.execute("CREATE TABLE partitions (key TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, path TEXT NOT NULL, byte_index INTEGER NOT NULL, symbol_slice INTEGER NOT NULL, byte_start INTEGER NOT NULL, byte_end INTEGER NOT NULL, symbol_ordinal_start INTEGER, symbol_ordinal_end INTEGER, node_count INTEGER NOT NULL, outgoing_edges INTEGER NOT NULL, incoming_edges INTEGER NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE INDEX partitions_by_path ON partitions(path, key)")
        connection.execute("CREATE TABLE module_paths (module TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY(module, path)) WITHOUT ROWID")
        connection.execute("CREATE TABLE definitions (name TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(name, id)) WITHOUT ROWID")
        connection.execute("CREATE TABLE edges (id TEXT PRIMARY KEY, source_key TEXT NOT NULL UNIQUE, target_key TEXT UNIQUE, record TEXT NOT NULL) WITHOUT ROWID")
        connection.execute("CREATE TABLE coverage (path TEXT PRIMARY KEY, record TEXT NOT NULL) WITHOUT ROWID")
        total = int(structure._connection.execute(
            "SELECT COUNT(*) FROM inventory",
        ).fetchone()[0])
        if observer is not None:
            observer.phase_started("dependency_graph_catalog", total, "files")
        measure = (
            observer.measure("l5_dependency_graph_catalog_ns")
            if observer is not None else nullcontext()
        )
        with measure:
            _catalog_nodes(
                structure._connection, connection,
                observer=observer, total_units=total,
            )
        if observer is not None:
            observer.phase_completed(
                "dependency_graph_catalog", total, total, "files",
            )
        builder = _StreamingGraphBuilder(files, structure._connection, connection)
        paths = structure._connection.execute(
            "SELECT path FROM inventory ORDER BY path COLLATE BINARY",
        )
        if observer is not None:
            observer.phase_started("dependency_graph", total, "files")
        for index, (path,) in enumerate(paths, 1):
            if observer is not None:
                observer.checkpoint()
            entry = builder.entries[path]
            builder.direct_imports = {path: {}}
            builder.module_imports = {path: []}
            builder.edge_counts = {path: 0}
            builder.warnings = {path: set(entry["warnings"])}
            if entry["language"] == "python" and entry["analyzer"] != "none":
                from . import cold_structure_v2 as structure_v2

                digest = hashlib.sha256()
                size = 0
                analysis = tempfile.TemporaryFile(prefix="dumpit-cold2-l5-source-")
                try:
                    with structure_v2._open_source(files[path]) as handle:
                        while True:
                            chunk = handle.read(1024 * 1024)
                            if not chunk:
                                break
                            if type(chunk) is not bytes:
                                raise ValueError("L5 source stream returned a non-bytes chunk")
                            size += len(chunk)
                            digest.update(chunk)
                            analysis.write(chunk)
                    structure.check_source(path, size, digest.hexdigest())
                    analysis.seek(0)
                    builder.scan_python_stream(path, analysis, connection)
                finally:
                    analysis.close()
            else:
                builder.scan_lexical_imports(path)
            if entry["analyzer"] == "none":
                analysis = "NOT_AVAILABLE"
            elif entry["language"] == "python":
                analysis = "PYTHON_AST_CONSERVATIVE"
            else:
                analysis = "LEXICAL_IMPORTS_ONLY"
            warnings = sorted(builder.warnings[path])
            coverage = {
                "path": path, "node_id": file_node_id(path), "language": entry["language"],
                "analysis": analysis, "partial": bool(warnings), "warnings": warnings,
                "completeness": "NOT_GUARANTEED",
            }
            connection.execute(
                "INSERT INTO coverage(path, record) VALUES (?, ?)",
                (path, _canonical(coverage).decode("utf-8")),
            )
            if observer is not None:
                observer.progress("dependency_graph", index, total, "files", path)
        connection.commit()
        if observer is not None:
            observer.phase_completed("dependency_graph", total, total, "files")
        spool = GraphSpool.__new__(GraphSpool)
        spool._temporary = temporary
        spool._connection = connection
        spool._structure = structure
        spool._written = False
        return spool
    except BaseException:
        connection.close()
        temporary.cleanup()
        raise


class GraphSpool:
    def __init__(self, temporary, connection, structure) -> None:
        self._temporary = temporary
        self._connection = connection
        self._structure = structure
        self._written = False

    def write_to(self, stream, *, compress: bool = False) -> dict:
        from .cold_codec_v2 import _PagedTreeWriter, _uint
        if self._written:
            raise ValueError("L5 graph spool cannot be written twice")
        connection = self._connection
        nodes = _PagedTreeWriter(stream, NODE_KIND, compress=compress)
        partitions = _PagedTreeWriter(stream, PARTITION_KIND, compress=compress)
        outgoing = _PagedTreeWriter(stream, OUTGOING_KIND, compress=compress)
        incoming = _PagedTreeWriter(stream, INCOMING_KIND, compress=compress)
        node_count = 0
        for identifier, path, type_, partition in connection.execute(
            "SELECT id, path, type, partition FROM nodes ORDER BY id COLLATE BINARY",
        ):
            nodes.add(identifier, {"path": path, "type": type_, "partition": partition})
            node_count += 1
        partition_count = 0
        for row in connection.execute(
            "SELECT key, id, path, byte_index, symbol_slice, byte_start, byte_end, "
            "symbol_ordinal_start, symbol_ordinal_end, node_count, outgoing_edges, incoming_edges "
            "FROM partitions ORDER BY key COLLATE BINARY"
        ):
            key = row[0]
            record = {
                "schema": PARTITION_SCHEMA, "partition_id": row[1], "path": row[2],
                "byte_index": row[3], "symbol_slice": row[4], "byte_start": row[5],
                "byte_end": row[6], "symbol_ordinal_start": row[7],
                "symbol_ordinal_end": row[8], "node_count": row[9],
                "outgoing_edges": row[10], "incoming_edges": row[11],
                "identity_model": "LOGICAL_PATH_BYTE_RANGE_AND_SYMBOL_ORDINAL_V3",
            }
            if record["partition_id"] != _partition_id(key):
                raise ValueError("L5 partition identity mismatch")
            partitions.add(key, record)
            partition_count += 1
        relation_types = {relation: 0 for relation in RELATION_TYPES}
        resolutions = {resolution: 0 for resolution in RESOLUTION_STATES}
        outgoing_count = incoming_count = 0
        for key, raw in connection.execute(
            "SELECT source_key, record FROM edges ORDER BY source_key COLLATE BINARY",
        ):
            record = json.loads(raw)
            outgoing.add(key, _compact_edge(record))
            outgoing_count += 1
            relation_types[record["relation"]] += 1
            resolutions[record["resolution"]] += 1
        for key, raw in connection.execute(
            "SELECT target_key, record FROM edges WHERE target_key IS NOT NULL ORDER BY target_key COLLATE BINARY",
        ):
            record = json.loads(raw)
            incoming.add(key, _compact_edge(record))
            incoming_count += 1
        partial = 0
        for (raw,) in connection.execute("SELECT record FROM coverage"):
            partial += bool(json.loads(raw)["partial"])
        source_files = int(connection.execute("SELECT COUNT(*) FROM coverage").fetchone()[0])
        descriptor = {
            "schema": SCHEMA, "level": "L5", "partitioned": True,
            "partitioner_version": PARTITIONER_VERSION, "decoder_min": DECODER_MIN,
            "structure_schema": STRUCTURE_SCHEMA, "analyzer_version": ANALYZER_VERSION,
            "source_inventory_sha256": self._structure._inventory_sha256,
            "source_files": source_files, "node_index": nodes.finish(),
            "partition_index": partitions.finish(), "outgoing_index": outgoing.finish(),
            "incoming_index": incoming.finish(),
            "coverage": {
                "source_files": source_files, "nodes": node_count,
                "partitions": partition_count, "relations": outgoing_count,
                "incoming_projections": incoming_count, "partial_files": partial,
                "relation_types": relation_types, "resolutions": resolutions,
            },
            "completeness": "NOT_GUARANTEED", "truncated": False,
            "partial": bool(partial),
            "dynamic_coverage": "DETECTED_EVIDENCE_ONLY_NOT_EXHAUSTIVE",
            "warning": "Static evidence only; absence of an edge does not prove absence of a dependency.",
            "limits": {
                "partition_source_bytes": MAX_PARTITION_SOURCE_BYTES,
                "partition_nodes": MAX_PARTITION_NODES,
                "global_partitions": "NONE_BEYOND_CONTAINER_AND_OPERATION_LIMITS",
                "edges_per_file": "NONE_BEYOND_CONTAINER_AND_OPERATION_LIMITS",
                "scanned_edges_per_operation": MAX_SCANNED_EDGES_PER_OPERATION,
            },
            "identity_model": "STABLE_LOGICAL_NODE_AND_RANGE_KEYS_NOT_PHYSICAL_CHUNKS",
        }
        for field in ("source_files",):
            _uint(descriptor[field])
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
    if not isinstance(descriptor, dict):
        raise ValueError("Invalid L5 graph descriptor")
    required = {
        "schema", "level", "partitioned", "partitioner_version", "decoder_min",
        "structure_schema", "analyzer_version", "source_inventory_sha256", "source_files",
        "node_index", "partition_index", "outgoing_index", "incoming_index", "coverage",
        "completeness", "truncated", "partial", "dynamic_coverage", "warning", "limits",
        "identity_model",
    }
    if set(descriptor) != required or descriptor["schema"] not in {SCHEMA, REFERENCE_SCHEMA, LEGACY_SCHEMA}:
        raise ValueError("Unsupported L5 graph schema")
    legacy_storage = descriptor["schema"] == LEGACY_SCHEMA
    reference_storage = descriptor["schema"] == REFERENCE_SCHEMA
    expected_decoder = (
        LEGACY_DECODER_MIN if legacy_storage else
        REFERENCE_DECODER_MIN if reference_storage else DECODER_MIN
    )
    from .cold_codec_v2 import BLOCK_DECODER_MIN
    supported_roots = (
        {"0.7.0", "0.8.0"} if legacy_storage else
        {REFERENCE_DECODER_MIN} if reference_storage else {DECODER_MIN, BLOCK_DECODER_MIN}
    )
    if (descriptor["level"] != "L5" or descriptor["partitioned"] is not True
            or descriptor["partitioner_version"] != PARTITIONER_VERSION
            or descriptor["decoder_min"] != expected_decoder
            or reader.root.get("decoder_min") not in supported_roots
            or descriptor["structure_schema"] != STRUCTURE_SCHEMA
            or descriptor["analyzer_version"] not in COMPATIBLE_ANALYZER_VERSIONS
            or descriptor["completeness"] != "NOT_GUARANTEED"
            or descriptor["truncated"] is not False
            or type(descriptor["partial"]) is not bool):
        raise ValueError("Unsupported L5 graph metadata")
    structure = reader.root.get("structure_index")
    if not isinstance(structure, dict) or structure.get("source_inventory_sha256") != descriptor["source_inventory_sha256"]:
        raise ValueError("L5 graph and L4 structure inventory differ")
    if structure.get("analyzer_version") != descriptor["analyzer_version"]:
        raise ValueError("L5 graph and L4 structure analyzer versions differ")
    from .cold_codec_v2 import _check_ref
    for field in ("node_index", "partition_index", "outgoing_index", "incoming_index"):
        ref = descriptor[field]
        if ref is not None:
            _check_ref(ref)
    coverage = descriptor["coverage"]
    if not isinstance(coverage, dict):
        raise ValueError("Invalid L5 graph coverage")
    for field in ("source_files", "nodes", "partitions", "relations", "incoming_projections", "partial_files"):
        if type(coverage.get(field)) is not int or coverage[field] < 0:
            raise ValueError("Invalid L5 graph coverage count")
    if coverage["source_files"] != descriptor["source_files"]:
        raise ValueError("L5 graph source counts differ")
    if coverage["relations"] and descriptor["outgoing_index"] is None:
        raise ValueError("Missing L5 outgoing index")
    if coverage["incoming_projections"] and descriptor["incoming_index"] is None:
        raise ValueError("Missing L5 incoming index")
    return descriptor


class GraphReader:
    """Selective verified navigation over legacy and compact L5 Merkle trees."""

    def __init__(self, reader) -> None:
        self.reader = reader
        self.descriptor = validate_descriptor(reader, reader.root.get("graph_index"))
        self.legacy_storage = self.descriptor["schema"] == LEGACY_SCHEMA
        self.reference_storage = self.descriptor["schema"] == REFERENCE_SCHEMA
        self.node_kind = LEGACY_NODE_KIND if self.legacy_storage else NODE_KIND
        self.partition_kind = LEGACY_PARTITION_KIND if self.legacy_storage else PARTITION_KIND
        self.outgoing_kind = LEGACY_OUTGOING_KIND if self.legacy_storage else OUTGOING_KIND
        self.incoming_kind = (
            LEGACY_INCOMING_KIND if self.legacy_storage else
            REFERENCE_INCOMING_KIND if self.reference_storage else INCOMING_KIND
        )
        self.scanned_edges = 0
        self._node_cache = OrderedDict()
        self._node_cache_bytes = 0

    def _node(self, identifier: str) -> dict:
        cached = self._node_cache.get(identifier)
        if cached is not None:
            self._node_cache.move_to_end(identifier)
            return cached[0]
        value = self.reader._find(self.descriptor["node_index"], self.node_kind, identifier)
        if not isinstance(value, dict) or set(value) != {"path", "type", "partition"}:
            raise ValueError("L5 node locator not found or invalid")
        if value["type"] not in ("file", "symbol"):
            raise ValueError("Invalid L5 node type")
        partition = self.reader._find(self.descriptor["partition_index"], self.partition_kind, value["partition"])
        if not isinstance(partition, dict) or partition.get("path") != value["path"]:
            raise ValueError("L5 node partition association mismatch")
        if value["type"] == "file" and identifier != file_node_id(value["path"]):
            raise ValueError("L5 file node identity mismatch")
        cost = len(_canonical(value)) + len(_canonical(partition))
        if 0 < MAX_NODE_CACHE_ENTRIES and cost <= MAX_NODE_CACHE_BYTES:
            while self._node_cache and (
                len(self._node_cache) >= MAX_NODE_CACHE_ENTRIES
                or self._node_cache_bytes + cost > MAX_NODE_CACHE_BYTES
            ):
                _key, (_value, previous_cost) = self._node_cache.popitem(last=False)
                self._node_cache_bytes -= previous_cost
            self._node_cache[identifier] = (value, cost)
            self._node_cache_bytes += cost
        return value

    def node_summary(self, identifier: str) -> dict:
        from .cold_structure_v2 import structure_file, symbol_by_id
        locator = self._node(identifier)
        path = locator["path"]
        if locator["type"] == "file":
            entry = structure_file(self.reader, path)
            if entry["analyzer"] == "none":
                analysis = "NOT_AVAILABLE"
            elif entry["language"] == "python":
                analysis = "PYTHON_AST_CONSERVATIVE"
            else:
                analysis = "LEXICAL_IMPORTS_ONLY"
            return {"id": identifier, "type": "file", "path": path,
                    "language": entry["language"], "analysis": analysis}
        symbol = symbol_by_id(self.reader, identifier)
        if symbol["path"] != path:
            raise ValueError("L5 symbol locator path mismatch")
        return {
            "id": identifier, "type": "symbol", "path": path, "kind": symbol["kind"],
            "name": symbol["name"], "qualified_name": symbol["qualified_name"],
            "line_start": symbol["line_start"], "line_end": symbol["line_end"],
            "recognition": symbol["recognition"], "evidence": symbol["evidence"],
        }

    def resolve_targets(self, query: str, path: str | None = None) -> list[dict]:
        from .cold_structure_v2 import iter_symbols
        if not isinstance(query, str) or not query or "\n" in query or "\r" in query or len(query) > 4096:
            raise ValueError("Graph target must be a nonempty single-line string of at most 4096 characters")
        identifiers: list[str] = []
        if query.startswith(("l4:", "l5f:")):
            self._node(query)
            identifiers = [query]
        elif path is None:
            try:
                self.reader.file(query)
            except Exception:
                pass
            else:
                identifiers = [file_node_id(query)]
            if not identifiers:
                identifiers = [symbol["id"] for symbol in iter_symbols(self.reader, query=query, exact=True)]
        else:
            identifiers = [symbol["id"] for symbol in iter_symbols(self.reader, path=path, query=query, exact=True)]
        identifiers = sorted(set(identifiers))
        if not identifiers:
            raise ValueError("Graph target not found; use an exact path, symbol name, qualified name or stable identifier")
        if len(identifiers) > MAX_TARGETS_PER_QUERY:
            raise ValueError("Graph target is ambiguous; narrow it with --path or a stable identifier")
        return [self.node_summary(identifier) for identifier in identifiers]

    def _validate_edge(self, record: object, key: str, direction: str) -> dict:
        required = EDGE_STORED_FIELDS | EDGE_DERIVED_FIELDS
        if self.legacy_storage:
            if not isinstance(record, dict) or set(record) != required:
                raise ValueError("Invalid L5/3 edge schema")
        else:
            if direction == "incoming" and self.reference_storage:
                if not isinstance(record, str):
                    raise ValueError("Invalid compact L5/4 incoming edge reference")
                outgoing_key = record
                stored = self.reader._find(
                    self.descriptor["outgoing_index"], self.outgoing_kind, outgoing_key,
                )
                source_partition, identifier = _split_edge_key(outgoing_key)
            else:
                stored = record
                if direction == "incoming":
                    _target_partition, identifier = _split_edge_key(key)
                    source_partition = None
                else:
                    source_partition, identifier = _split_edge_key(key)
            if not isinstance(stored, dict) or set(stored) != EDGE_STORED_FIELDS:
                raise ValueError("Invalid compact L5/4 or L5/5 edge schema")
            record = dict(stored)
            record["id"] = identifier
            record["source_partition"] = source_partition
            source = self._node(record["source"])
            if source_partition is None:
                record["source_partition"] = source["partition"]
            elif source["partition"] != source_partition:
                raise ValueError("Compact L5 edge source partition mismatch")
            record["source_path"] = source["path"]
            record["path"] = source["path"]
            if record["target"] is None:
                record["target_partition"] = None
                record["target_path"] = None
            else:
                target = self._node(record["target"])
                record["target_partition"] = target["partition"]
                record["target_path"] = target["path"]
            if set(record) != required:
                raise ValueError("Invalid reconstructed compact L5 edge schema")
        if record["relation"] not in RELATION_TYPES or record["resolution"] not in RESOLUTION_STATES:
            raise ValueError("Invalid L5 edge relation")
        identity = {field: value for field, value in record.items()
                    if field not in {"source_partition", "source_path", "target_partition", "target_path"}}
        if legacy._edge_id(identity) != record["id"]:
            raise ValueError("L5 edge identity mismatch")
        if self.legacy_storage:
            source = self._node(record["source"])
            if source["partition"] != record["source_partition"] or source["path"] != record["source_path"]:
                raise ValueError("L5/3 edge source locator mismatch")
            if record["target"] is not None:
                target = self._node(record["target"])
                if target["partition"] != record["target_partition"] or target["path"] != record["target_path"]:
                    raise ValueError("L5/3 edge target locator mismatch")
        if record["path"] != record["source_path"]:
            raise ValueError("L5 edge evidence path mismatch")
        if record["target"] is None:
            if record["target_partition"] is not None or record["target_path"] is not None:
                raise ValueError("Unresolved L5 edge has a target locator")
        partition = record["source_partition"] if direction == "outgoing" else record["target_partition"]
        if partition is None or key != _edge_key(partition, record["id"]):
            raise ValueError("L5 edge direction key mismatch")
        return record

    def iter_partition_edges(self, partition: str, direction: str) -> Iterator[dict]:
        if direction not in ("outgoing", "incoming"):
            raise ValueError("Invalid graph direction")
        kind = self.outgoing_kind if direction == "outgoing" else self.incoming_kind
        ref = self.descriptor["outgoing_index" if direction == "outgoing" else "incoming_index"]
        first, last = _key_range(partition + KEY_SEPARATOR)
        for key, raw in self.reader._iter_range(ref, kind, first, last):
            record = self._validate_edge(raw, key, direction)
            self.scanned_edges += 1
            if self.scanned_edges > MAX_SCANNED_EDGES_PER_OPERATION:
                raise ValueError("Graph operation scanned-edge limit exceeded; narrow the query")
            yield record

    def incident(self, identifier: str, direction: str, relations: Iterable[str] = (),
                 resolutions: Iterable[str] = ()) -> Iterator[dict]:
        locator = self._node(identifier)
        selected_relations = set(relations)
        selected_resolutions = set(resolutions)
        if not selected_relations <= set(RELATION_TYPES) or not selected_resolutions <= set(RESOLUTION_STATES):
            raise ValueError("Invalid graph relation or resolution filter")
        for record in self.iter_partition_edges(locator["partition"], direction):
            endpoint = record["source"] if direction == "outgoing" else record["target"]
            if endpoint != identifier:
                continue
            if selected_relations and record["relation"] not in selected_relations:
                continue
            if selected_resolutions and record["resolution"] not in selected_resolutions:
                continue
            yield record

    def partitions(self, path: str | None = None) -> Iterator[dict]:
        ref = self.descriptor["partition_index"]
        if path is None:
            records = self.reader._iter_tree(ref, self.partition_kind)
        else:
            records = self.reader._iter_range(ref, self.partition_kind, path + RANGE_SEPARATOR, path + RANGE_SEPARATOR + MAX_KEY_SUFFIX)
        for key, record in records:
            if not isinstance(record, dict) or record.get("schema") != PARTITION_SCHEMA:
                raise ValueError("Invalid L5/3 partition record")
            if _partition_key(record["path"], record["byte_index"], record["symbol_slice"]) != key:
                raise ValueError("L5/3 partition key mismatch")
            if record.get("partition_id") != _partition_id(key):
                raise ValueError("L5/3 partition identity mismatch")
            yield record


def _request_id(operation: str, parameters: Mapping[str, object], reader) -> str:
    digest = hashlib.sha256(b"DUMP-COLD2-L5-NAVIGATION/3\x00")
    digest.update(_canonical({"operation": operation, "parameters": parameters, "root": reader.root}))
    return digest.hexdigest()


def _cursor_value(cursor, request_id: str) -> int:
    if cursor is None:
        return 0
    import re
    if not isinstance(cursor, str):
        raise ValueError("Invalid graph navigation cursor")
    match = re.fullmatch(r"v1:([0-9a-f]{64}):([0-9]+)", cursor)
    if match is None or match.group(1) != request_id:
        raise ValueError("Graph cursor does not match this operation and archive")
    return int(match.group(2))


def graph_navigation_cold2(stream, operation: str, query: str, *, path: str | None = None,
                           direction: str = "outbound", depth: int | None = None,
                           relations: Iterable[str] = (), resolutions: Iterable[str] = (),
                           limit: int = 100, offset: int = 0, cursor=None,
                           output_bytes: int | None = 1024 * 1024) -> dict:
    from .cold_codec_v2 import Reader
    if operation not in ("dependencies", "references", "impact", "graph"):
        raise ValueError("Unsupported L5 graph operation")
    if type(limit) is not int or not 1 <= limit <= 1000 or type(offset) is not int or offset < 0:
        raise ValueError("Invalid graph pagination")
    reader = Reader(stream)
    graph = GraphReader(reader)
    relation_tuple = tuple(relations)
    resolution_tuple = tuple(resolutions)
    parameters = {"query": query, "path": path, "direction": direction, "depth": depth,
                  "relations": relation_tuple, "resolutions": resolution_tuple}
    request_id = _request_id(operation, parameters, reader)
    start = _cursor_value(cursor, request_id) if cursor is not None else offset
    targets = graph.resolve_targets(query, path)
    direct = operation in ("dependencies", "references")
    if direct:
        if operation == "references":
            directions = ("incoming",)
        else:
            directions = ("outgoing" if direction == "outbound" else "incoming",)
        edges = []
        seen = set()
        for target in targets:
            for item_direction in directions:
                for edge in graph.incident(target["id"], item_direction, relation_tuple, resolution_tuple):
                    if edge["id"] not in seen:
                        seen.add(edge["id"])
                        edges.append(edge)
        nodes = targets
        frontier = []
    else:
        if type(depth) is not int or not 0 <= depth <= 4:
            raise ValueError("Graph depth must be between 0 and 4")
        if direction not in ("outbound", "inbound", "both"):
            raise ValueError("Invalid graph direction")
        directions = ("outgoing", "incoming") if direction == "both" else ("outgoing" if direction == "outbound" else "incoming",)
        queue = deque((target["id"], 0) for target in targets)
        visited = {target["id"] for target in targets}
        node_records = {target["id"]: target for target in targets}
        edge_records: dict[str, dict] = {}
        frontier: list[str] = []
        while queue:
            identifier, current_depth = queue.popleft()
            if current_depth >= depth:
                frontier.append(identifier)
                continue
            if len(visited) > MAX_EXPLORED_NODES_PER_OPERATION:
                raise ValueError("Graph explored-node budget exceeded; narrow the query")
            for item_direction in directions:
                for edge in graph.incident(identifier, item_direction, relation_tuple, resolution_tuple):
                    edge_records[edge["id"]] = edge
                    if len(edge_records) > MAX_EXPLORED_RELATIONS_PER_OPERATION:
                        raise ValueError("Graph explored-relation budget exceeded; narrow the query")
                    other = edge["target"] if item_direction == "outgoing" else edge["source"]
                    if other is not None and other not in visited:
                        visited.add(other)
                        node_records[other] = graph.node_summary(other)
                        queue.append((other, current_depth + 1))
        edges = list(edge_records.values())
        nodes = list(node_records.values())
        frontier = sorted(set(frontier))
    edges.sort(key=lambda edge: edge["id"])
    nodes.sort(key=lambda node: node["id"])
    selected = edges[start:start + limit]
    has_more = start + len(selected) < len(edges)
    end = start + len(selected)
    result = {
        "operation": operation, "query": query, "targets": targets,
        "direction": direction, "depth": depth, "nodes": nodes,
        "edges": [
            dict(edge, source_node=graph.node_summary(edge["source"]),
                 target_node=graph.node_summary(edge["target"]) if edge["target"] is not None else None)
            for edge in selected
        ],
        "frontier": [{"id": identifier, "node": graph.node_summary(identifier)} for identifier in frontier],
        "returned": len(selected), "total_enumerated": True, "total": len(edges),
        "offset": start, "next_offset": end if has_more else None,
        "next_cursor": f"v1:{request_id}:{end}" if has_more and output_bytes is not None else None,
        "has_more": has_more, "request_id": request_id,
        "scanned_edges": graph.scanned_edges,
        "completeness": "NOT_GUARANTEED", "truncated": False,
        "coverage": graph.descriptor["coverage"],
        "warning": "Static evidence only; absence of an edge does not prove absence of a dependency.",
        "payload_scope": "PAGINATED_GRAPH_METADATA_ONLY",
    }
    if output_bytes is not None:
        while len(_canonical(result)) > output_bytes and result["edges"]:
            result["edges"].pop()
            result["returned"] = len(result["edges"])
            end = start + result["returned"]
            result["next_offset"] = end
            result["next_cursor"] = f"v1:{request_id}:{end}"
            result["has_more"] = True
        if len(_canonical(result)) > output_bytes:
            raise ValueError("Graph output byte budget cannot contain the response envelope")
        result["output_bytes"] = len(_canonical(result))
        result["output_budget_bytes"] = output_bytes
    return result


def verify_graph(reader) -> dict:
    graph = GraphReader(reader)
    nodes = partitions = outgoing = incoming = 0
    for identifier, locator in graph.reader._iter_tree(graph.descriptor["node_index"], graph.node_kind):
        graph._node(identifier)
        nodes += 1
    for key, record in graph.reader._iter_tree(graph.descriptor["partition_index"], graph.partition_kind):
        if _partition_key(record["path"], record["byte_index"], record["symbol_slice"]) != key:
            raise ValueError("L5 partition verification failed")
        partitions += 1
    for direction, kind, field in (("outgoing", graph.outgoing_kind, "outgoing_index"),
                                   ("incoming", graph.incoming_kind, "incoming_index")):
        for key, raw in graph.reader._iter_tree(graph.descriptor[field], kind):
            graph._validate_edge(raw, key, direction)
            if direction == "outgoing":
                outgoing += 1
            else:
                incoming += 1
    coverage = graph.descriptor["coverage"]
    if (nodes, partitions, outgoing, incoming) != (
        coverage["nodes"], coverage["partitions"], coverage["relations"], coverage["incoming_projections"],
    ):
        raise ValueError("L5 graph coverage totals differ from verified trees")
    return {"schema": graph.descriptor["schema"], "nodes": nodes, "partitions": partitions,
            "relations": outgoing, "incoming_projections": incoming,
            "integrity": "VERIFIED", "completeness": "NOT_GUARANTEED"}
