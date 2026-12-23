"""Deterministic partitioned L5 graph construction and bounded navigation.

Legacy monolithic graphs and version 1 partitioned JSONL readers remain
supported. Version 2 stores nodes implicitly through the verified L4 index,
compact outgoing binary chunks, and self-contained compact incoming
projections. No edge is discarded to fit a partition or chunk. Operation
ceilings fail closed instead of returning a silently truncated graph.
"""
from __future__ import annotations

from collections import OrderedDict, deque
import hashlib
import json
from pathlib import Path
from typing import Callable, Iterable, Mapping

from . import cold_graph as legacy
from .cold_graph import (
    MAX_EXPLORED_NODES,
    MAX_TARGETS_PER_QUERY,
    RELATION_TYPES,
    RESOLUTION_STATES,
    _GraphBuilder,
    file_node_id,
)
from .cold_levels import GRAPH_PATH, GRAPH_PREFIX
from .cold_payloads import FilePayload, Payload
from .cold_structure import (
    SCHEMA as STRUCTURE_SCHEMA,
    select_symbols,
    source_inventory_digest,
    validate_association as validate_structure_association,
)

SCHEMA_V1 = "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/1"
SCHEMA = "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/2"
PARTITION_SCHEMA_V1 = "DUMP-COLD-L5-PARTITION/1"
PARTITION_SCHEMA = "DUMP-COLD-L5-PARTITION/2"
GRAPH_SCHEMAS = (SCHEMA_V1, SCHEMA)
PARTITIONED_DECODER_MIN = "0.3.0"
LEGACY_PARTITIONED_DECODER_MIN = "0.2.0"
PARTITIONER_VERSION = "1.0.0"
STORAGE_VERSION = "2.0.0"
NODE_NUMBERING = "SORTED_STABLE_NODE_ID_V1"
MAX_PARTITION_FILES = 64
MAX_PARTITION_SOURCE_BYTES = 4 * 1024 * 1024
MAX_PARTITION_NODES = 8192
MAX_PARTITIONS = 512
MAX_CHUNK_EDGES = 20_000
MAX_CHUNK_BYTES = 8 * 1024 * 1024
MAX_FILE_EDGES = 20_000
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_DESCRIPTOR_BYTES = 4 * 1024 * 1024
MAX_CACHE_ITEMS = 2
MAX_SCANNED_EDGES_PER_OPERATION = 2_000_000
MAX_DIRECT_RECORDS_PER_OPERATION = 100_000
MAX_EXPLORED_RELATIONS_PER_OPERATION = 20_000
MAX_LOCAL_RECORDS_PER_OPERATION = 100_000
REVERSE_BATCH_PARTITIONS = 64


class PartitionOperationLimit(ValueError):
    """A bounded construction or navigation operation cannot complete safely."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _edge_sort(edge: Mapping[str, object]) -> tuple:
    return (
        str(edge["path"]), int(edge["line"]), int(edge["column"]), str(edge["relation"]),
        str(edge["source"]), str(edge.get("target") or ""), str(edge["resolution"]), str(edge["id"]),
    )


def partition_entries(structure: Mapping[str, object]) -> list[list[dict]]:
    """Assign contiguous sorted paths using only verified L4 metadata."""
    groups: list[list[dict]] = []
    current: list[dict] = []
    current_bytes = 0
    current_nodes = 0
    for entry in sorted(structure["files"], key=lambda item: item["path"]):
        size = int(entry["size"])
        nodes = 1 + len(entry["symbols"])
        if (
            size > MAX_PARTITION_SOURCE_BYTES
            or nodes > MAX_PARTITION_NODES
        ):
            raise PartitionOperationLimit(
                f"Source file exceeds indivisible partition limits: {entry['path']}"
            )
        if current and (
            len(current) >= MAX_PARTITION_FILES
            or current_bytes + size > MAX_PARTITION_SOURCE_BYTES
            or current_nodes + nodes > MAX_PARTITION_NODES
        ):
            groups.append(current)
            current = []
            current_bytes = 0
            current_nodes = 0
        current.append(entry)
        current_bytes += size
        current_nodes += nodes
    if current:
        groups.append(current)
    if len(groups) > MAX_PARTITIONS:
        raise PartitionOperationLimit(
            f"Partition manifest operation requires {len(groups)} partitions; maximum is {MAX_PARTITIONS}"
        )
    return groups


def _partition_path(index: int, direction: str, chunk: int) -> str:
    return f"{GRAPH_PREFIX}partitions/{index:06d}/{direction}/{chunk:06d}.jsonl"


def _descriptor_path(index: int) -> str:
    return f"{GRAPH_PREFIX}partitions/{index:06d}/manifest.json"


class _ChunkWriter:
    def __init__(
        self,
        payloads: dict[str, object],
        work_dir: Path,
        partition: int,
        direction: str,
        *,
        track_counts: bool,
    ) -> None:
        self.payloads = payloads
        self.work_dir = work_dir
        self.partition = partition
        self.direction = direction
        self.track_counts = track_counts
        self.chunks: list[dict] = []
        self.buffer = bytearray()
        self.count = 0
        self.edges = 0
        self.bytes = 0
        self.relation_types = {relation: 0 for relation in RELATION_TYPES}
        self.resolutions = {resolution: 0 for resolution in RESOLUTION_STATES}

    def write(self, edge: Mapping[str, object]) -> None:
        line = _canonical(edge) + b"\n"
        if len(line) > MAX_CHUNK_BYTES:
            raise PartitionOperationLimit("A graph edge exceeds the chunk byte limit")
        if self.buffer and (
            self.count >= MAX_CHUNK_EDGES or len(self.buffer) + len(line) > MAX_CHUNK_BYTES
        ):
            self.flush()
        self.buffer.extend(line)
        self.count += 1
        self.edges += 1
        self.bytes += len(line)
        if self.track_counts:
            self.relation_types[str(edge["relation"])] += 1
            self.resolutions[str(edge["resolution"])] += 1

    def flush(self) -> None:
        if not self.buffer:
            return
        chunk_index = len(self.chunks)
        relative = _partition_path(self.partition, self.direction, chunk_index)
        target = self.work_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        data = bytes(self.buffer)
        target.write_bytes(data)
        self.payloads[relative] = FilePayload(target)
        self.chunks.append({
            "path": relative, "sha256": _sha(data), "bytes": len(data), "edges": self.count,
        })
        self.buffer.clear()
        self.count = 0

    def finish(self) -> None:
        self.flush()


class _PartitionGraphBuilder(_GraphBuilder):
    """Reuse legacy static analysis while flushing one source file at a time."""

    def __init__(
        self,
        files: Mapping[str, bytes],
        structure: dict,
        active_paths: list[str],
        node_partitions: Mapping[str, int],
        path_partitions: Mapping[str, int],
        partition: int,
        writer: _ChunkWriter,
        observer=None,
    ) -> None:
        super().__init__(files, structure)
        self.active_paths = active_paths
        self.node_partitions = node_partitions
        self.path_partitions = path_partitions
        self.partition = partition
        self.writer = writer
        self.observer = observer
        self.edges = []
        self.edge_ids = set()

    def add_edge(
        self,
        source: str,
        target: str | None,
        relation: str,
        path: str,
        line: int,
        column: int,
        detection: str,
        resolution: str,
        details: Mapping[str, object] | None = None,
    ) -> None:
        if relation not in RELATION_TYPES or resolution not in RESOLUTION_STATES:
            raise ValueError("Invalid L5 relationship metadata")
        if source not in self.nodes or (target is not None and target not in self.nodes):
            raise ValueError("L5 relationship endpoint is outside the graph")
        if self.path_partitions[path] != self.partition:
            raise ValueError("Outgoing edge belongs to another partition")
        record: dict = {
            "source": source,
            "target": target,
            "relation": relation,
            "path": path,
            "line": max(1, int(line)),
            "column": max(0, int(column)),
            "detection": detection,
            "resolution": resolution,
            "details": dict(details or {}),
        }
        record["id"] = legacy._edge_id(record)
        if record["id"] in self.edge_ids:
            return
        if len(self.edges) >= MAX_FILE_EDGES:
            raise PartitionOperationLimit(
                f"Source file requires more than {MAX_FILE_EDGES} edges in one operation: {path}"
            )
        record.update({
            "source_partition": self.node_partitions[source],
            "source_path": self.nodes[source]["path"],
            "target_partition": self.node_partitions[target] if target is not None else None,
            "target_path": self.nodes[target]["path"] if target is not None else None,
        })
        if record["source_partition"] != self.partition:
            raise ValueError("Outgoing edge source is outside its partition")
        self.edge_ids.add(record["id"])
        self.edges.append(record)
        self.edge_counts[path] += 1

    def finish_partition(self) -> list[dict]:
        coverage: list[dict] = []
        for file_index, path in enumerate(sorted(self.active_paths), 1):
            if self.observer is not None:
                self.observer.checkpoint()
                if file_index % 32 == 0:
                    self.observer.emit(
                        "PHASE_PROGRESS", "dependency_graph",
                        unit_name="files", current_item=path,
                    )
            entry = self.entries[path]
            if "edge_limit_exceeded" in entry["warnings"]:
                raise PartitionOperationLimit(f"Legacy truncated input cannot be partitioned: {path}")
            self.edges = []
            self.edge_ids = set()
            self.edge_counts[path] = 0
            if entry["language"] == "python" and entry["analyzer"] != "none":
                try:
                    text = self.files[path].decode("utf-8-sig", "strict")
                except UnicodeDecodeError:
                    self.warnings[path].add("non_utf8_source")
                else:
                    self.scan_python(path, text)
            else:
                self.scan_lexical_imports(path)
            if "edge_limit_exceeded" in self.warnings[path]:
                raise PartitionOperationLimit(f"Legacy truncated input cannot be partitioned: {path}")
            self.edges.sort(key=_edge_sort)
            for edge in self.edges:
                self.writer.write(edge)
            if entry["analyzer"] == "none":
                analysis = "NOT_AVAILABLE"
            elif entry["language"] == "python":
                analysis = "PYTHON_AST_CONSERVATIVE"
            else:
                analysis = "LEXICAL_IMPORTS_ONLY"
            warnings = sorted(self.warnings[path])
            coverage.append({
                "path": path,
                "node_id": self.file_nodes[path],
                "language": entry["language"],
                "analysis": analysis,
                "partial": bool(warnings),
                "warnings": warnings,
                "completeness": "NOT_GUARANTEED",
            })
        self.edges = []
        self.edge_ids = set()
        return coverage


def _read_payload_line(payload: Payload) -> Iterable[bytes]:
    with payload.open() as stream:
        for line in stream:
            if len(line) > MAX_CHUNK_BYTES:
                raise PartitionOperationLimit("Graph chunk line exceeds its bound")
            yield line


def build_partitioned_dependency_graph(
    files: Mapping[str, bytes],
    structure_raw: bytes,
    work_dir: Path,
    *,
    compact: bool = True,
    observer=None,
) -> tuple[dict[str, object], dict]:
    """Build every node and edge into deterministic bounded persistent shards."""
    schema = SCHEMA if compact else SCHEMA_V1
    partition_schema = PARTITION_SCHEMA if compact else PARTITION_SCHEMA_V1
    decoder_min = PARTITIONED_DECODER_MIN if compact else LEGACY_PARTITIONED_DECODER_MIN
    structure = json.loads(structure_raw)
    if structure.get("schema") != STRUCTURE_SCHEMA:
        raise ValueError("Partitioned graph construction requires the L4 structural index")
    inventory = {
        path: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        for path, data in files.items()
    }
    validate_structure_association(structure, inventory)
    groups = partition_entries(structure)
    path_partitions = {
        entry["path"]: index
        for index, group in enumerate(groups)
        for entry in group
    }
    entries_by_path = {entry["path"]: entry for entry in structure["files"]}
    node_partitions: dict[str, int] = {}
    node_paths: dict[str, str] = {}
    for path, index in path_partitions.items():
        file_identifier = file_node_id(path)
        node_partitions[file_identifier] = index
        node_paths[file_identifier] = path
        for symbol in entries_by_path[path]["symbols"]:
            node_partitions[symbol["id"]] = index
            node_paths[symbol["id"]] = path

    payloads: dict[str, object] = {}
    node_ids = sorted(node_partitions) if compact else []
    node_numbers = {identifier: index for index, identifier in enumerate(node_ids)}
    if compact:
        from .cold_compact import (
            CompactIncomingWriter,
            CompactOutgoingWriter,
            iter_outgoing_references,
            read_payload_bytes,
        )
    outgoing_writers = []
    incoming_writers = [None] * len(groups)
    coverage_by_partition: list[list[dict]] = []
    completed_files = 0
    for index, group in enumerate(groups):
        if observer is not None:
            observer.checkpoint()
        if compact:
            writer = CompactOutgoingWriter(
                payloads, work_dir, index, node_numbers, MAX_CHUNK_EDGES, MAX_CHUNK_BYTES,
            )
        else:
            writer = _ChunkWriter(payloads, work_dir, index, "outgoing", track_counts=True)
        outgoing_writers.append(writer)
        paths = [entry["path"] for entry in group]
        builder = _PartitionGraphBuilder(
            files, structure, paths, node_partitions, path_partitions, index, writer,
            observer=observer,
        )
        coverage_by_partition.append(builder.finish_partition())
        writer.finish()
        completed_files += len(group)
        if observer is not None:
            observer.progress(
                "dependency_graph", completed_files, len(files), "files", group[-1]["path"],
            )

    expected_incoming = [0] * len(groups)
    for batch_start in range(0, len(groups), REVERSE_BATCH_PARTITIONS):
        if observer is not None:
            observer.checkpoint()
        batch_end = min(len(groups), batch_start + REVERSE_BATCH_PARTITIONS)
        writers = {}
        for index in range(batch_start, batch_end):
            if compact:
                writer = CompactIncomingWriter(
                    payloads, work_dir, index, node_numbers, MAX_CHUNK_EDGES, MAX_CHUNK_BYTES,
                    node_paths, node_partitions,
                )
            else:
                writer = _ChunkWriter(payloads, work_dir, index, "incoming", track_counts=False)
            writers[index] = writer
            incoming_writers[index] = writer
        for source_partition, outgoing in enumerate(outgoing_writers):
            for source_chunk, chunk in enumerate(outgoing.chunks):
                if observer is not None:
                    observer.checkpoint()
                payload = payloads[chunk["path"]]
                assert isinstance(payload, Payload)
                if compact:
                    raw = read_payload_bytes(payload, MAX_CHUNK_BYTES)
                    if observer is not None:
                        observer.add_metric("graph_temp_bytes_read", len(raw))
                    references = iter_outgoing_references(raw, node_ids)
                    for reference_index, reference in enumerate(references, 1):
                        if observer is not None and reference_index % 4096 == 0:
                            observer.checkpoint()
                        target = reference["target"]
                        if target is None:
                            continue
                        target_partition = node_partitions[target]
                        if target_partition not in writers:
                            continue
                        expected_incoming[target_partition] += 1
                        writers[target_partition].write(reference)
                    continue
                for line in _read_payload_line(payload):
                    edge = json.loads(line)
                    target_partition = edge.get("target_partition")
                    if edge.get("target") is not None:
                        if type(target_partition) is not int or not 0 <= target_partition < len(groups):
                            raise ValueError("Outgoing edge has an invalid target partition")
                        if target_partition in writers:
                            expected_incoming[target_partition] += 1
                            writers[target_partition].write(edge)
                    elif target_partition is not None:
                        raise ValueError("Unresolved outgoing edge has a target partition")
        for writer in writers.values():
            writer.finish()
    for index, writer in enumerate(incoming_writers):
        assert writer is not None
        if writer.edges != expected_incoming[index]:
            raise ValueError("Incoming and outgoing partitioned edge totals differ")

    structure_sha = _sha(structure_raw)
    inventory_sha = source_inventory_digest(inventory)
    partition_records: list[dict] = []
    relation_types = {relation: 0 for relation in RELATION_TYPES}
    resolutions = {resolution: 0 for resolution in RESOLUTION_STATES}
    for index, group in enumerate(groups):
        outgoing = outgoing_writers[index]
        incoming = incoming_writers[index]
        assert incoming is not None
        for relation in RELATION_TYPES:
            relation_types[relation] += outgoing.relation_types[relation]
        for resolution in RESOLUTION_STATES:
            resolutions[resolution] += outgoing.resolutions[resolution]
        coverage = coverage_by_partition[index]
        descriptor = {
            "schema": partition_schema,
            "partitioner_version": PARTITIONER_VERSION,
            "partition": index,
            "structure_sha256": structure_sha,
            "source_inventory_sha256": inventory_sha,
            "first_path": group[0]["path"],
            "last_path": group[-1]["path"],
            "file_count": len(group),
            "node_count": sum(1 + len(entry["symbols"]) for entry in group),
            "files": coverage,
            "outgoing": {
                "chunks": outgoing.chunks, "edges": outgoing.edges, "bytes": outgoing.bytes,
            },
            "incoming": {
                "chunks": incoming.chunks, "edges": incoming.edges, "bytes": incoming.bytes,
            },
            "relation_types": outgoing.relation_types,
            "resolutions": outgoing.resolutions,
            "partial": any(item["partial"] for item in coverage),
            "truncated": False,
            "completeness": "NOT_GUARANTEED",
            "dynamic_coverage": "DETECTED_EVIDENCE_ONLY_NOT_EXHAUSTIVE",
        }
        if compact:
            descriptor.update({
                "storage_version": STORAGE_VERSION,
                "node_numbering": NODE_NUMBERING,
            })
        raw = _canonical(descriptor) + b"\n"
        if len(raw) > MAX_DESCRIPTOR_BYTES:
            raise PartitionOperationLimit(f"Partition descriptor exceeds {MAX_DESCRIPTOR_BYTES} bytes")
        path = _descriptor_path(index)
        payloads[path] = raw
        partition_records.append({
            "partition": index,
            "first_path": group[0]["path"],
            "last_path": group[-1]["path"],
            "file_count": len(group),
            "node_count": descriptor["node_count"],
            "descriptor_path": path,
            "descriptor_sha256": _sha(raw),
            "descriptor_bytes": len(raw),
            "outgoing_edges": outgoing.edges,
            "incoming_edges": incoming.edges,
            "partial": descriptor["partial"],
        })

    manifest = {
        "schema": schema,
        "level": "L5",
        "partitioned": True,
        "partitioner_version": PARTITIONER_VERSION,
        "decoder_min": decoder_min,
        "structure_schema": STRUCTURE_SCHEMA,
        "structure_sha256": structure_sha,
        "source_inventory_sha256": inventory_sha,
        "source_files": len(structure["files"]),
        "completeness": "NOT_GUARANTEED",
        "partial": any(record["partial"] for record in partition_records),
        "truncated": False,
        "warning": "Static evidence only; absence of an edge does not prove absence of a dependency.",
        "dynamic_coverage": "DETECTED_EVIDENCE_ONLY_NOT_EXHAUSTIVE",
        "partitioning": {
            "algorithm": "CONTIGUOUS_SORTED_PATH_GREEDY_V1",
            "max_files": MAX_PARTITION_FILES,
            "max_source_bytes": MAX_PARTITION_SOURCE_BYTES,
            "max_nodes": MAX_PARTITION_NODES,
            "max_partitions": MAX_PARTITIONS,
        },
        "limits": {
            "chunk_edges": MAX_CHUNK_EDGES,
            "chunk_bytes": MAX_CHUNK_BYTES,
            "file_edges_per_operation": MAX_FILE_EDGES,
            "manifest_bytes": MAX_MANIFEST_BYTES,
            "descriptor_bytes": MAX_DESCRIPTOR_BYTES,
            "cache_items": MAX_CACHE_ITEMS,
            "scanned_edges_per_operation": MAX_SCANNED_EDGES_PER_OPERATION,
            "direct_records_per_operation": MAX_DIRECT_RECORDS_PER_OPERATION,
            "explored_nodes_per_operation": MAX_EXPLORED_NODES,
            "explored_relations_per_operation": MAX_EXPLORED_RELATIONS_PER_OPERATION,
            "local_records_per_operation": MAX_LOCAL_RECORDS_PER_OPERATION,
            "overall_graph_limit": "NONE_BEYOND_COLD_CONTAINER_AND_OPERATION_LIMITS",
        },
        "coverage": {
            "source_files": len(structure["files"]),
            "nodes": sum(record["node_count"] for record in partition_records),
            "relations": sum(record["outgoing_edges"] for record in partition_records),
            "partial_files": sum(sum(item["partial"] for item in coverage) for coverage in coverage_by_partition),
            "relation_types": relation_types,
            "resolutions": resolutions,
            "partitions": len(groups),
            "outgoing_chunks": sum(len(writer.chunks) for writer in outgoing_writers),
            "incoming_chunks": sum(len(writer.chunks) for writer in incoming_writers if writer is not None),
        },
        "partitions": partition_records,
    }
    if compact:
        manifest.update({
            "storage_version": STORAGE_VERSION,
            "node_numbering": NODE_NUMBERING,
        })
    raw_manifest = _canonical(manifest) + b"\n"
    if len(raw_manifest) > MAX_MANIFEST_BYTES:
        raise PartitionOperationLimit(f"Partition manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    payloads[GRAPH_PATH] = raw_manifest
    if observer is not None:
        coverage = manifest["coverage"]
        observer.set_metric("graph_node_count", coverage["nodes"])
        observer.set_metric("graph_relation_count", coverage["relations"])
        observer.set_metric("graph_partition_count", coverage["partitions"])
        observer.set_metric("graph_outgoing_chunk_count", coverage["outgoing_chunks"])
        observer.set_metric("graph_incoming_chunk_count", coverage["incoming_chunks"])
        observer.set_metric("graph_chunk_count", coverage["outgoing_chunks"] + coverage["incoming_chunks"])
        observer.set_metric("graph_chunk_bytes", sum(
            int(value.size) for value in payloads.values() if isinstance(value, Payload)
        ))
        observer.set_metric("graph_temp_bytes_written", sum(
            int(value.size) for value in payloads.values() if isinstance(value, Payload)
        ))
        observer.checkpoint()
    return payloads, manifest


def build_dependency_graph_archive(
    files: Mapping[str, bytes],
    structure_raw: bytes,
    work_dir: Path,
    *,
    observer=None,
) -> tuple[dict[str, object], str, dict]:
    """Build compact partitioned storage for every L5/L6 archive."""
    payloads, manifest = build_partitioned_dependency_graph(
        files, structure_raw, work_dir, observer=observer,
    )
    return payloads, PARTITIONED_DECODER_MIN, {
        "mode": "PARTITIONED",
        "coverage": manifest["coverage"],
    }


class PartitionedGraph(dict):
    """Verified lazy view over a partitioned graph manifest."""

    is_partitioned = True

    def __init__(
        self,
        manifest_raw: bytes,
        structure_raw: bytes,
        structure: dict,
        inventory: Mapping[str, Mapping[str, object]],
        extract: Callable[[str], tuple[bytes, dict]],
    ) -> None:
        if len(manifest_raw) > MAX_MANIFEST_BYTES:
            raise ValueError("Partition manifest exceeds its operation bound")
        manifest = json.loads(manifest_raw)
        if (
            not isinstance(manifest, dict) or manifest.get("schema") not in GRAPH_SCHEMAS
            or manifest.get("partitioned") is not True
        ):
            raise ValueError("Invalid partitioned L5 graph manifest")
        self.storage_version = 2 if manifest["schema"] == SCHEMA else 1
        self.partition_schema = PARTITION_SCHEMA if self.storage_version == 2 else PARTITION_SCHEMA_V1
        self.partitioned_decoder_min = (
            PARTITIONED_DECODER_MIN if self.storage_version == 2 else LEGACY_PARTITIONED_DECODER_MIN
        )
        if (
            manifest.get("level") != "L5"
            or manifest.get("partitioner_version") != PARTITIONER_VERSION
            or manifest.get("decoder_min") != self.partitioned_decoder_min
            or manifest.get("structure_schema") != STRUCTURE_SCHEMA
            or manifest.get("truncated") is not False
            or manifest.get("completeness") != "NOT_GUARANTEED"
        ):
            raise ValueError("Unsupported partitioned L5 graph metadata")
        if self.storage_version == 2 and (
            manifest.get("storage_version") != STORAGE_VERSION
            or manifest.get("node_numbering") != NODE_NUMBERING
        ):
            raise ValueError("Unsupported compact L5 graph metadata")
        super().__init__(manifest)
        self.manifest_raw = manifest_raw
        self.structure_raw = structure_raw
        self.structure = structure
        self.extract = extract
        self.entries = {entry["path"]: entry for entry in structure["files"]}
        self.symbols = {
            symbol["id"]: symbol
            for entry in structure["files"] for symbol in entry["symbols"]
        }
        self.file_nodes = {path: file_node_id(path) for path in self.entries}
        self.node_paths = {identifier: path for path, identifier in self.file_nodes.items()}
        for identifier, symbol in self.symbols.items():
            self.node_paths[identifier] = symbol["path"]
        validate_structure_association(structure, inventory)
        if manifest.get("structure_sha256") != _sha(structure_raw):
            raise ValueError("Partitioned graph does not match the archived L4 index")
        if manifest.get("source_inventory_sha256") != source_inventory_digest(inventory):
            raise ValueError("Partitioned graph does not match the archive source inventory")
        groups = partition_entries(structure)
        records = manifest.get("partitions")
        if not isinstance(records, list) or len(records) != len(groups):
            raise ValueError("Partition manifest does not match deterministic L4 assignment")
        self.groups = groups
        self.path_partitions: dict[str, int] = {}
        self.node_partitions: dict[str, int] = {}
        for index, (group, record) in enumerate(zip(groups, records)):
            if (
                record.get("partition") != index
                or record.get("first_path") != group[0]["path"]
                or record.get("last_path") != group[-1]["path"]
                or record.get("file_count") != len(group)
                or record.get("node_count") != sum(1 + len(entry["symbols"]) for entry in group)
            ):
                raise ValueError("Partition descriptor metadata is inconsistent")
            for entry in group:
                path = entry["path"]
                self.path_partitions[path] = index
                self.node_partitions[self.file_nodes[path]] = index
                for symbol in entry["symbols"]:
                    self.node_partitions[symbol["id"]] = index
        self._descriptors: OrderedDict[int, dict] = OrderedDict()
        self._adjacency: OrderedDict[tuple, dict[str, list[dict]]] = OrderedDict()
        self.scanned_edges = 0
        self.graph_chunks_read = 0
        self.graph_bytes_read = 0

    def _cached(self, cache: OrderedDict, key, loader: Callable[[], object]) -> object:
        if key in cache:
            value = cache.pop(key)
            cache[key] = value
            return value
        value = loader()
        cache[key] = value
        if len(cache) > MAX_CACHE_ITEMS:
            cache.popitem(last=False)
        return value

    def chunk_path(self, index: int, direction: str, chunk_index: int) -> str:
        return _partition_path(index, direction, chunk_index)

    def descriptor(self, index: int) -> dict:
        def load() -> dict:
            record = self["partitions"][index]
            if record.get("descriptor_path") != _descriptor_path(index):
                raise ValueError("Partition descriptor path is not canonical")
            raw, _report = self.extract(str(record["descriptor_path"]))
            if (
                len(raw) > MAX_DESCRIPTOR_BYTES
                or len(raw) != record.get("descriptor_bytes")
                or _sha(raw) != record.get("descriptor_sha256")
            ):
                raise ValueError("Partition descriptor digest or size mismatch")
            descriptor = json.loads(raw)
            group = self.groups[index]
            if (
                descriptor.get("schema") != self.partition_schema
                or descriptor.get("partitioner_version") != PARTITIONER_VERSION
                or descriptor.get("partition") != index
                or descriptor.get("structure_sha256") != self.get("structure_sha256")
                or descriptor.get("source_inventory_sha256") != self.get("source_inventory_sha256")
                or descriptor.get("first_path") != group[0]["path"]
                or descriptor.get("last_path") != group[-1]["path"]
                or descriptor.get("file_count") != len(group)
                or descriptor.get("node_count") != sum(1 + len(entry["symbols"]) for entry in group)
                or descriptor.get("truncated") is not False
                or descriptor.get("completeness") != "NOT_GUARANTEED"
            ):
                raise ValueError("Invalid partition descriptor association")
            if self.storage_version == 2 and (
                descriptor.get("storage_version") != STORAGE_VERSION
                or descriptor.get("node_numbering") != NODE_NUMBERING
            ):
                raise ValueError("Invalid compact partition descriptor association")
            files = descriptor.get("files")
            if not isinstance(files, list) or [item.get("path") for item in files] != sorted(
                entry["path"] for entry in group
            ):
                raise ValueError("Partition descriptor file coverage mismatch")
            for direction in ("outgoing", "incoming"):
                group_record = descriptor.get(direction)
                chunks = group_record.get("chunks") if isinstance(group_record, dict) else None
                if not isinstance(chunks, list):
                    raise ValueError("Invalid partition chunk inventory")
                total_edges = 0
                total_bytes = 0
                for chunk_index, chunk in enumerate(chunks):
                    if (
                        chunk.get("path") != self.chunk_path(index, direction, chunk_index)
                        or type(chunk.get("edges")) is not int or chunk["edges"] < 0
                        or chunk["edges"] > MAX_CHUNK_EDGES
                        or type(chunk.get("bytes")) is not int or chunk["bytes"] < 0
                        or chunk["bytes"] > MAX_CHUNK_BYTES
                        or not isinstance(chunk.get("sha256"), str)
                    ):
                        raise ValueError("Invalid partition chunk descriptor")
                    total_edges += chunk["edges"]
                    total_bytes += chunk["bytes"]
                if group_record.get("edges") != total_edges or group_record.get("bytes") != total_bytes:
                    raise ValueError("Partition chunk totals do not match their descriptor")
                record_key = "outgoing_edges" if direction == "outgoing" else "incoming_edges"
                if record.get(record_key) != total_edges:
                    raise ValueError("Partition manifest and descriptor edge totals differ")
            return descriptor
        value = self._cached(self._descriptors, index, load)
        assert isinstance(value, dict)
        return value

    def _read_chunk(self, index: int, direction: str, chunk_index: int) -> list[dict]:
        descriptor = self.descriptor(index)
        group = descriptor[direction]
        chunks = group["chunks"]
        record = chunks[chunk_index]
        raw, _report = self.extract(str(record["path"]))
        if (
            len(raw) > MAX_CHUNK_BYTES
            or len(raw) != record.get("bytes")
            or _sha(raw) != record.get("sha256")
        ):
            raise ValueError("Graph chunk digest or size mismatch")
        self.graph_chunks_read += 1
        self.graph_bytes_read += len(raw)
        edges: list[dict] = []
        seen: set[str] = set()
        for line in raw.splitlines(keepends=True):
            if not line.endswith(b"\n"):
                raise ValueError("Graph chunk has an unterminated record")
            edge = json.loads(line)
            identifier = edge.get("id")
            if not isinstance(identifier, str) or identifier in seen:
                raise ValueError("Graph chunk contains a duplicate or invalid edge identifier")
            seen.add(identifier)
            self._validate_edge(edge, index, direction)
            edges.append(edge)
        if len(edges) > MAX_CHUNK_EDGES or len(edges) != record.get("edges"):
            raise ValueError("Graph chunk edge count mismatch")
        if b"".join(_canonical(edge) + b"\n" for edge in edges) != raw:
            raise ValueError("Graph chunk is not canonical JSONL")
        self.scanned_edges += len(edges)
        if self.scanned_edges > MAX_SCANNED_EDGES_PER_OPERATION:
            raise PartitionOperationLimit("Graph operation scanned-edge limit exceeded; narrow the query")
        return edges

    def _validate_edge(self, edge: dict, index: int, direction: str) -> None:
        required = {
            "id", "source", "target", "relation", "path", "line", "column",
            "detection", "resolution", "details", "source_partition", "source_path",
            "target_partition", "target_path",
        }
        if set(edge) != required or edge["relation"] not in RELATION_TYPES or edge["resolution"] not in RESOLUTION_STATES:
            raise ValueError("Invalid partitioned edge schema")
        identity_record = {
            key: value for key, value in edge.items()
            if key not in {"source_partition", "source_path", "target_partition", "target_path"}
        }
        if legacy._edge_id(identity_record) != edge["id"]:
            raise ValueError("Partitioned edge identity mismatch")
        if (
            edge["path"] not in self.entries
            or type(edge["line"]) is not int or edge["line"] < 1
            or type(edge["column"]) is not int or edge["column"] < 0
            or not isinstance(edge["detection"], str) or not edge["detection"]
            or not isinstance(edge["details"], dict)
        ):
            raise ValueError("Invalid partitioned edge evidence")
        source = edge["source"]
        target = edge["target"]
        if source not in self.node_partitions or (target is not None and target not in self.node_partitions):
            raise ValueError("Partitioned edge endpoint is outside the L4 inventory")
        if edge["source_partition"] != self.node_partitions[source] or edge["source_path"] != self.node_paths[source]:
            raise ValueError("Partitioned edge source reference mismatch")
        if edge["path"] != edge["source_path"]:
            raise ValueError("Partitioned edge evidence path differs from its source")
        if target is None:
            if edge["target_partition"] is not None or edge["target_path"] is not None:
                raise ValueError("Unresolved edge has a target partition")
        elif (
            edge["target_partition"] != self.node_partitions[target]
            or edge["target_path"] != self.node_paths[target]
        ):
            raise ValueError("Partitioned edge target reference mismatch")
        if direction == "outgoing" and edge["source_partition"] != index:
            raise ValueError("Outgoing shard contains an edge from another partition")
        if direction == "incoming" and (target is None or edge["target_partition"] != index):
            raise ValueError("Incoming shard contains an edge for another partition")

    def iter_edges(self, index: int, direction: str) -> Iterable[dict]:
        descriptor = self.descriptor(index)
        for chunk_index in range(len(descriptor[direction]["chunks"])):
            yield from self._read_chunk(index, direction, chunk_index)

    def adjacency(self, index: int, direction: str, chunk_index: int) -> dict[str, list[dict]]:
        key = (index, direction, chunk_index)
        def load() -> dict[str, list[dict]]:
            result: dict[str, list[dict]] = {}
            for edge in self._read_chunk(index, direction, chunk_index):
                endpoint = edge["source"] if direction == "outgoing" else edge["target"]
                result.setdefault(endpoint, []).append(edge)
            for group in result.values():
                group.sort(key=lambda edge: edge["id"])
            return result
        value = self._cached(self._adjacency, key, load)
        assert isinstance(value, dict)
        return value

    def incident(self, identifier: str, direction: str) -> list[dict]:
        index = self.node_partitions[identifier]
        descriptor = self.descriptor(index)
        found: dict[str, dict] = {}
        for chunk_index in range(len(descriptor[direction]["chunks"])):
            for edge in self.adjacency(index, direction, chunk_index).get(identifier, []):
                found[edge["id"]] = edge
        return [found[key] for key in sorted(found)]

    def incident_many(
        self,
        identifiers: Iterable[str],
        direction: str,
        relations: set[str],
        resolutions: set[str],
        *,
        unresolved_only: bool = False,
        record_limit: int,
    ) -> dict[str, list[dict]]:
        """Read each relevant shard once for a batch of endpoint identifiers."""
        if direction not in {"outgoing", "incoming"}:
            raise ValueError("Invalid partitioned incident direction")
        groups: dict[int, set[str]] = {}
        for identifier in identifiers:
            if identifier not in self.node_partitions:
                raise ValueError("Graph endpoint is outside the L4 inventory")
            groups.setdefault(self.node_partitions[identifier], set()).add(identifier)
        endpoint = "source" if direction == "outgoing" else "target"
        found: dict[str, list[dict]] = {identifier: [] for group in groups.values() for identifier in group}
        seen: set[tuple[str, str]] = set()
        records = 0
        for partition in sorted(groups):
            identifiers_in_partition = groups[partition]
            descriptor = self.descriptor(partition)
            for chunk_index in range(len(descriptor[direction]["chunks"])):
                for edge in self._read_chunk(partition, direction, chunk_index):
                    identifier = edge[endpoint]
                    if identifier not in identifiers_in_partition or not _selected(edge, relations, resolutions):
                        continue
                    if unresolved_only and edge["resolution"] != "unresolved":
                        continue
                    key = (identifier, edge["id"])
                    if key in seen:
                        raise ValueError("Duplicate edge across graph shards")
                    seen.add(key)
                    found[identifier].append(edge)
                    records += 1
                    if records > record_limit:
                        raise PartitionOperationLimit(
                            "Graph operation record limit exceeded; narrow the query or filters"
                        )
        for group in found.values():
            group.sort(key=lambda edge: edge["id"])
        return found

    def node_summary(self, identifier: str) -> dict:
        path = self.node_paths[identifier]
        if identifier == self.file_nodes[path]:
            entry = self.entries[path]
            if entry["analyzer"] == "none":
                analysis = "NOT_AVAILABLE"
            elif entry["language"] == "python":
                analysis = "PYTHON_AST_CONSERVATIVE"
            else:
                analysis = "LEXICAL_IMPORTS_ONLY"
            return {
                "id": identifier, "type": "file", "path": path,
                "language": entry["language"], "analysis": analysis,
            }
        symbol = self.symbols[identifier]
        return {
            "id": identifier, "type": "symbol", "path": path,
            "kind": symbol["kind"], "name": symbol["name"],
            "qualified_name": symbol["qualified_name"],
            "line_start": symbol["line_start"], "line_end": symbol["line_end"],
            "recognition": symbol["recognition"], "evidence": symbol["evidence"],
        }

    def present_edge(self, edge: Mapping[str, object]) -> dict:
        record = dict(edge)
        record["source_node"] = self.node_summary(str(edge["source"]))
        record["target_node"] = self.node_summary(str(edge["target"])) if edge["target"] is not None else None
        return record

    def resolve_targets(self, query: str, path: str | None = None) -> list[dict]:
        if not isinstance(query, str) or not query or "\n" in query or "\r" in query or len(query) > 4096:
            raise ValueError("Graph target must be a nonempty single-line string of at most 4096 characters")
        if path is None:
            if query in self.entries:
                identifiers = [self.file_nodes[query]]
            elif query in self.node_paths:
                identifiers = [query]
            else:
                identifiers = [symbol["id"] for symbol in select_symbols(self.structure, query, exact=True)]
        else:
            identifiers = [symbol["id"] for symbol in select_symbols(self.structure, query, path=path, exact=True)]
        identifiers = sorted(set(identifiers))
        if not identifiers:
            raise ValueError("Graph target not found; use an exact path, symbol name, qualified name or stable identifier")
        if len(identifiers) > MAX_TARGETS_PER_QUERY:
            raise ValueError("Graph target is ambiguous; narrow it with --path or a stable identifier")
        return [self.node_summary(identifier) for identifier in identifiers]

    def expanded_endpoint_ids(self, targets: list[dict]) -> set[str]:
        identifiers = {str(target["id"]) for target in targets}
        for target in targets:
            if target["type"] != "file":
                continue
            path = str(target["path"])
            identifiers.update(symbol["id"] for symbol in self.entries[path]["symbols"])
        return identifiers


def _filters(graph: PartitionedGraph, relations: Iterable[str], resolutions: Iterable[str], direction: str) -> tuple[set[str], set[str]]:
    return legacy._validate_filters(graph, relations, resolutions, direction)


def _selected(edge: Mapping[str, object], relations: set[str], resolutions: set[str]) -> bool:
    return (not relations or edge["relation"] in relations) and (
        not resolutions or edge["resolution"] in resolutions
    )


def direct_query(
    graph: PartitionedGraph,
    structure: dict,
    query: str,
    *,
    path: str | None = None,
    direction: str = "outbound",
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
) -> dict:
    if direction not in {"outbound", "inbound"}:
        raise ValueError("Direct graph queries require outbound or inbound direction")
    graph.scanned_edges = 0
    relation_set, resolution_set = _filters(graph, relations, resolutions, direction)
    targets = graph.resolve_targets(query, path)
    identifiers = graph.expanded_endpoint_ids(targets)
    if direction == "outbound":
        outgoing = graph.incident_many(
            identifiers, "outgoing", relation_set, resolution_set,
            record_limit=MAX_DIRECT_RECORDS_PER_OPERATION,
        )
        matches = [edge for identifier in sorted(outgoing) for edge in outgoing[identifier]]
        local: list[dict] = []
    else:
        incoming = graph.incident_many(
            identifiers, "incoming", relation_set, resolution_set,
            record_limit=MAX_DIRECT_RECORDS_PER_OPERATION,
        )
        outgoing = graph.incident_many(
            identifiers, "outgoing", relation_set, resolution_set,
            unresolved_only=True, record_limit=MAX_LOCAL_RECORDS_PER_OPERATION,
        )
        matches = [edge for identifier in sorted(incoming) for edge in incoming[identifier]]
        local = [edge for identifier in sorted(outgoing) for edge in outgoing[identifier]]
    matches.sort(key=_edge_sort)
    local.sort(key=_edge_sort)
    relations_out = [graph.present_edge(edge) for edge in matches]
    unresolved_out = [graph.present_edge(edge) for edge in local]
    stats = legacy._stats(relations_out, unresolved_out)
    stats["endpoint_node_total"] = len(identifiers)
    stats["expansion"] = "DIRECT_ONLY"
    stats["scanned_edge_total"] = graph.scanned_edges
    stats["storage"] = "PARTITIONED"
    return {"targets": targets, "relations": relations_out, "unresolved": unresolved_out, "stats": stats}


def explore_query(
    graph: PartitionedGraph,
    structure: dict,
    query: str,
    *,
    path: str | None = None,
    direction: str = "inbound",
    depth: int = 1,
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
) -> dict:
    graph.scanned_edges = 0
    relation_set, resolution_set = _filters(graph, relations, resolutions, direction)
    if type(depth) is not int or not 0 <= depth <= legacy.MAX_EXPLORATION_DEPTH:
        raise ValueError(f"Graph depth must be an integer in 0..{legacy.MAX_EXPLORATION_DEPTH}")
    targets = graph.resolve_targets(query, path)
    roots = graph.expanded_endpoint_ids(targets)
    if len(roots) > MAX_EXPLORED_NODES:
        raise PartitionOperationLimit("Graph exploration root node limit exceeded; narrow the target")

    depths = {identifier: 0 for identifier in roots}
    current = sorted(roots)
    current_depth = 0
    selected: dict[str, tuple[dict, int]] = {}
    cycle_edges: set[str] = set()
    local_candidates: dict[str, tuple[dict, int]] = {}
    frontier_incidents: dict[str, list[tuple[dict, str | None]]] = {}
    incident_record_limit = MAX_EXPLORED_RELATIONS_PER_OPERATION + MAX_LOCAL_RECORDS_PER_OPERATION

    while current:
        outgoing = graph.incident_many(
            current, "outgoing", relation_set, resolution_set,
            unresolved_only=direction == "inbound", record_limit=incident_record_limit,
        )
        incoming: dict[str, list[dict]] = {}
        if direction in {"inbound", "both"}:
            incoming = graph.incident_many(
                current, "incoming", relation_set, resolution_set,
                record_limit=incident_record_limit,
            )

        incidence: dict[str, list[tuple[dict, str | None]]] = {}
        for identifier in current:
            found: dict[str, tuple[dict, str | None]] = {}
            if direction in {"outbound", "both"}:
                for edge in outgoing.get(identifier, []):
                    found[edge["id"]] = (edge, edge["target"])
            if direction in {"inbound", "both"}:
                for edge in incoming.get(identifier, []):
                    found[edge["id"]] = (edge, edge["source"])
            incidence[identifier] = [found[key] for key in sorted(found)]
            for edge in outgoing.get(identifier, []):
                if edge["resolution"] == "unresolved":
                    if (
                        edge["id"] not in local_candidates
                        and len(local_candidates) >= MAX_LOCAL_RECORDS_PER_OPERATION
                    ):
                        raise PartitionOperationLimit(
                            "Local unresolved evidence limit exceeded; narrow filters"
                        )
                    local_candidates.setdefault(edge["id"], (edge, current_depth))

        if current_depth >= depth:
            frontier_incidents = incidence
            break

        following_queue: list[str] = []
        for identifier in current:
            for edge, following in incidence[identifier]:
                if edge["id"] not in selected:
                    if len(selected) >= MAX_EXPLORED_RELATIONS_PER_OPERATION:
                        raise PartitionOperationLimit(
                            "Graph exploration relation limit exceeded; narrow filters or depth"
                        )
                    selected[edge["id"]] = (edge, current_depth + 1)
                if following is None:
                    continue
                if following in depths:
                    cycle_edges.add(edge["id"])
                    continue
                if len(depths) >= MAX_EXPLORED_NODES:
                    raise PartitionOperationLimit(
                        "Graph exploration node limit exceeded; narrow the target, filters or depth"
                    )
                depths[following] = current_depth + 1
                following_queue.append(following)
        current = following_queue
        current_depth += 1

    visited = set(depths)
    relation_records = sorted(
        selected.values(),
        key=lambda item: (item[1], item[0]["path"], item[0]["line"], item[0]["id"]),
    )
    relations_out: list[dict] = []
    returned_ids = set(selected)
    for edge, edge_depth in relation_records:
        record = graph.present_edge(edge)
        record["traversal_depth"] = edge_depth
        record["evidence_only"] = False
        relations_out.append(record)

    local: list[dict] = []
    for edge, edge_depth in sorted(
        local_candidates.values(),
        key=lambda item: (item[1], item[0]["path"], item[0]["line"], item[0]["id"]),
    ):
        if edge["id"] in returned_ids:
            continue
        record = graph.present_edge(edge)
        record["traversal_depth"] = edge_depth
        record["evidence_only"] = True
        local.append(record)
        returned_ids.add(edge["id"])
        if len(local) > MAX_LOCAL_RECORDS_PER_OPERATION:
            raise PartitionOperationLimit("Local unresolved evidence limit exceeded; narrow filters")

    pending: set[str] = set()
    frontier_ids = {identifier for identifier, value in depths.items() if value == depth}
    for identifier in frontier_ids:
        for edge, _following in frontier_incidents.get(identifier, []):
            if edge["id"] not in returned_ids:
                pending.add(edge["id"])
    nodes_out = []
    for identifier in sorted(visited, key=lambda item: (depths[item], item)):
        record = graph.node_summary(identifier)
        record["depth"] = depths[identifier]
        record["root"] = identifier in roots
        nodes_out.append(record)
    frontier_out = []
    for identifier in sorted(frontier_ids):
        if any(edge["id"] in pending for edge, _following in frontier_incidents.get(identifier, [])):
            frontier_out.append(graph.node_summary(identifier))
    stats = legacy._stats(relations_out, local)
    stats.update({
        "visited_node_total": len(nodes_out),
        "root_node_total": len(roots),
        "frontier_total": len(frontier_out),
        "unexplored_relation_total": len(pending),
        "depth_limited": bool(pending),
        "cycle_relation_total": len(cycle_edges),
        "max_depth": depth,
        "direction": direction,
        "continuation": "USE_FRONTIER_STABLE_IDENTIFIERS_IN_A_SUBSEQUENT_QUERY" if pending else "NO_DEPTH_LIMITED_FRONTIER",
        "scanned_edge_total": graph.scanned_edges,
        "storage": "PARTITIONED",
    })
    return {
        "targets": targets, "nodes": nodes_out, "relations": relations_out,
        "unresolved": local, "frontier": frontier_out, "stats": stats,
    }
