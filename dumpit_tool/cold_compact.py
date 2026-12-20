"""Compact binary storage for partitioned L5 graphs, storage version 2.

Version 1 JSONL readers remain available. Version 2 stores compact outgoing
chunks and compact self-contained incoming projections, avoiding both verbose
JSON duplication and outgoing chunk expansion during inverse navigation.
Stable node identifiers are numbered from the sorted L4 inventory; paths,
partitions and edge identifiers are reconstructed and verified from that
inventory. No relationship is filtered or merged.
"""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import math
from pathlib import Path
import struct
from typing import Callable, Iterable, Mapping, Iterator

from . import cold_graph as legacy
from . import cold_partitions as partitioned
from .cold_graph import RELATION_TYPES, RESOLUTION_STATES
from .cold_levels import GRAPH_PREFIX
from .cold_payloads import FilePayload, Payload

OUTGOING_MAGIC = b"DCL5O2\x00"
INCOMING_MAGIC = b"DCL5I2\x00"
_STORAGE_VERSION = "2.0.0"
_RELATION_NUMBERS = {value: index for index, value in enumerate(RELATION_TYPES)}
_RESOLUTION_NUMBERS = {value: index for index, value in enumerate(RESOLUTION_STATES)}
_MAX_VARINT_BYTES = 10
_UINT64_MAX = (1 << 64) - 1


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _put_uint(value: int, output: bytearray) -> None:
    if type(value) is not int or not 0 <= value <= _UINT64_MAX:
        raise ValueError("Compact graph integer is outside the uint64 range")
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)


def _read_uint(data: bytes, position: int) -> tuple[int, int]:
    value = 0
    for index in range(_MAX_VARINT_BYTES):
        if position >= len(data):
            raise ValueError("Truncated compact graph varint")
        byte = data[position]
        position += 1
        if index == 9 and byte > 1:
            raise ValueError("Compact graph varint exceeds uint64")
        value |= (byte & 0x7F) << (index * 7)
        if not byte & 0x80:
            if index and byte == 0:
                raise ValueError("Non-canonical compact graph varint")
            return value, position
    raise ValueError("Compact graph varint is too long")


def _put_signed(value: int, output: bytearray) -> None:
    encoded = value << 1 if value >= 0 else ((-value) << 1) - 1
    _put_uint(encoded, output)


def _read_signed(data: bytes, position: int) -> tuple[int, int]:
    encoded, position = _read_uint(data, position)
    return (encoded >> 1) ^ -(encoded & 1), position


def _put_bytes(value: bytes, output: bytearray) -> None:
    _put_uint(len(value), output)
    output.extend(value)


def _read_bytes(data: bytes, position: int) -> tuple[bytes, int]:
    size, position = _read_uint(data, position)
    end = position + size
    if end > len(data):
        raise ValueError("Truncated compact graph byte string")
    return data[position:end], end


def _collect_strings(value: object, strings: set[str]) -> None:
    if isinstance(value, str):
        strings.add(value)
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, strings)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("Compact graph object key is not a string")
            strings.add(key)
            _collect_strings(item, strings)
    elif value is None or type(value) in (bool, int, float):
        if type(value) is float and not math.isfinite(value):
            raise ValueError("Compact graph does not accept non-finite numbers")
    else:
        raise ValueError("Compact graph details contain a non-JSON value")


def _encode_value(value: object, strings: Mapping[str, int], output: bytearray) -> None:
    if value is None:
        output.append(0)
    elif value is False:
        output.append(1)
    elif value is True:
        output.append(2)
    elif type(value) is int:
        output.append(3)
        _put_signed(value, output)
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Compact graph does not accept non-finite numbers")
        output.append(4)
        output.extend(struct.pack(">d", value))
    elif isinstance(value, str):
        output.append(5)
        _put_uint(strings[value], output)
    elif isinstance(value, list):
        output.append(6)
        _put_uint(len(value), output)
        for item in value:
            _encode_value(item, strings, output)
    elif isinstance(value, dict):
        output.append(7)
        _put_uint(len(value), output)
        for key in sorted(value):
            _put_uint(strings[key], output)
            _encode_value(value[key], strings, output)
    else:
        raise ValueError("Compact graph details contain a non-JSON value")


def _read_value(data: bytes, position: int, table: list[str], depth: int = 0) -> tuple[object, int]:
    if depth > 128:
        raise ValueError("Compact graph details exceed the nesting bound")
    if position >= len(data):
        raise ValueError("Truncated compact graph value")
    kind = data[position]
    position += 1
    if kind == 0:
        return None, position
    if kind == 1:
        return False, position
    if kind == 2:
        return True, position
    if kind == 3:
        return _read_signed(data, position)
    if kind == 4:
        end = position + 8
        if end > len(data):
            raise ValueError("Truncated compact graph float")
        value = struct.unpack(">d", data[position:end])[0]
        if not math.isfinite(value):
            raise ValueError("Compact graph contains a non-finite float")
        return value, end
    if kind == 5:
        index, position = _read_uint(data, position)
        if index >= len(table):
            raise ValueError("Compact graph string reference is outside its table")
        return table[index], position
    if kind in (6, 7):
        count, position = _read_uint(data, position)
        if count > len(data) - position:
            raise ValueError("Compact graph container count exceeds its byte bound")
        if kind == 6:
            result = []
            for _ in range(count):
                item, position = _read_value(data, position, table, depth + 1)
                result.append(item)
            return result, position
        result_dict = {}
        previous = -1
        for _ in range(count):
            index, position = _read_uint(data, position)
            if index >= len(table) or index <= previous:
                raise ValueError("Compact graph object keys are duplicate or non-canonical")
            previous = index
            item, position = _read_value(data, position, table, depth + 1)
            result_dict[table[index]] = item
        return result_dict, position
    raise ValueError("Unknown compact graph value type")


def _string_table(edges: Iterable[Mapping[str, object]]) -> list[str]:
    strings: set[str] = set()
    for edge in edges:
        detection = edge["detection"]
        details = edge["details"]
        if not isinstance(detection, str) or not isinstance(details, dict):
            raise ValueError("Invalid compact graph evidence")
        strings.add(detection)
        _collect_strings(details, strings)
    return sorted(strings)


def _write_table(table: list[str], output: bytearray) -> None:
    _put_uint(len(table), output)
    for value in table:
        _put_bytes(value.encode("utf-8"), output)


def _read_table(data: bytes, position: int) -> tuple[list[str], int]:
    count, position = _read_uint(data, position)
    if count > len(data) - position:
        raise ValueError("Compact graph string table exceeds its byte bound")
    table = []
    previous = None
    for _ in range(count):
        raw, position = _read_bytes(data, position)
        value = raw.decode("utf-8", "strict")
        if previous is not None and value <= previous:
            raise ValueError("Compact graph string table is duplicate or non-canonical")
        previous = value
        table.append(value)
    return table, position


def encode_outgoing_chunk(
    edges: list[Mapping[str, object]], node_numbers: Mapping[str, int],
) -> bytes:
    table = _string_table(edges)
    strings = {value: index for index, value in enumerate(table)}
    output = bytearray(OUTGOING_MAGIC)
    _put_uint(len(edges), output)
    _write_table(table, output)
    for edge in edges:
        source = edge["source"]
        target = edge.get("target")
        relation = edge["relation"]
        resolution = edge["resolution"]
        line = edge["line"]
        column = edge["column"]
        if (
            not isinstance(source, str) or source not in node_numbers
            or (target is not None and (not isinstance(target, str) or target not in node_numbers))
            or relation not in _RELATION_NUMBERS or resolution not in _RESOLUTION_NUMBERS
            or type(line) is not int or line < 1
            or type(column) is not int or column < 0
        ):
            raise ValueError("Invalid compact outgoing edge")
        _put_uint(node_numbers[source], output)
        _put_uint(node_numbers[target] + 1 if target is not None else 0, output)
        output.append(_RELATION_NUMBERS[relation])
        output.append(_RESOLUTION_NUMBERS[resolution])
        _put_uint(line, output)
        _put_uint(column, output)
        _put_uint(strings[edge["detection"]], output)
        _encode_value(edge["details"], strings, output)
    return bytes(output)


def _read_outgoing_core(data: bytes, node_ids: list[str]) -> Iterator[dict]:
    if not data.startswith(OUTGOING_MAGIC):
        raise ValueError("Invalid compact outgoing chunk magic")
    position = len(OUTGOING_MAGIC)
    count, position = _read_uint(data, position)
    table, position = _read_table(data, position)
    strings = {value: index for index, value in enumerate(table)}
    for _ in range(count):
        source_number, position = _read_uint(data, position)
        target_number, position = _read_uint(data, position)
        if position + 2 > len(data):
            raise ValueError("Truncated compact outgoing edge enums")
        relation_number = data[position]
        resolution_number = data[position + 1]
        position += 2
        if (
            source_number >= len(node_ids) or target_number > len(node_ids)
            or relation_number >= len(RELATION_TYPES)
            or resolution_number >= len(RESOLUTION_STATES)
        ):
            raise ValueError("Compact outgoing edge reference is outside its inventory")
        line, position = _read_uint(data, position)
        column, position = _read_uint(data, position)
        detection_number, position = _read_uint(data, position)
        if line < 1 or detection_number >= len(table):
            raise ValueError("Invalid compact outgoing edge evidence")
        details, position = _read_value(data, position, table)
        if not isinstance(details, dict):
            raise ValueError("Compact outgoing edge details are not an object")
        source = node_ids[source_number]
        target = node_ids[target_number - 1] if target_number else None
        yield {
            "source": source,
            "target": target,
            "relation": RELATION_TYPES[relation_number],
            "path": "",
            "line": line,
            "column": column,
            "detection": table[detection_number],
            "resolution": RESOLUTION_STATES[resolution_number],
            "details": details,
        }
    if position != len(data):
        raise ValueError("Trailing bytes in compact outgoing chunk")


def _materialize_edge(
    core: dict,
    node_paths: Mapping[str, str],
    node_partitions: Mapping[str, int],
) -> dict:
    source = core["source"]
    target = core["target"]
    core["path"] = node_paths[source]
    identity = dict(core)
    edge = {"id": legacy._edge_id(identity), **identity}
    edge.update({
        "source_partition": node_partitions[source],
        "source_path": node_paths[source],
        "target_partition": node_partitions[target] if target is not None else None,
        "target_path": node_paths[target] if target is not None else None,
    })
    return edge


def decode_outgoing_chunk(
    data: bytes,
    node_ids: list[str],
    node_paths: Mapping[str, str],
    node_partitions: Mapping[str, int],
) -> list[dict]:
    return [
        _materialize_edge(core, node_paths, node_partitions)
        for core in _read_outgoing_core(data, node_ids)
    ]


def iter_outgoing_references(data: bytes, node_ids: list[str]) -> Iterator[dict]:
    for core in _read_outgoing_core(data, node_ids):
        yield {
            key: core[key]
            for key in (
                "source", "target", "relation", "line", "column",
                "detection", "resolution", "details",
            )
        }


def encode_incoming_chunk(
    edges: list[Mapping[str, object]], node_numbers: Mapping[str, int],
) -> bytes:
    table = _string_table(edges)
    strings = {value: index for index, value in enumerate(table)}
    output = bytearray(INCOMING_MAGIC)
    _put_uint(len(edges), output)
    _write_table(table, output)
    for edge in edges:
        source = edge["source"]
        target = edge["target"]
        relation = edge["relation"]
        resolution = edge["resolution"]
        line = edge["line"]
        column = edge["column"]
        if (
            not isinstance(source, str) or source not in node_numbers
            or not isinstance(target, str) or target not in node_numbers
            or relation not in _RELATION_NUMBERS or resolution not in _RESOLUTION_NUMBERS
            or type(line) is not int or line < 1
            or type(column) is not int or column < 0
        ):
            raise ValueError("Invalid compact incoming edge")
        _put_uint(node_numbers[target], output)
        output.append(_RELATION_NUMBERS[relation])
        output.append(_RESOLUTION_NUMBERS[resolution])
        _put_uint(node_numbers[source], output)
        _put_uint(line, output)
        _put_uint(column, output)
        _put_uint(strings[edge["detection"]], output)
        _encode_value(edge["details"], strings, output)
    return bytes(output)


def decode_incoming_chunk(
    data: bytes,
    node_ids: list[str],
    node_paths: Mapping[str, str],
    node_partitions: Mapping[str, int],
) -> list[dict]:
    if not data.startswith(INCOMING_MAGIC):
        raise ValueError("Invalid compact incoming chunk magic")
    position = len(INCOMING_MAGIC)
    count, position = _read_uint(data, position)
    table, position = _read_table(data, position)
    edges = []
    for _ in range(count):
        target_number, position = _read_uint(data, position)
        if position + 2 > len(data) or target_number >= len(node_ids):
            raise ValueError("Truncated or invalid compact incoming edge")
        relation_number = data[position]
        resolution_number = data[position + 1]
        position += 2
        if relation_number >= len(RELATION_TYPES) or resolution_number >= len(RESOLUTION_STATES):
            raise ValueError("Invalid compact incoming edge enum")
        source_number, position = _read_uint(data, position)
        line, position = _read_uint(data, position)
        column, position = _read_uint(data, position)
        detection_number, position = _read_uint(data, position)
        if (
            source_number >= len(node_ids) or line < 1
            or detection_number >= len(table)
        ):
            raise ValueError("Invalid compact incoming edge evidence")
        details, position = _read_value(data, position, table)
        if not isinstance(details, dict):
            raise ValueError("Compact incoming edge details are not an object")
        edges.append(_materialize_edge({
            "source": node_ids[source_number],
            "target": node_ids[target_number],
            "relation": RELATION_TYPES[relation_number],
            "path": "",
            "line": line,
            "column": column,
            "detection": table[detection_number],
            "resolution": RESOLUTION_STATES[resolution_number],
            "details": details,
        }, node_paths, node_partitions))
    if position != len(data):
        raise ValueError("Trailing bytes in compact incoming chunk")
    return edges


def _partition_path(index: int, direction: str, chunk: int) -> str:
    return f"{GRAPH_PREFIX}partitions/{index:06d}/{direction}/{chunk:06d}.bin"


class _BinaryChunkWriter:
    direction = ""

    def __init__(
        self,
        payloads: dict[str, object],
        work_dir: Path,
        partition: int,
        node_numbers: Mapping[str, int],
        max_chunk_edges: int,
        max_chunk_bytes: int,
    ) -> None:
        self.payloads = payloads
        self.work_dir = work_dir
        self.partition = partition
        self.node_numbers = node_numbers
        self.max_chunk_edges = max_chunk_edges
        self.max_chunk_bytes = max_chunk_bytes
        self.chunks: list[dict] = []
        self.buffer: list[dict] = []
        self.buffer_estimate = 0
        self.edges = 0
        self.bytes = 0
        self.relation_types = {relation: 0 for relation in RELATION_TYPES}
        self.resolutions = {resolution: 0 for resolution in RESOLUTION_STATES}

    def _encode(self, records: list[dict]) -> bytes:
        raise NotImplementedError

    def _estimate(self, record: Mapping[str, object]) -> int:
        return len(_canonical(record)) + 1

    def write(self, record: Mapping[str, object]) -> None:
        estimate = self._estimate(record)
        if estimate > self.max_chunk_bytes:
            raise ValueError("A compact graph record exceeds the chunk byte limit")
        if self.buffer and (
            len(self.buffer) >= self.max_chunk_edges
            or self.buffer_estimate + estimate > self.max_chunk_bytes
        ):
            self.flush()
        copied = dict(record)
        self.buffer.append(copied)
        self.buffer_estimate += estimate
        self.edges += 1
        if self.direction == "outgoing":
            self.relation_types[str(copied["relation"])] += 1
            self.resolutions[str(copied["resolution"])] += 1

    def _store(self, records: list[dict], data: bytes) -> None:
        if not records or len(data) > self.max_chunk_bytes:
            raise ValueError("Compact graph chunk exceeds its byte limit")
        chunk_index = len(self.chunks)
        relative = _partition_path(self.partition, self.direction, chunk_index)
        target = self.work_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        self.payloads[relative] = FilePayload(target)
        self.chunks.append({
            "path": relative, "sha256": _sha(data), "bytes": len(data), "edges": len(records),
        })
        self.bytes += len(data)

    def flush(self) -> None:
        while self.buffer:
            data = self._encode(self.buffer)
            if len(data) <= self.max_chunk_bytes:
                count = len(self.buffer)
            else:
                low = 1
                high = len(self.buffer)
                while low < high:
                    middle = (low + high + 1) // 2
                    if len(self._encode(self.buffer[:middle])) <= self.max_chunk_bytes:
                        low = middle
                    else:
                        high = middle - 1
                count = low
                data = self._encode(self.buffer[:count])
                if len(data) > self.max_chunk_bytes:
                    raise ValueError("A compact graph edge exceeds the chunk byte limit")
            self._store(self.buffer[:count], data)
            self.buffer = self.buffer[count:]
            self.buffer_estimate = sum(self._estimate(record) for record in self.buffer)

    def finish(self) -> None:
        self.flush()


class CompactOutgoingWriter(_BinaryChunkWriter):
    direction = "outgoing"

    def _encode(self, records: list[dict]) -> bytes:
        return encode_outgoing_chunk(records, self.node_numbers)


class CompactIncomingWriter(_BinaryChunkWriter):
    direction = "incoming"

    def __init__(
        self,
        payloads: dict[str, object],
        work_dir: Path,
        partition: int,
        node_numbers: Mapping[str, int],
        max_chunk_edges: int,
        max_chunk_bytes: int,
        node_paths: Mapping[str, str],
        node_partitions: Mapping[str, int],
    ) -> None:
        super().__init__(
            payloads, work_dir, partition, node_numbers,
            max_chunk_edges, max_chunk_bytes,
        )
        self.node_paths = node_paths
        self.node_partitions = node_partitions

    def _estimate(self, record: Mapping[str, object]) -> int:
        core = {
            key: record[key]
            for key in (
                "source", "target", "relation", "line", "column",
                "detection", "resolution", "details",
            )
        }
        core["path"] = ""
        expanded = _materialize_edge(core, self.node_paths, self.node_partitions)
        return len(_canonical(expanded)) + 1

    def _encode(self, records: list[dict]) -> bytes:
        return encode_incoming_chunk(records, self.node_numbers)


def read_payload_bytes(payload: Payload, maximum: int) -> bytes:
    with payload.open() as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("Compact graph chunk exceeds its operation bound")
    return data


class CompactGraph(partitioned.PartitionedGraph):
    """Lazy version 2 reader over self-contained compact graph chunks."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        if self.storage_version != 2:
            raise ValueError("CompactGraph requires a version 2 manifest")
        self.node_ids = sorted(self.node_partitions)
        if not (
            len(self.node_ids) == len(self.node_paths) == len(self.node_partitions)
        ):
            raise ValueError("Compact graph node inventory is inconsistent")
        self.node_numbers = {
            identifier: index for index, identifier in enumerate(self.node_ids)
        }
        self._compact_outgoing: OrderedDict[tuple[int, int], list[dict]] = OrderedDict()
        self._compact_incoming: OrderedDict[tuple[int, int], list[dict]] = OrderedDict()

    def chunk_path(self, index: int, direction: str, chunk_index: int) -> str:
        return _partition_path(index, direction, chunk_index)

    def _chunk_raw(self, index: int, direction: str, chunk_index: int) -> tuple[bytes, dict]:
        descriptor = self.descriptor(index)
        chunks = descriptor[direction]["chunks"]
        if type(chunk_index) is not int or not 0 <= chunk_index < len(chunks):
            raise ValueError("Compact graph chunk reference is outside its descriptor")
        record = chunks[chunk_index]
        raw, _report = self.extract(str(record["path"]))
        if (
            len(raw) > partitioned.MAX_CHUNK_BYTES
            or len(raw) != record.get("bytes")
            or _sha(raw) != record.get("sha256")
        ):
            raise ValueError("Compact graph chunk digest or size mismatch")
        return raw, record

    def _count_scanned(self, count: int) -> None:
        self.scanned_edges += count
        if self.scanned_edges > partitioned.MAX_SCANNED_EDGES_PER_OPERATION:
            raise partitioned.PartitionOperationLimit(
                "Graph operation scanned-edge limit exceeded; narrow the query"
            )

    def _outgoing(self, index: int, chunk_index: int) -> list[dict]:
        key = (index, chunk_index)

        def load() -> list[dict]:
            raw, record = self._chunk_raw(index, "outgoing", chunk_index)
            edges = decode_outgoing_chunk(
                raw, self.node_ids, self.node_paths, self.node_partitions,
            )
            if len(edges) != record.get("edges") or len(edges) > partitioned.MAX_CHUNK_EDGES:
                raise ValueError("Compact outgoing chunk edge count mismatch")
            expanded_bytes = 0
            for edge in edges:
                self._validate_edge(edge, index, "outgoing")
                expanded_bytes += len(_canonical(edge)) + 1
                if expanded_bytes > partitioned.MAX_CHUNK_BYTES:
                    raise ValueError("Compact outgoing chunk exceeds its expanded byte bound")
            if encode_outgoing_chunk(edges, self.node_numbers) != raw:
                raise ValueError("Compact outgoing chunk is not canonical")
            self._count_scanned(len(edges))
            return edges

        value = self._cached(self._compact_outgoing, key, load)
        assert isinstance(value, list)
        return value

    def _incoming(self, index: int, chunk_index: int) -> list[dict]:
        key = (index, chunk_index)

        def load() -> list[dict]:
            raw, record = self._chunk_raw(index, "incoming", chunk_index)
            edges = decode_incoming_chunk(
                raw, self.node_ids, self.node_paths, self.node_partitions,
            )
            if len(edges) != record.get("edges") or len(edges) > partitioned.MAX_CHUNK_EDGES:
                raise ValueError("Compact incoming chunk edge count mismatch")
            expanded_bytes = 0
            for edge in edges:
                self._validate_edge(edge, index, "incoming")
                expanded_bytes += len(_canonical(edge)) + 1
                if expanded_bytes > partitioned.MAX_CHUNK_BYTES:
                    raise ValueError("Compact incoming chunk exceeds its expanded byte bound")
            if encode_incoming_chunk(edges, self.node_numbers) != raw:
                raise ValueError("Compact incoming chunk is not canonical")
            self._count_scanned(len(edges))
            return edges

        value = self._cached(self._compact_incoming, key, load)
        assert isinstance(value, list)
        return value

    def _read_chunk(self, index: int, direction: str, chunk_index: int) -> list[dict]:
        if direction == "outgoing":
            return self._outgoing(index, chunk_index)
        if direction == "incoming":
            return self._incoming(index, chunk_index)
        raise ValueError("Invalid compact graph direction")
