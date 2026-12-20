"""Deterministic L6 task-oriented context assembly over original COLD payloads.

Task matching is heuristic. L4 and L5 metadata provide partial evidence, while
original byte slices verify excerpts only. No archived code is executed and no
external model or service is used.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import PurePosixPath
from typing import Iterable, Mapping

from .cold_graph import (
    MAX_EXPLORATION_DEPTH,
    RELATION_TYPES,
    explore_query,
    file_node_id,
    resolve_targets,
)
from .cold_structure import SCHEMA as STRUCTURE_SCHEMA

SCHEMA = "DUMP-COLD-L6-TASK-CONTEXT/1"
ANALYZER_VERSION = "1.0.0"
MAX_TASK_CHARS = 4096
MAX_TASK_TERMS = 128
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_CONTEXT_LINES = 16
MAX_DIRECT_FILES = 256
MAX_GRAPH_SEEDS = 32
MAX_SYMBOL_SEEDS_PER_FILE = 8
MAX_SYMBOL_MATCHES_PER_FILE = 32
MAX_LEXICAL_MATCHES_PER_FILE = 32
MAX_INTERVALS_PER_FILE = 64
MAX_GRAPH_NODES = 5000
MAX_GRAPH_RELATIONS = 20000
MAX_EXCERPT_UNITS = 5000
MAX_RELATION_ITEMS = 1000
MAX_OMISSION_ITEMS = 5000
MAX_FRONTIER_IDS = 64
MAX_RELATIONS_PER_EXCERPT = 16
EXCERPT_CHUNK_BYTES = 16 * 1024
DIRECT_HEADER_LINES = 48
GRAPH_HEADER_LINES = 24
_GRAPH_IMPORT_LIMIT = 8
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z_0-9$]*")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_RELATION_WEIGHT = {"resolved": 12, "candidate": 6, "unresolved": 0}
_DYNAMIC_RELATIONS = {"dynamic_import", "dynamic_reference", "dynamic_dispatch"}


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_task(task: object) -> str:
    if not isinstance(task, str):
        raise ValueError("L6 task must be a string")
    normalized = task.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        raise ValueError("L6 task must not be empty")
    if len(normalized) > MAX_TASK_CHARS:
        raise ValueError(f"L6 task exceeds {MAX_TASK_CHARS} characters")
    for char in normalized:
        category = unicodedata.category(char)
        if category in {"Cc", "Cf"} and char not in {"\n", "\t"}:
            raise ValueError("L6 task contains unsupported control characters")
    try:
        normalized.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValueError("L6 task is not strict UTF-8") from exc
    return normalized


def _terms(value: str) -> set[str]:
    value = _CAMEL_BOUNDARY.sub(" ", value)
    result: set[str] = set()
    for match in _TOKEN.finditer(value):
        token = match.group(0).casefold()
        for piece in (token, *token.replace("$", "_").split("_")):
            if len(piece) >= 2:
                result.add(piece)
    return result


def task_terms(task: str) -> tuple[str, ...]:
    terms = sorted(_terms(task))
    if not terms:
        raise ValueError("L6 task must include searchable terms")
    if len(terms) > MAX_TASK_TERMS:
        raise ValueError(f"L6 task exceeds {MAX_TASK_TERMS} distinct searchable terms")
    return tuple(terms)


def _physical_lines(data: bytes) -> list[dict[str, object]]:
    """Return CR/LF lines with exact byte intervals and strict UTF-8 content."""
    lines: list[dict[str, object]] = []
    start = 0
    position = 0
    number = 1
    while position < len(data):
        byte = data[position]
        if byte not in (10, 13):
            position += 1
            continue
        content_end = position
        if byte == 13 and position + 1 < len(data) and data[position + 1] == 10:
            end = position + 2
        else:
            end = position + 1
        content = data[start:content_end].decode("utf-8", errors="strict")
        ending = data[content_end:end].decode("ascii")
        for char in content:
            point = ord(char)
            if point == 0 or (point < 32 and char not in "\t\n\r\f") or 0x7F <= point <= 0x9F:
                raise ValueError("binary_control_characters")
        lines.append({
            "number": number, "start": start, "content_end": content_end, "end": end,
            "text": content, "ending": ending,
        })
        number += 1
        start = end
        position = end
    if start < len(data):
        content = data[start:].decode("utf-8", errors="strict")
        for char in content:
            point = ord(char)
            if point == 0 or (point < 32 and char not in "\t\n\r\f") or 0x7F <= point <= 0x9F:
                raise ValueError("binary_control_characters")
        lines.append({
            "number": number, "start": start, "content_end": len(data), "end": len(data),
            "text": content, "ending": "",
        })
    return lines


def _new_interval(
    first: int,
    last: int,
    *,
    tier: int,
    score: int,
    reason: str,
    seed_ids: Iterable[str] = (),
    symbol_ids: Iterable[str] = (),
    relation_ids: Iterable[str] = (),
) -> dict[str, object]:
    return {
        "first": first, "last": last, "tier": tier, "score": int(score),
        "reasons": {reason}, "seed_ids": set(seed_ids),
        "symbol_ids": set(symbol_ids), "relation_ids": set(relation_ids),
    }


def _merge_interval(interval: dict[str, object], other: dict[str, object]) -> None:
    interval["first"] = min(int(interval["first"]), int(other["first"]))
    interval["last"] = max(int(interval["last"]), int(other["last"]))
    interval["tier"] = min(int(interval["tier"]), int(other["tier"]))
    interval["score"] = max(int(interval["score"]), int(other["score"]))
    for key in ("reasons", "seed_ids", "symbol_ids", "relation_ids"):
        target = interval[key]
        assert isinstance(target, set)
        source = other[key]
        assert isinstance(source, set)
        target.update(source)


def _identifier(prefix: str, value: object) -> str:
    return prefix + hashlib.sha256(prefix.encode("ascii") + b"\x00" + _canonical(value)).hexdigest()


def _resolve_graph_targets(graph: dict, structure: dict, query: str) -> list[dict]:
    if getattr(graph, "is_partitioned", False):
        from .cold_partitions import PartitionedGraph
        assert isinstance(graph, PartitionedGraph)
        return graph.resolve_targets(query)
    return resolve_targets(graph, structure, query)


def _explore_graph(graph: dict, structure: dict, query: str, **options: object) -> dict:
    if getattr(graph, "is_partitioned", False):
        from .cold_partitions import explore_query as explore_partitioned
        return explore_partitioned(graph, structure, query, **options)
    return explore_query(graph, structure, query, **options)


class _ContextBuilder:
    def __init__(
        self,
        *,
        task: str,
        sources: Mapping[str, bytes],
        structure: dict,
        graph: dict,
        direction: str,
        depth: int,
        relations: tuple[str, ...],
        context_lines: int,
        max_bytes: int,
    ) -> None:
        if structure.get("schema") != STRUCTURE_SCHEMA:
            raise ValueError("L6 context requires the current L4 structural index")
        self.task = normalize_task(task)
        self.terms = task_terms(self.task)
        self.term_set = set(self.terms)
        self.sources = sources
        self.structure = structure
        self.graph = graph
        if direction not in {"outbound", "inbound", "both"}:
            raise ValueError("L6 context direction must be outbound, inbound or both")
        if type(depth) is not int or not 0 <= depth <= MAX_EXPLORATION_DEPTH:
            raise ValueError(f"L6 context depth must be an integer in 0..{MAX_EXPLORATION_DEPTH}")
        if type(context_lines) is not int or not 0 <= context_lines <= MAX_CONTEXT_LINES:
            raise ValueError(f"L6 context lines must be an integer in 0..{MAX_CONTEXT_LINES}")
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_SCAN_BYTES:
            raise ValueError(f"L6 source byte limit must be in 1..{MAX_SCAN_BYTES}")
        if len(relations) > 32 or any(not isinstance(item, str) or not item for item in relations):
            raise ValueError("Invalid L6 relation filters")
        if any(item not in RELATION_TYPES for item in relations):
            raise ValueError("Unknown L6 relation filter")
        self.direction = direction
        self.depth = depth
        self.relations = tuple(sorted(set(relations)))
        self.context_lines = context_lines
        self.max_bytes = max_bytes
        self.entries = {entry["path"]: entry for entry in structure["files"]}
        if set(sources) != set(self.entries):
            raise ValueError("L6 source inventory does not match the L4 index")
        if sum(len(data) for data in sources.values()) > max_bytes:
            raise ValueError("L6 source byte limit exceeded; narrow the archive or increase max-bytes")
        self.symbols = {
            symbol["id"]: symbol
            for entry in structure["files"] for symbol in entry["symbols"]
        }
        self.explicit_targets: list[dict] = []
        if re.fullmatch(r"(?:l4:|l5f:)[0-9a-f]{64}", self.task):
            self.explicit_targets = _resolve_graph_targets(self.graph, self.structure, self.task)
        self.info: dict[str, dict[str, object]] = {}
        self.omissions: list[dict[str, object]] = []
        self.seed_scores: dict[str, int] = {}

    def _omit(self, reason: str, *, path: str | None = None, count: int = 1, **details: object) -> None:
        record: dict[str, object] = {"reason": reason, "count": int(count)}
        if path is not None:
            record["path"] = path
        record.update(details)
        self.omissions.append(record)

    def _scan(self) -> None:
        folded_task = self.task.casefold()
        for path in sorted(self.entries):
            entry = self.entries[path]
            data = self.sources[path]
            if len(data) != entry["size"] or _sha(data) != entry["sha256"]:
                raise ValueError(f"L6 original source does not match its L4 digest: {path}")
            path_matches = self.term_set & _terms(path.replace("/", " "))
            exact_path = folded_task in {path.casefold(), PurePosixPath(path).name.casefold()}
            path_score = 8 * len(path_matches) + (30 if exact_path else 0)
            symbol_matches: list[dict[str, object]] = []
            for symbol in entry["symbols"]:
                if symbol["kind"] == "module":
                    continue
                name = str(symbol["name"])
                qualified = str(symbol["qualified_name"])
                matched = self.term_set & (_terms(name) | _terms(qualified))
                exact = any(term in {name.casefold(), qualified.casefold()} for term in self.terms)
                phrase = len(folded_task) >= 3 and folded_task in qualified.casefold()
                if not matched and not exact and not phrase:
                    continue
                score = 6 * len(matched) + (20 if exact else 0) + (10 if phrase else 0)
                symbol_matches.append({
                    "symbol": symbol, "score": score,
                    "matched_terms": sorted(matched), "exact": exact, "phrase": phrase,
                })
            symbol_matches.sort(key=lambda item: (
                -int(item["score"]), int(item["symbol"]["line_start"]),
                int(item["symbol"]["line_end"]), str(item["symbol"]["id"]),
            ))
            if len(symbol_matches) > MAX_SYMBOL_MATCHES_PER_FILE:
                self._omit(
                    "symbol_match_limit", path=path,
                    count=len(symbol_matches) - MAX_SYMBOL_MATCHES_PER_FILE,
                )
                symbol_matches = symbol_matches[:MAX_SYMBOL_MATCHES_PER_FILE]
            try:
                lines: list[dict[str, object]] | None = _physical_lines(data)
                text_error = None
            except (UnicodeDecodeError, ValueError) as exc:
                lines = None
                text_error = "non_utf8_source" if isinstance(exc, UnicodeDecodeError) else str(exc)
            lexical_matches: list[dict[str, object]] = []
            if lines is not None:
                for line in lines:
                    text = str(line["text"])
                    matched = self.term_set & _terms(text)
                    phrase = len(folded_task) >= 3 and folded_task in text.casefold()
                    if not matched and not phrase:
                        continue
                    score = 2 * len(matched) + (10 if phrase else 0)
                    lexical_matches.append({
                        "line": int(line["number"]), "score": score,
                        "matched_terms": sorted(matched), "phrase": phrase,
                    })
                lexical_matches.sort(key=lambda item: (-int(item["score"]), int(item["line"])))
                if len(lexical_matches) > MAX_LEXICAL_MATCHES_PER_FILE:
                    self._omit(
                        "lexical_match_limit", path=path,
                        count=len(lexical_matches) - MAX_LEXICAL_MATCHES_PER_FILE,
                    )
                    lexical_matches = lexical_matches[:MAX_LEXICAL_MATCHES_PER_FILE]
            symbol_score = max((int(item["score"]) for item in symbol_matches), default=0)
            lexical_score = min(20, max((int(item["score"]) for item in lexical_matches), default=0))
            score = path_score + symbol_score + lexical_score
            self.info[path] = {
                "entry": entry, "data": data, "lines": lines, "text_error": text_error,
                "path_matches": sorted(path_matches), "exact_path": exact_path,
                "path_score": path_score, "symbol_matches": symbol_matches,
                "lexical_matches": lexical_matches, "score": score,
            }

    def _direct_files(self) -> list[str]:
        if self.explicit_targets:
            ranked = sorted({str(target["path"]) for target in self.explicit_targets})
        else:
            ranked = sorted(
                (path for path, info in self.info.items() if int(info["score"]) > 0),
                key=lambda path: (-int(self.info[path]["score"]), path),
            )
        if len(ranked) > MAX_DIRECT_FILES:
            for path in ranked[MAX_DIRECT_FILES:]:
                self._omit("direct_file_limit", path=path)
            ranked = ranked[:MAX_DIRECT_FILES]
        return ranked

    def _seed_targets(self, direct: list[str]) -> list[dict[str, object]]:
        if self.explicit_targets:
            ranked = [{
                "id": target["id"], "path": target["path"], "kind": target["type"],
                "line": int(target.get("line_start", 0)), "score": 100,
            } for target in self.explicit_targets]
            ranked.sort(key=lambda item: str(item["id"]))
            self.seed_scores = {str(item["id"]): 100 for item in ranked}
            return ranked
        candidates: list[dict[str, object]] = []
        for path in direct:
            info = self.info[path]
            matches = info["symbol_matches"]
            assert isinstance(matches, list)
            if matches:
                for item in matches[:MAX_SYMBOL_SEEDS_PER_FILE]:
                    symbol = item["symbol"]
                    assert isinstance(symbol, dict)
                    candidates.append({
                        "id": symbol["id"], "path": path, "kind": "symbol",
                        "line": int(symbol["line_start"]),
                        "score": int(info["score"]) + int(item["score"]),
                    })
                if len(matches) > MAX_SYMBOL_SEEDS_PER_FILE:
                    self._omit(
                        "graph_symbol_seed_limit", path=path,
                        count=len(matches) - MAX_SYMBOL_SEEDS_PER_FILE,
                    )
            else:
                candidates.append({
                    "id": file_node_id(path), "path": path, "kind": "file",
                    "line": 0, "score": int(info["score"]),
                })
        unique: dict[str, dict[str, object]] = {}
        for candidate in candidates:
            identifier = str(candidate["id"])
            prior = unique.get(identifier)
            if prior is None or int(candidate["score"]) > int(prior["score"]):
                unique[identifier] = candidate
        ranked = sorted(unique.values(), key=lambda item: (
            -int(item["score"]), str(item["path"]), 0 if item["kind"] == "symbol" else 1,
            int(item["line"]), str(item["id"]),
        ))
        if len(ranked) > MAX_GRAPH_SEEDS:
            for candidate in ranked[MAX_GRAPH_SEEDS:]:
                self._omit("graph_seed_limit", path=str(candidate["path"]), target_id=str(candidate["id"]))
            ranked = ranked[:MAX_GRAPH_SEEDS]
        self.seed_scores = {str(item["id"]): int(item["score"]) for item in ranked}
        return ranked

    def _expand(self, seeds: list[dict[str, object]]) -> tuple[dict, dict, set[str]]:
        nodes: dict[str, dict] = {}
        relations: dict[str, dict] = {}
        frontier: set[str] = set()

        def add_seed(record: dict, seed_id: str) -> None:
            values = record.setdefault("seed_ids", set())
            assert isinstance(values, set)
            values.add(seed_id)

        for seed in seeds:
            seed_id = str(seed["id"])
            selected = _explore_graph(
                self.graph, self.structure, seed_id,
                direction=self.direction, depth=self.depth, relations=self.relations,
            )
            for raw in selected["frontier"]:
                frontier.add(str(raw["id"]))
            for raw in selected["nodes"]:
                record = dict(raw)
                identifier = str(record["id"])
                prior = nodes.get(identifier)
                if prior is None:
                    record["seed_ids"] = {seed_id}
                    nodes[identifier] = record
                else:
                    prior["depth"] = min(int(prior["depth"]), int(record["depth"]))
                    prior["root"] = bool(prior["root"]) or bool(record["root"])
                    add_seed(prior, seed_id)
            for raw in (*selected["relations"], *selected["unresolved"]):
                record = dict(raw)
                identifier = str(record["id"])
                evidence_only = bool(record.get("evidence_only", False))
                prior = relations.get(identifier)
                if prior is None:
                    record["seed_ids"] = {seed_id}
                    record["evidence_only"] = evidence_only
                    relations[identifier] = record
                else:
                    prior["traversal_depth"] = min(
                        int(prior.get("traversal_depth", 0)),
                        int(record.get("traversal_depth", 0)),
                    )
                    prior["evidence_only"] = bool(prior["evidence_only"]) and evidence_only
                    add_seed(prior, seed_id)
            if len(nodes) > MAX_GRAPH_NODES:
                raise ValueError("L6 graph node limit exceeded; narrow the task, direction or depth")
            if len(relations) > MAX_GRAPH_RELATIONS:
                raise ValueError("L6 graph relation limit exceeded; narrow the task or relation filters")
        for record in (*nodes.values(), *relations.values()):
            values = record.get("seed_ids")
            if isinstance(values, set):
                record["seed_ids"] = sorted(values)
        self.incident: dict[str, list[dict]] = {identifier: [] for identifier in nodes}
        for edge in relations.values():
            for endpoint in {edge.get("source"), edge.get("target")}:
                if endpoint in self.incident:
                    self.incident[endpoint].append(edge)
        return nodes, relations, frontier

    def _node_score(self, node: dict) -> tuple[int, set[str], set[str]]:
        identifier = str(node["id"])
        seed_score = max(
            (self.seed_scores.get(seed_id, 0) for seed_id in node.get("seed_ids", [])),
            default=0,
        )
        incident = self.incident.get(identifier, [])
        weight = max((_RELATION_WEIGHT.get(str(edge["resolution"]), 0) for edge in incident), default=0)
        score = max(1, min(seed_score, 90) - 4 * int(node["depth"]) + weight)
        reasons = {"GRAPH_EXPANSION"}
        relation_ids = {str(edge["id"]) for edge in incident}
        if any(edge["resolution"] == "resolved" for edge in incident):
            reasons.add("GRAPH_RESOLVED")
        if any(edge["resolution"] == "candidate" for edge in incident):
            reasons.add("GRAPH_CANDIDATE")
        if any(edge["resolution"] == "unresolved" for edge in incident):
            reasons.add("GRAPH_UNRESOLVED")
        if any(edge["relation"] in _DYNAMIC_RELATIONS for edge in incident):
            reasons.add("DYNAMIC_EVIDENCE")
        return score, reasons, relation_ids

    def _intervals(
        self,
        direct: list[str],
        nodes: Mapping[str, dict],
        relations: Mapping[str, dict],
    ) -> dict[str, list[dict]]:
        intervals: dict[str, list[dict]] = {path: [] for path in self.entries}
        for path in direct:
            info = self.info[path]
            if info["text_error"] is not None:
                self._omit("source_not_text", path=path, detail=str(info["text_error"]))
                continue
            for target in self.explicit_targets:
                if str(target["path"]) != path:
                    continue
                if target["type"] == "symbol":
                    intervals[path].append(_new_interval(
                        int(target["line_start"]), int(target["line_end"]),
                        tier=0, score=100, reason="EXPLICIT_STABLE_TARGET",
                        seed_ids={str(target["id"])}, symbol_ids={str(target["id"])},
                    ))
                else:
                    intervals[path].append(_new_interval(
                        1, DIRECT_HEADER_LINES, tier=0, score=100,
                        reason="EXPLICIT_STABLE_TARGET", seed_ids={str(target["id"])},
                    ))
            matches = info["symbol_matches"]
            assert isinstance(matches, list)
            for item in matches:
                symbol = item["symbol"]
                assert isinstance(symbol, dict)
                intervals[path].append(_new_interval(
                    int(symbol["line_start"]), int(symbol["line_end"]),
                    tier=0, score=int(info["score"]) + int(item["score"]),
                    reason="SYMBOL_MATCH", seed_ids={str(symbol["id"])},
                    symbol_ids={str(symbol["id"])},
                ))
            lexical = info["lexical_matches"]
            assert isinstance(lexical, list)
            for item in lexical:
                line = int(item["line"])
                intervals[path].append(_new_interval(
                    max(1, line - self.context_lines), line + self.context_lines,
                    tier=0, score=int(info["path_score"]) + int(item["score"]),
                    reason="LEXICAL_SOURCE_MATCH",
                ))
            if not intervals[path] and int(info["path_score"]) > 0:
                intervals[path].append(_new_interval(
                    1, DIRECT_HEADER_LINES, tier=0, score=int(info["score"]),
                    reason="PATH_MATCH", seed_ids={file_node_id(path)},
                ))
        for node in sorted(nodes.values(), key=lambda item: (
            int(item["depth"]), str(item["path"]), str(item["type"]), str(item["id"]),
        )):
            if int(node["depth"]) == 0:
                continue
            path = str(node["path"])
            info = self.info[path]
            if info["text_error"] is not None:
                self._omit("source_not_text", path=path, detail=str(info["text_error"]))
                continue
            score, reasons, relation_ids = self._node_score(node)
            seed_ids = set(node.get("seed_ids", []))
            if node["type"] == "symbol":
                symbol = self.symbols[str(node["id"])]
                for reason in sorted(reasons):
                    intervals[path].append(_new_interval(
                        int(symbol["line_start"]), int(symbol["line_end"]),
                        tier=1, score=score, reason=reason, seed_ids=seed_ids,
                        symbol_ids={str(symbol["id"])}, relation_ids=relation_ids,
                    ))
            else:
                for reason in sorted(reasons):
                    intervals[path].append(_new_interval(
                        1, GRAPH_HEADER_LINES, tier=1, score=score,
                        reason=reason, seed_ids=seed_ids | {str(node["id"])},
                        relation_ids=relation_ids,
                    ))
                imports = [
                    symbol for symbol in self.entries[path]["symbols"]
                    if symbol["kind"] == "import"
                ][: _GRAPH_IMPORT_LIMIT]
                for symbol in imports:
                    intervals[path].append(_new_interval(
                        int(symbol["line_start"]), int(symbol["line_end"]),
                        tier=1, score=score, reason="GRAPH_IMPORT_CONTEXT",
                        seed_ids=seed_ids, symbol_ids={str(symbol["id"])},
                        relation_ids=relation_ids,
                    ))
        for path, group in intervals.items():
            lines = self.info[path]["lines"]
            line_count = len(lines) if isinstance(lines, list) else 0
            clamped: list[dict] = []
            for interval in group:
                first = int(interval["first"])
                last = int(interval["last"])
                if line_count == 0 or first > line_count:
                    self._omit(
                        "interval_out_of_range", path=path,
                        requested_line_start=first, requested_line_end=last,
                    )
                    continue
                if last > line_count:
                    self._omit(
                        "interval_clamped", path=path,
                        requested_line_start=first, requested_line_end=last,
                        line_start=first, line_end=line_count,
                    )
                    interval["last"] = line_count
                clamped.append(interval)
            group = clamped
            group.sort(key=lambda item: (int(item["first"]), int(item["last"]), int(item["tier"]), -int(item["score"])))
            merged: list[dict] = []
            for interval in group:
                if merged and int(interval["first"]) <= int(merged[-1]["last"]) + 1:
                    _merge_interval(merged[-1], interval)
                else:
                    merged.append(interval)
            merged.sort(key=lambda item: (
                int(item["tier"]), -int(item["score"]), int(item["first"]), int(item["last"]),
            ))
            if len(merged) > MAX_INTERVALS_PER_FILE:
                self._omit(
                    "interval_limit", path=path,
                    count=len(merged) - MAX_INTERVALS_PER_FILE,
                )
                merged = merged[:MAX_INTERVALS_PER_FILE]
            intervals[path] = merged
        return intervals

    def _long_line_pieces(self, line: Mapping[str, object]) -> list[dict[str, object]]:
        text = str(line["text"])
        ending_bytes = len(str(line["ending"]).encode("ascii"))
        content_budget = EXCERPT_CHUNK_BYTES - ending_bytes
        pieces: list[dict[str, object]] = []
        char_start = 0
        byte_start = int(line["start"])
        byte_position = byte_start
        current_bytes = 0
        number = int(line["number"])

        def emit(char_end: int, end: int, last: bool) -> None:
            nonlocal char_start, byte_start, byte_position, current_bytes
            if char_end == char_start:
                return
            pieces.append({
                "start": byte_start, "end": end,
                "line_start": number, "line_end": number,
                "column_start": char_start + 1, "column_end": char_end,
                "complete_line": False, "line_ending_included": last,
            })
            char_start = char_end
            byte_start = end
            byte_position = end
            current_bytes = 0

        for index, char in enumerate(text):
            size = len(char.encode("utf-8"))
            if current_bytes and current_bytes + size > content_budget:
                emit(index, byte_position, False)
            current_bytes += size
            byte_position += size
        emit(len(text), int(line["end"]), True)
        return pieces

    def _interval_pieces(self, info: Mapping[str, object], interval: Mapping[str, object]) -> list[dict[str, object]]:
        lines = info["lines"]
        assert isinstance(lines, list)
        first = int(interval["first"])
        last = int(interval["last"])
        if first < 1 or last < first or last > len(lines):
            raise ValueError(
                f"L6 interval is outside the original source: {info['entry']['path']} {first}:{last}"
            )
        pieces: list[dict[str, object]] = []
        for line in lines[first - 1:last]:
            size = int(line["end"]) - int(line["start"])
            if size > EXCERPT_CHUNK_BYTES:
                pieces.extend(self._long_line_pieces(line))
            elif size > 0:
                pieces.append({
                    "start": int(line["start"]), "end": int(line["end"]),
                    "line_start": int(line["number"]), "line_end": int(line["number"]),
                    "complete_line": True,
                })
        grouped: list[dict[str, object]] = []
        for piece in pieces:
            if not piece["complete_line"]:
                grouped.append(piece)
                continue
            if grouped and grouped[-1]["complete_line"]:
                prior = grouped[-1]
                if int(piece["end"]) - int(prior["start"]) <= EXCERPT_CHUNK_BYTES:
                    prior["end"] = piece["end"]
                    prior["line_end"] = piece["line_end"]
                    continue
            grouped.append(dict(piece))
        return grouped

    def _excerpts(self, intervals: Mapping[str, list[dict]]) -> list[dict]:
        unique: dict[tuple[str, int, int], dict] = {}
        for path in sorted(intervals):
            info = self.info[path]
            if info["lines"] is None:
                continue
            data = self.sources[path]
            for interval in intervals[path]:
                for piece in self._interval_pieces(info, interval):
                    start = int(piece["start"])
                    end = int(piece["end"])
                    if end <= start:
                        continue
                    key = (path, start, end)
                    prior = unique.get(key)
                    if prior is not None:
                        _merge_interval(prior["_interval"], interval)
                        continue
                    record: dict[str, object] = {
                        "type": "excerpt",
                        "id": _identifier("l6x:", {"path": path, "byte_start": start, "byte_end": end}),
                        "path": path,
                        "line_start": int(piece["line_start"]), "line_end": int(piece["line_end"]),
                        "byte_start": start, "byte_end": end,
                        "complete_line": bool(piece["complete_line"]),
                        "text": data[start:end].decode("utf-8", errors="strict"),
                        "excerpt_sha256": _sha(data[start:end]),
                        "source_sha256": self.entries[path]["sha256"],
                        "source_verification": "VERIFIED_ORIGINAL_BYTE_SLICE",
                        "relevance": "HEURISTIC_NOT_VERIFIED",
                        "priority_tier": "DIRECT_TASK_MATCH" if int(interval["tier"]) == 0 else "GRAPH_EXPANSION",
                        "score": int(interval["score"]),
                        "reasons": sorted(interval["reasons"]),
                        "seed_ids": sorted(interval["seed_ids"]),
                        "symbol_ids": sorted(interval["symbol_ids"]),
                        "relation_ids": sorted(interval["relation_ids"])[:MAX_RELATIONS_PER_EXCERPT],
                        "relation_omitted": max(0, len(interval["relation_ids"]) - MAX_RELATIONS_PER_EXCERPT),
                        "_interval": interval,
                    }
                    if "column_start" in piece:
                        record["column_start"] = int(piece["column_start"])
                        record["column_end"] = int(piece["column_end"])
                        record["line_ending_included"] = bool(piece["line_ending_included"])
                    if record["text"].encode("utf-8") != data[start:end]:
                        raise ValueError(f"L6 excerpt byte verification failed: {path}")
                    unique[key] = record
        records = list(unique.values())
        for record in records:
            interval = record["_interval"]
            assert isinstance(interval, dict)
            record["priority_tier"] = (
                "DIRECT_TASK_MATCH" if int(interval["tier"]) == 0 else "GRAPH_EXPANSION"
            )
            record["score"] = int(interval["score"])
            record["reasons"] = sorted(interval["reasons"])
            record["seed_ids"] = sorted(interval["seed_ids"])
            record["symbol_ids"] = sorted(interval["symbol_ids"])
            record["relation_ids"] = sorted(interval["relation_ids"])[:MAX_RELATIONS_PER_EXCERPT]
            record["relation_omitted"] = max(
                0, len(interval["relation_ids"]) - MAX_RELATIONS_PER_EXCERPT,
            )
        records.sort(key=lambda item: (
            0 if item["priority_tier"] == "DIRECT_TASK_MATCH" else 1,
            -int(item["score"]), str(item["path"]), int(item["byte_start"]),
            int(item["byte_end"]), str(item["id"]),
        ))
        if len(records) > MAX_EXCERPT_UNITS:
            self._omit("excerpt_unit_limit", count=len(records) - MAX_EXCERPT_UNITS)
            records = records[:MAX_EXCERPT_UNITS]
        for rank, record in enumerate(records, 1):
            record["selection_rank"] = rank
            interval = record.pop("_interval")
            assert isinstance(interval, dict)
            if record["relation_omitted"]:
                self._omit(
                    "excerpt_relation_limit", path=str(record["path"]),
                    count=int(record["relation_omitted"]), excerpt_id=str(record["id"]),
                )
        return records

    def build(self) -> tuple[dict, list[dict]]:
        self._scan()
        direct = self._direct_files()
        seeds = self._seed_targets(direct)
        nodes, relations, frontier = self._expand(seeds)
        intervals = self._intervals(direct, nodes, relations)
        excerpts = self._excerpts(intervals)
        relation_items: list[dict] = []
        ordered_relations = sorted(relations.values(), key=lambda edge: (
            0 if edge["resolution"] == "unresolved" or edge["relation"] in _DYNAMIC_RELATIONS else 1,
            int(edge.get("traversal_depth", 0)), str(edge["path"]), int(edge["line"]),
            int(edge["column"]), str(edge["id"]),
        ))
        if len(ordered_relations) > MAX_RELATION_ITEMS:
            self._omit("relation_item_limit", count=len(ordered_relations) - MAX_RELATION_ITEMS)
            ordered_relations = ordered_relations[:MAX_RELATION_ITEMS]
        for edge in ordered_relations:
            record = dict(edge)
            record["type"] = "relation"
            record["relevance"] = "STATIC_EVIDENCE_NOT_COMPLETENESS"
            relation_items.append(record)
        grouped_omissions: dict[bytes, dict] = {}
        for record in self.omissions:
            base = {key: value for key, value in record.items() if key != "count"}
            key = _canonical(base)
            prior = grouped_omissions.get(key)
            if prior is None:
                grouped_omissions[key] = {**base, "count": int(record["count"])}
            else:
                prior["count"] = int(prior["count"]) + int(record["count"])
        ordered_omissions = [grouped_omissions[key] for key in sorted(grouped_omissions)]
        if len(ordered_omissions) > MAX_OMISSION_ITEMS:
            omitted = ordered_omissions[MAX_OMISSION_ITEMS:]
            ordered_omissions = ordered_omissions[:MAX_OMISSION_ITEMS]
            ordered_omissions.append({
                "reason": "omission_item_limit",
                "count": sum(int(record["count"]) for record in omitted),
            })
        omission_items: list[dict] = []
        omission_counts: dict[str, int] = {}
        for record in ordered_omissions:
            item = dict(record)
            item["type"] = "omission"
            item["id"] = _identifier("l6o:", item)
            item["relevance"] = "EXPLICIT_SELECTION_LIMIT"
            omission_items.append(item)
            reason = str(item["reason"])
            omission_counts[reason] = omission_counts.get(reason, 0) + int(item["count"])
        items = [*excerpts, *relation_items, *omission_items]
        states = {"resolved": 0, "candidate": 0, "unresolved": 0}
        for edge in relations.values():
            states[str(edge["resolution"])] += 1
        dynamic_total = sum(edge["relation"] in _DYNAMIC_RELATIONS for edge in relations.values())
        non_text = sorted(path for path, info in self.info.items() if info["lines"] is None)
        warnings = [
            "Task matching is heuristic; relevance is not semantically verified.",
            "Original byte slices verify excerpts, not completeness or dependency absence.",
        ]
        if self.graph.get("partial"):
            warnings.append("The L5 graph is partial.")
        if self.graph.get("truncated"):
            warnings.append("The L5 graph is truncated.")
        if frontier:
            warnings.append("Graph depth is limited; stable frontier identifiers are provided.")
        if omission_counts:
            warnings.append("Selection limits caused explicit omissions.")
        if not direct:
            warnings.append("No task term matched paths, symbols or original source lexical content.")
        frontier_ids = sorted(frontier)
        result: dict[str, object] = {
            "schema": SCHEMA,
            "operation": "context",
            "level": "L6",
            "analyzer_version": ANALYZER_VERSION,
            "implementation": "DETERMINISTIC_TASK_CONTEXT_ASSEMBLY",
            "task": self.task,
            "task_terms": list(self.terms),
            "priority_model": "DIRECT_BEFORE_GRAPH_THEN_SCORE_PATH_INTERVAL_ID",
            "direction": self.direction,
            "depth": self.depth,
            "context_lines": self.context_lines,
            "relations_filter": list(self.relations),
            "selection": {
                "mode": "EXPLICIT_STABLE_TARGET" if self.explicit_targets else "HEURISTIC_TASK_MATCH",
                "explicit_target_ids": [str(target["id"]) for target in self.explicit_targets],
                "direct_files": len(direct),
                "direct_file_paths": direct,
                "unranked_files": sum(int(info["score"]) == 0 for info in self.info.values()),
                "graph_seed_targets": len(seeds),
                "graph_nodes": len(nodes),
                "graph_relations": len(relations),
                "excerpt_units": len(excerpts),
                "relation_items": len(relation_items),
                "non_text_files": non_text[:MAX_FRONTIER_IDS],
                "non_text_file_total": len(non_text),
                "source_bytes_scanned": sum(len(data) for data in self.sources.values()),
                "frontier_total": len(frontier_ids),
                "frontier_ids": frontier_ids[:MAX_FRONTIER_IDS],
                "frontier": [
                    {
                        key: value for key, value in nodes[identifier].items()
                        if key in {
                            "id", "type", "path", "depth", "kind", "name",
                            "qualified_name", "line_start", "line_end",
                        }
                    }
                    for identifier in frontier_ids[:MAX_FRONTIER_IDS]
                ],
                "frontier_omitted": max(0, len(frontier_ids) - MAX_FRONTIER_IDS),
                "depth_limited": bool(frontier),
                "omission_counts": dict(sorted(omission_counts.items())),
            },
            "evidence": {
                "completeness": "NOT_GUARANTEED",
                "relevance": "HEURISTIC_NOT_VERIFIED",
                "source_verification": "VERIFIED_ORIGINAL_BYTE_SLICE",
                "index_association": "VERIFIED_AGAINST_MANIFEST_L4_AND_L5",
                "structure_coverage": self.structure["coverage"],
                "graph_coverage": self.graph["coverage"],
                "graph_storage": "PARTITIONED" if getattr(self.graph, "is_partitioned", False) else "MONOLITHIC",
                "graph_partial": self.graph["partial"],
                "graph_truncated": self.graph["truncated"],
                "dynamic_coverage": self.graph["dynamic_coverage"],
                "relation_states": states,
                "dynamic_relation_total": dynamic_total,
            },
            "limits": {
                "source_bytes": self.max_bytes,
                "direct_files": MAX_DIRECT_FILES,
                "graph_seeds": MAX_GRAPH_SEEDS,
                "graph_nodes": MAX_GRAPH_NODES,
                "graph_relations": MAX_GRAPH_RELATIONS,
                "intervals_per_file": MAX_INTERVALS_PER_FILE,
                "excerpt_units": MAX_EXCERPT_UNITS,
                "excerpt_chunk_bytes": EXCERPT_CHUNK_BYTES,
                "relation_items": MAX_RELATION_ITEMS,
                "omission_items": MAX_OMISSION_ITEMS,
            },
            "warnings": warnings,
            "items": items,
            "returned": len(items),
            "truncated": False,
            "complete": True,
            "truncation_reasons": [],
            "payload_scope": "SELECTIVE_SOURCE_VERIFIED",
            "source_payload_scope": "ORIGINAL_BYTE_SLICES",
        }
        return result, items


def build_task_context(
    *,
    task: str,
    sources: Mapping[str, bytes],
    structure: dict,
    graph: dict,
    direction: str = "both",
    depth: int = 1,
    relations: Iterable[str] = (),
    context_lines: int = 2,
    max_bytes: int = MAX_SCAN_BYTES,
) -> tuple[dict, list[dict]]:
    """Build a deterministic plan; pagination is applied by cold_codec."""
    return _ContextBuilder(
        task=task, sources=sources, structure=structure, graph=graph,
        direction=direction, depth=depth, relations=tuple(relations),
        context_lines=context_lines, max_bytes=max_bytes,
    ).build()
