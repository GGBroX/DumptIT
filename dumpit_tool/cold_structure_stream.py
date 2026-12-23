"""Disk-backed streaming structural analysis for COLD/2 L4.

The legacy COLD/1 analyzer keeps its historical limits. This module removes
application-level source-size, symbol-count and line-length ceilings from the
COLD/2 path while preserving logical symbol identity and source locators.
"""
from __future__ import annotations

import __future__
import ast
import codecs
from collections import deque
import hashlib
import io
import itertools
import json
from pathlib import PurePosixPath
import re
import sqlite3
import tempfile
import tokenize
from typing import Callable, Iterator

from . import cold_structure as legacy

_CHUNK_BYTES = 1024 * 1024
_IDENTITY_DOMAIN = b"DUMP-COLD-L4-STREAM-IDENTITY/1\x00"
_JOIN_WORDS = {"else", "elif", "except", "finally"}
_SKIP_TOKENS = {tokenize.NL, tokenize.COMMENT}


class _PythonParseFailed(Exception):
    pass


class _Prepared:
    def __init__(
        self, total_lines: int, char_length: int, masked, invalid_braces: bool,
    ) -> None:
        self.total_lines = total_lines
        self.char_length = char_length
        self.masked = masked
        self.invalid_braces = invalid_braces

    def close(self) -> None:
        if self.masked is not None:
            self.masked.close()


def ensure_schema(connection: sqlite3.Connection) -> None:
    connection.execute(
        "CREATE TABLE line_map ("
        "line INTEGER PRIMARY KEY, char_offset INTEGER NOT NULL, byte_offset INTEGER NOT NULL)"
    )
    connection.execute(
        "CREATE INDEX line_map_by_char ON line_map(char_offset, line)"
    )
    connection.execute(
        "CREATE TABLE brace_pairs ("
        "opening INTEGER PRIMARY KEY, closing INTEGER NOT NULL) WITHOUT ROWID"
    )
    connection.execute(
        "CREATE TABLE python_blocks ("
        "start_line INTEGER PRIMARY KEY, end_line INTEGER NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE python_identities ("
        "key TEXT PRIMARY KEY, count INTEGER NOT NULL, seen INTEGER NOT NULL) WITHOUT ROWID"
    )
    connection.execute(
        "CREATE TABLE stream_candidates ("
        "seed INTEGER PRIMARY KEY AUTOINCREMENT, "
        "kind TEXT NOT NULL, name TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL, "
        "line_start INTEGER NOT NULL, line_end INTEGER NOT NULL, parent_seed INTEGER, "
        "recognition TEXT NOT NULL, evidence TEXT NOT NULL, confidence TEXT NOT NULL, "
        "range_kind TEXT NOT NULL, details TEXT NOT NULL, dedup_key TEXT NOT NULL UNIQUE, "
        "identity_key TEXT)"
    )
    connection.execute(
        "CREATE INDEX stream_candidates_by_parent ON stream_candidates("
        "parent_seed, line_start, line_end, kind, name, seed)"
    )


def cleanup(connection: sqlite3.Connection) -> None:
    connection.execute("DROP TABLE IF EXISTS stream_ordinals")
    connection.execute("DROP INDEX IF EXISTS stream_candidates_by_identity")
    for table in (
        "stream_candidates", "python_identities", "python_blocks", "brace_pairs", "line_map",
    ):
        connection.execute(f"DELETE FROM {table}")
    connection.execute("DELETE FROM sqlite_sequence WHERE name = 'stream_candidates'")


def _entry(path: str, size: int, sha256: str, language: str) -> dict:
    return {
        "path": path,
        "size": size,
        "sha256": sha256,
        "exportable": True,
        "indexable": False,
        "language": language,
        "analyzer": "none",
        "evidence": "none",
        "index_status": "not_indexed",
        "partial": False,
        "warnings": [],
        "completeness": "NOT_INDEXED",
        "symbol_count": 0,
    }


def _validate_source(raw) -> str | None:
    decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
    binary = False
    raw.seek(0)
    try:
        while True:
            chunk = raw.read(_CHUNK_BYTES)
            if not chunk:
                break
            text = decoder.decode(chunk, False)
            if not binary and legacy._binary_controls(text):
                binary = True
        decoder.decode(b"", True)
    except UnicodeDecodeError:
        return "non_utf8_source"
    finally:
        raw.seek(0)
    return "binary_control_characters" if binary else None


def _strip_eol(line: str) -> str:
    if line.endswith("\r\n"):
        return line[:-2]
    if line.endswith("\r") or line.endswith("\n"):
        return line[:-1]
    return line


class _IncrementalMask:
    """Apply the legacy lexical mask while carrying state across lines."""

    def __init__(self) -> None:
        self.state = "code"
        self.quote = ""
        self.escaped = False

    def mask(self, text: str) -> str:
        output = list(text)
        position = 0
        while position < len(text):
            char = text[position]
            following = text[position + 1] if position + 1 < len(text) else ""
            if self.state == "line_comment":
                if char in "\r\n":
                    self.state = "code"
                else:
                    output[position] = " "
            elif self.state == "block_comment":
                if char == "*" and following == "/":
                    output[position] = output[position + 1] = " "
                    position += 2
                    self.state = "code"
                    continue
                if char not in "\r\n":
                    output[position] = " "
            elif self.state == "string":
                if char not in "\r\n":
                    output[position] = " "
                if self.escaped:
                    self.escaped = False
                elif char == "\\":
                    self.escaped = True
                elif char == self.quote:
                    self.state = "code"
            else:
                if char == "/" and following == "/":
                    output[position] = output[position + 1] = " "
                    position += 2
                    self.state = "line_comment"
                    continue
                if char == "/" and following == "*":
                    output[position] = output[position + 1] = " "
                    position += 2
                    self.state = "block_comment"
                    continue
                if char in ("'", '"', "`"):
                    output[position] = " "
                    self.quote = char
                    self.escaped = False
                    self.state = "string"
            position += 1
        return "".join(output)


def _prepare(connection: sqlite3.Connection, raw, mask: bool) -> _Prepared:
    raw.seek(0)
    bom = raw.read(3) == b"\xef\xbb\xbf"
    raw.seek(0)
    masked = tempfile.TemporaryFile(prefix="dumpit-cold2-l4-mask-") if mask else None
    wrapper = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
    masker = _IncrementalMask()
    brace_stack: list[int] = []
    invalid_braces = False
    pairs_batch: list[tuple[int, int]] = []
    lines_batch: list[tuple[int, int, int]] = []
    char_offset = 0
    byte_offset = 0
    line_number = 0
    try:
        while True:
            line = wrapper.readline()
            if not line:
                break
            line_number += 1
            lines_batch.append((line_number, char_offset, byte_offset))
            if len(lines_batch) >= 1024:
                connection.executemany(
                    "INSERT INTO line_map(line, char_offset, byte_offset) VALUES (?, ?, ?)",
                    lines_batch,
                )
                lines_batch.clear()
            if masked is not None:
                masked_line = masker.mask(line)
                masked.write(masked_line.encode("utf-8"))
                for position, char in enumerate(masked_line):
                    absolute = char_offset + position
                    if char == "{":
                        brace_stack.append(absolute)
                    elif char == "}":
                        if brace_stack:
                            opening = brace_stack.pop()
                            pairs_batch.append((opening, absolute))
                            if len(pairs_batch) >= 1024:
                                connection.executemany(
                                    "INSERT INTO brace_pairs(opening, closing) VALUES (?, ?)",
                                    pairs_batch,
                                )
                                pairs_batch.clear()
                        else:
                            invalid_braces = True
            char_offset += len(line)
            byte_offset += len(line.encode("utf-8")) + (3 if line_number == 1 and bom else 0)
        if lines_batch:
            connection.executemany(
                "INSERT INTO line_map(line, char_offset, byte_offset) VALUES (?, ?, ?)",
                lines_batch,
            )
        if pairs_batch:
            connection.executemany(
                "INSERT INTO brace_pairs(opening, closing) VALUES (?, ?)", pairs_batch,
            )
        invalid_braces = invalid_braces or bool(brace_stack)
        if masked is not None:
            masked.flush()
            masked.seek(0)
        return _Prepared(line_number, char_offset, masked, invalid_braces)
    finally:
        wrapper.detach()
        raw.seek(0)


def _line_byte(connection: sqlite3.Connection, line: int, size: int, end: bool = False) -> int:
    if end:
        row = connection.execute(
            "SELECT byte_offset FROM line_map WHERE line = ?", (line + 1,),
        ).fetchone()
        return int(row[0]) if row is not None else size
    row = connection.execute(
        "SELECT byte_offset FROM line_map WHERE line = ?", (line,),
    ).fetchone()
    if row is None:
        raise ValueError("Symbol line is outside the streaming line map")
    return int(row[0])


def _line_at_char(connection: sqlite3.Connection, offset: int) -> int:
    row = connection.execute(
        "SELECT line FROM line_map WHERE char_offset <= ? ORDER BY char_offset DESC LIMIT 1",
        (offset,),
    ).fetchone()
    if row is None:
        raise ValueError("Brace offset is outside the streaming line map")
    return int(row[0])


def _locate(connection: sqlite3.Connection, record: dict, size: int) -> None:
    first = int(record["line_start"])
    last = int(record["line_end"])
    record["byte_start"] = _line_byte(connection, first, size)
    record["byte_end"] = _line_byte(connection, last, size, end=True)


def _python_spans(connection: sqlite3.Connection, raw, total_lines: int) -> None:
    raw.seek(0)
    wrapper = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
    current_start: int | None = None
    current_end: int | None = None
    depth = 0
    line_complete = True
    decorator = False
    try:
        for token in tokenize.generate_tokens(wrapper.readline):
            kind = token.type
            value = token.string
            if kind == tokenize.INDENT:
                depth += 1
                line_complete = False
                continue
            if kind == tokenize.DEDENT:
                depth = max(0, depth - 1)
                if depth == 0:
                    line_complete = True
                continue
            if kind in _SKIP_TOKENS:
                continue
            if kind == tokenize.ENDMARKER:
                break
            if kind == tokenize.NEWLINE:
                if depth == 0:
                    line_complete = True
                continue
            line, column = token.start
            top_level = depth == 0 and column == 0
            joined = value in _JOIN_WORDS
            if (
                top_level and line_complete and current_start is not None
                and not decorator and not joined
            ):
                connection.execute(
                    "INSERT INTO python_blocks(start_line, end_line) VALUES (?, ?)",
                    (current_start, current_end),
                )
                current_start = None
                current_end = None
            if current_start is None:
                current_start = line
            current_end = token.end[0]
            if top_level and value == "@" and not decorator:
                decorator = True
            elif decorator and top_level and value in {"async", "def", "class"}:
                decorator = False
            line_complete = False
        if current_start is not None:
            connection.execute(
                "INSERT INTO python_blocks(start_line, end_line) VALUES (?, ?)",
                (current_start, current_end),
            )
    finally:
        wrapper.detach()
        raw.seek(0)


def _python_blocks(connection: sqlite3.Connection, raw) -> Iterator[tuple[int, str]]:
    raw.seek(0)
    wrapper = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
    cursor = connection.execute(
        "SELECT start_line, end_line FROM python_blocks ORDER BY start_line"
    )
    span = cursor.fetchone()
    parts: list[str] = []
    try:
        for line_number, line in enumerate(wrapper, 1):
            if span is None:
                break
            start, end = int(span[0]), int(span[1])
            if line_number < start:
                continue
            if line_number > end:
                raise ValueError("Python streaming blocks are not sequential")
            parts.append(line)
            if line_number == end:
                yield start, "".join(parts)
                parts = []
                span = cursor.fetchone()
        if span is not None:
            raise ValueError("Python streaming block exceeds the source line map")
    finally:
        cursor.close()
        wrapper.detach()
        raw.seek(0)


def _compile_block(text: str, path: str, flags: int) -> ast.AST:
    return compile(
        text, path, "exec", ast.PyCF_ONLY_AST | flags, dont_inherit=True,
    )


def _advance_future(tree: ast.AST, flags: int, allowed: bool, docstring: bool) -> tuple[int, bool, bool]:
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if not allowed:
                raise SyntaxError("from __future__ imports must occur at the beginning of the file")
            for alias in node.names:
                feature = getattr(__future__, alias.name, None)
                if feature is None:
                    raise SyntaxError(f"unknown future feature: {alias.name}")
                flags |= feature.compiler_flag
            docstring = False
            continue
        if (
            docstring and isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        ):
            docstring = False
            continue
        allowed = False
        docstring = False
    return flags, allowed, docstring


def _scan_python_block(
    text: str, path: str, start_line: int, flags: int,
) -> tuple[list[dict], ast.AST]:
    try:
        tree = _compile_block(text, path, flags)
    except (SyntaxError, ValueError, RecursionError, tokenize.TokenError) as error:
        raise _PythonParseFailed from error
    candidates, warnings = legacy._python_scan(
        text, path, enforce_symbol_limit=False, tree=tree,
    )
    if warnings:
        raise _PythonParseFailed
    offset = start_line - 1
    for candidate in candidates:
        candidate["line_start"] += offset
        candidate["line_end"] += offset
    return candidates, tree


def _module_candidate(path: str, total_lines: int, recognition: str = "python_ast") -> dict:
    heuristic = recognition != "python_ast"
    return {
        "kind": "module",
        "name": PurePosixPath(path).name,
        "start": 0,
        "end": 0,
        "line_start": 1,
        "line_end": total_lines,
        "parent": None,
        "recognition": recognition,
        "evidence": "heuristic" if heuristic else "structural",
        "confidence": "medium" if heuristic else "high",
        "range_kind": "file" if heuristic else "ast_node",
        "details": {},
    }


def _candidate_keys(candidates: list[dict], module_key: str) -> list[str | None]:
    memo: dict[int, str] = {}

    def compute(index: int) -> str:
        if index in memo:
            return memo[index]
        candidate = candidates[index]
        parent = candidate["parent"]
        if parent is None or candidates[parent]["kind"] == "module":
            parent_key = module_key
        else:
            parent_key = compute(parent)
        raw = [
            parent_key, candidate["kind"], candidate["name"], candidate["line_start"],
            candidate["line_end"], candidate["recognition"], candidate["details"],
        ]
        value = hashlib.sha256(_IDENTITY_DOMAIN + legacy._canonical(raw)).hexdigest()
        memo[index] = value
        return value

    result: list[str | None] = []
    for index, candidate in enumerate(candidates):
        result.append(None if candidate["kind"] == "module" else compute(index))
    return result


def _root_key(candidate: dict) -> str:
    raw = [
        None, candidate["kind"], candidate["name"], candidate["line_start"],
        candidate["line_end"], candidate["recognition"], candidate["details"],
    ]
    return hashlib.sha256(_IDENTITY_DOMAIN + legacy._canonical(raw)).hexdigest()


def _is_python_class_block(text: str) -> bool:
    """Recognize a top-level class statement without constructing its AST."""
    depth = 0
    decorator = False
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            kind = token.type
            if kind == tokenize.INDENT:
                depth += 1
                continue
            if kind == tokenize.DEDENT:
                depth = max(0, depth - 1)
                continue
            if kind in _SKIP_TOKENS or kind in {tokenize.NEWLINE, tokenize.ENDMARKER}:
                continue
            _line, column = token.start
            if depth != 0 or column != 0:
                continue
            value = token.string
            if value == "@":
                decorator = True
                continue
            if decorator and value not in {"async", "def", "class"}:
                continue
            return value == "class"
    except (SyntaxError, tokenize.TokenError):
        return False
    return False


def _python_class_member_spans(text: str) -> Iterator[tuple[int, int, int]]:
    """Yield direct class-member line spans and their indentation column."""
    depth = 0
    indent_column: int | None = None
    current_start: int | None = None
    current_end: int | None = None
    line_complete = True
    decorator = False
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        kind = token.type
        value = token.string
        if kind == tokenize.INDENT:
            depth += 1
            if depth == 1 and indent_column is None:
                indent_column = token.end[1]
            line_complete = False
            continue
        if kind == tokenize.DEDENT:
            depth = max(0, depth - 1)
            if depth <= 1:
                line_complete = True
            continue
        if kind in _SKIP_TOKENS:
            continue
        if kind == tokenize.ENDMARKER:
            break
        if kind == tokenize.NEWLINE:
            if depth <= 1:
                line_complete = True
            continue
        line, column = token.start
        direct = depth == 1 and column == indent_column
        joined = value in _JOIN_WORDS
        if (
            direct and line_complete and current_start is not None
            and not decorator and not joined
        ):
            assert indent_column is not None and current_end is not None
            yield current_start, current_end, indent_column
            current_start = None
            current_end = None
        if direct and current_start is None:
            current_start = line
        if current_start is not None:
            current_end = token.end[0]
        if direct and value == "@" and not decorator:
            decorator = True
        elif decorator and direct and value in {"async", "def", "class"}:
            decorator = False
        line_complete = False
    if current_start is not None:
        assert indent_column is not None and current_end is not None
        yield current_start, current_end, indent_column


def _python_fragments(
    text: str,
    path: str,
    start_line: int,
    flags: int,
    module: dict,
    flag_state: list[int] | None = None,
) -> Iterator[tuple[list[dict], ast.AST, int | None, bool, int]]:
    """Split a top-level class into a header and one synthetic unit per member.

    Each member is compiled inside a synthetic class so legacy parenting and
    method recognition remain unchanged. The synthetic module and class roots
    are replaced by the real roots before identity computation and finalization.
    The boolean in the yielded tuple suppresses the repeated class root. The
    final integer is the line delta needed to normalize fragment AST positions.
    Optional mutable flag state lets graph analysis propagate future flags between
    class-member fragments without changing the L4 structure analysis contract.
    """
    def active_flags() -> int:
        return flags if flag_state is None else flag_state[0]

    if not _is_python_class_block(text):
        candidates, tree = _scan_python_block(text, path, start_line, active_flags())
        yield candidates, tree, None, False, start_line - 1
        return
    spans = _python_class_member_spans(text)
    first = next(spans, None)
    if first is None:
        candidates, tree = _scan_python_block(text, path, start_line, active_flags())
        yield candidates, tree, None, False, start_line - 1
        return
    lines = text.splitlines(keepends=True)
    first_start, _first_end, column = first
    indentation = lines[first_start - 1][:column]
    header = "".join(lines[:first_start - 1]) + indentation + "pass\n"
    candidates, tree = _scan_python_block(header, path, start_line, active_flags())
    module_index = next(
        index for index, candidate in enumerate(candidates)
        if candidate["kind"] == "module"
    )
    class_index = next(
        index for index, candidate in enumerate(candidates)
        if candidate["kind"] == "class" and candidate["parent"] == module_index
    )
    candidates[class_index]["line_end"] = start_line + len(lines) - 1
    actual_class = candidates[class_index]
    yield candidates, tree, None, False, start_line - 1

    for member_start, member_end, _column in itertools.chain((first,), spans):
        absolute_start = start_line + member_start - 1
        member = "".join(lines[member_start - 1:member_end])
        wrapped = "class _DUMPIT_STREAM_CONTAINER:\n" + member
        candidates, tree = _scan_python_block(
            wrapped, path, absolute_start - 1, active_flags(),
        )
        module_index = next(
            index for index, candidate in enumerate(candidates)
            if candidate["kind"] == "module"
        )
        container_index = next(
            index for index, candidate in enumerate(candidates)
            if candidate["kind"] == "class"
            and candidate["name"] == "_DUMPIT_STREAM_CONTAINER"
            and candidate["parent"] == module_index
        )
        candidates[module_index] = dict(module)
        replacement = dict(actual_class)
        replacement["parent"] = module_index
        candidates[container_index] = replacement
        yield candidates, tree, container_index, True, absolute_start - 2


def _emit_python_record(
    connection: sqlite3.Connection,
    record: dict,
    *,
    path: str,
    size: int,
    ordinal: int,
    depth: int,
    emit: Callable[[dict], None],
) -> None:
    record["ordinal"] = ordinal
    record["depth"] = depth
    _locate(connection, record, size)
    emit(record)


def _python(
    connection: sqlite3.Connection,
    path: str,
    raw,
    size: int,
    total_lines: int,
    emit: Callable[[dict], None],
) -> int:
    if total_lines == 0:
        return 0
    module = _module_candidate(path, total_lines)
    module_key = _root_key(module)
    flags = 0
    future_allowed = True
    docstring = True
    try:
        _python_spans(connection, raw, total_lines)
    except (SyntaxError, tokenize.TokenError) as error:
        raise _PythonParseFailed from error
    for start, text in _python_blocks(connection, raw):
        for candidates, tree, class_root, skip_class, _line_offset in _python_fragments(
            text, path, start, flags, module,
        ):
            try:
                flags, future_allowed, docstring = _advance_future(
                    tree, flags, future_allowed, docstring,
                )
            except SyntaxError as error:
                raise _PythonParseFailed from error
            keys = _candidate_keys(candidates, module_key)
            for index, key in enumerate(keys):
                if key is None or (skip_class and index == class_root):
                    continue
                connection.execute(
                    "INSERT INTO python_identities(key, count, seen) VALUES (?, 1, 0) "
                    "ON CONFLICT(key) DO UPDATE SET count = count + 1",
                    (key,),
                )

    connection.execute("UPDATE python_identities SET seen = 0")
    module_record = legacy._finalize(path, [dict(module)], disambiguate=False)[0]
    _emit_python_record(
        connection, module_record, path=path, size=size, ordinal=0, depth=0, emit=emit,
    )
    ordinal = 1
    flags = 0
    future_allowed = True
    docstring = True
    for start, text in _python_blocks(connection, raw):
        depths = {module_record["id"]: 0}
        for candidates, tree, class_root, skip_class, _line_offset in _python_fragments(
            text, path, start, flags, module,
        ):
            try:
                flags, future_allowed, docstring = _advance_future(
                    tree, flags, future_allowed, docstring,
                )
            except SyntaxError as error:
                raise _PythonParseFailed from error
            keys = _candidate_keys(candidates, module_key)
            for index, key in enumerate(keys):
                if key is None or (skip_class and index == class_root):
                    continue
                row = connection.execute(
                    "UPDATE python_identities SET seen = seen + 1 WHERE key = ? "
                    "RETURNING count, seen",
                    (key,),
                ).fetchone()
                if row is None:
                    raise ValueError("Python streaming identity is missing")
                if int(row[0]) > 1:
                    details = dict(candidates[index]["details"])
                    details["declaration_ordinal"] = int(row[1])
                    candidates[index]["details"] = details
            module_index = next(
                index for index, candidate in enumerate(candidates)
                if candidate["kind"] == "module"
            )
            candidates[module_index] = dict(module)
            records = legacy._finalize(path, candidates, disambiguate=False)
            if not records or records[0]["id"] != module_record["id"]:
                raise ValueError("Python streaming module identity differs")
            if skip_class:
                if len(records) < 2 or records[1]["id"] not in depths:
                    raise ValueError("Python streaming class identity differs")
                selected = records[2:]
            else:
                selected = records[1:]
            for record in selected:
                container = record["container_id"]
                depth = 0 if container is None else depths[container] + 1
                depths[record["id"]] = depth
                _emit_python_record(
                    connection, record, path=path, size=size,
                    ordinal=ordinal, depth=depth, emit=emit,
                )
                ordinal += 1
    return ordinal


class _LookaheadLines:
    def __init__(self, stream) -> None:
        self.stream = stream
        self.pending: deque[tuple[int, str]] = deque()
        self.next_offset = 0
        self.exhausted = False

    def _read_stream(self) -> tuple[int, str] | None:
        if self.exhausted:
            return None
        line = self.stream.readline()
        if not line:
            self.exhausted = True
            return None
        item = (self.next_offset, line)
        self.next_offset += len(line)
        return item

    def read(self) -> tuple[int, str] | None:
        if self.pending:
            return self.pending.popleft()
        return self._read_stream()

    def peek(self, index: int = 0) -> tuple[int, str] | None:
        if index < 0:
            raise ValueError("Lookahead index must be non-negative")
        while len(self.pending) <= index and not self.exhausted:
            item = self._read_stream()
            if item is None:
                break
            self.pending.append(item)
        return self.pending[index] if index < len(self.pending) else None


def _opening_brace(
    connection: sqlite3.Connection,
    reader: _LookaheadLines,
    current_absolute: int,
    current_line: str,
    position: int,
) -> tuple[int | None, int | None]:
    limit = position + legacy.MAX_CANDIDATE_LOOKAHEAD
    newline_count = 0
    absolute = position
    line = current_line
    column = position - current_absolute
    lookahead = 0
    while True:
        while column < len(line):
            if absolute >= limit:
                return None, None
            char = line[column]
            if char == "{":
                row = connection.execute(
                    "SELECT closing FROM brace_pairs WHERE opening = ?", (absolute,),
                ).fetchone()
                return absolute, None if row is None else int(row[0])
            if char in ";}=":
                return None, None
            if char in "\r\n":
                newline_count += 1
                if newline_count > 2:
                    return None, None
            absolute += 1
            column += 1
        item = reader.peek(lookahead)
        lookahead += 1
        if item is None:
            return None, None
        absolute, line = item
        column = 0


def _insert_candidate(
    connection: sqlite3.Connection,
    *,
    kind: str,
    name: str,
    start: int,
    end: int,
    line_start: int,
    line_end: int,
    recognition: str,
    evidence: str,
    confidence: str,
    range_kind: str,
    details: dict,
) -> None:
    dedup = legacy._canonical([kind, name, line_start, line_end, range_kind]).decode("utf-8")
    connection.execute(
        "INSERT OR IGNORE INTO stream_candidates("
        "kind, name, start, end, line_start, line_end, recognition, evidence, "
        "confidence, range_kind, details, dedup_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            kind, name, start, end, line_start, line_end, recognition, evidence,
            confidence, range_kind, legacy._canonical(details).decode("utf-8"), dedup,
        ),
    )


def _scan_brace_candidates(
    connection: sqlite3.Connection,
    path: str,
    language: str,
    raw,
    prepared: _Prepared,
) -> None:
    assert prepared.masked is not None
    raw.seek(0)
    prepared.masked.seek(0)
    original = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
    masked = io.TextIOWrapper(prepared.masked, encoding="utf-8", newline="")
    reader = _LookaheadLines(masked)
    absolute = 0
    line_number = 0

    def add(
        kind: str,
        name: str,
        start: int,
        match_end: int,
        line_start: int,
        current_absolute: int,
        current_line: str,
        parent: int | None = None,
        details: dict | None = None,
        force_line: bool = False,
        opening_info: tuple[int | None, int | None] | None = None,
    ) -> None:
        clean_name = name.replace("*", "").strip()
        if not clean_name or clean_name in legacy._CONTROL_WORDS:
            return
        opening, closing = (None, None) if force_line else (
            opening_info if opening_info is not None else _opening_brace(
                connection, reader, current_absolute, current_line, match_end,
            )
        )
        if closing is not None and opening is not None:
            end = closing + 1
            line_end = _line_at_char(connection, closing)
            range_kind = "heuristic_block"
            recognition = "lexical_brace"
            confidence = "medium"
        else:
            end = start
            line_end = line_start
            range_kind = "declaration_line"
            recognition = "lexical_pattern"
            confidence = "low"
        _insert_candidate(
            connection, kind=kind, name=clean_name, start=start, end=end,
            line_start=line_start, line_end=line_end, recognition=recognition,
            evidence="heuristic", confidence=confidence, range_kind=range_kind,
            details=details or {},
        )

    try:
        if prepared.total_lines:
            module = _module_candidate(path, prepared.total_lines, "lexical_pattern")
            _insert_candidate(
                connection, kind=module["kind"], name=module["name"], start=0,
                end=prepared.char_length, line_start=1, line_end=prepared.total_lines,
                recognition="lexical_pattern", evidence="heuristic", confidence="medium",
                range_kind="file", details={},
            )
        while True:
            original_line = original.readline()
            masked_item = reader.read()
            if not original_line or masked_item is None:
                if bool(original_line) != (masked_item is not None):
                    raise ValueError("Original and masked streaming lines differ")
                break
            current_absolute, current_line = masked_item
            if current_absolute != absolute:
                raise ValueError("Original and masked character offsets differ")
            line_number += 1
            original_content = _strip_eol(original_line)
            line = _strip_eol(current_line)
            match = legacy._CLASS_RE.search(line)
            if match:
                add(
                    match.group(1), match.group(2), absolute + match.start(2),
                    absolute + match.end(2), line_number, absolute, current_line,
                )
            match = legacy._NAMESPACE_RE.search(line)
            if match:
                add(
                    "namespace", match.group(1), absolute + match.start(1),
                    absolute + match.end(1), line_number, absolute, current_line,
                )
            if language == "java":
                match = legacy._PACKAGE_RE.search(line)
                if match:
                    add(
                        "namespace", match.group(1), absolute + match.start(1),
                        absolute + match.end(1), line_number, absolute, current_line,
                        details={"declaration": "package"}, force_line=True,
                    )
            elif language == "go":
                match = legacy._GO_PACKAGE_RE.search(line)
                if match:
                    add(
                        "namespace", match.group(1), absolute + match.start(1),
                        absolute + match.end(1), line_number, absolute, current_line,
                        details={"declaration": "package"}, force_line=True,
                    )
            elif language == "rust":
                match = legacy._RUST_MOD_RE.search(line)
                if match:
                    add(
                        "namespace", match.group(1), absolute + match.start(1),
                        absolute + match.end(1), line_number, absolute, current_line,
                        details={"declaration": "module"},
                    )
            function_matches: list[tuple[re.Match[str], str]] = []
            if language in legacy._JAVASCRIPT:
                function_matches.extend((item, "function") for item in legacy._JS_FUNCTION_RE.finditer(line))
                function_matches.extend((item, "method") for item in legacy._JS_METHOD_RE.finditer(line))
                function_matches.extend((item, "function") for item in legacy._ARROW_RE.finditer(line))
            elif language == "go":
                function_matches.extend((item, "function") for item in legacy._GO_FUNCTION_RE.finditer(line))
            elif language == "rust":
                function_matches.extend((item, "function") for item in legacy._RUST_FUNCTION_RE.finditer(line))
            elif language in legacy._C_LIKE and not re.match(
                r"^\s*(?:return|throw|new|delete|await|yield)\b", line,
            ):
                function_matches.extend((item, "function") for item in legacy._C_FUNCTION_RE.finditer(line))
            seen_functions: set[tuple[str, int]] = set()
            for match, kind in function_matches:
                name = match.group(1)
                opening_info = _opening_brace(
                    connection, reader, absolute, current_line, absolute + match.end(),
                )
                opening = opening_info[0]
                key = (name, opening if opening is not None else absolute + match.start(1))
                if key in seen_functions:
                    continue
                seen_functions.add(key)
                add(
                    kind, name, absolute + match.start(1), absolute + match.end(),
                    line_number, absolute, current_line,
                    details={"pattern": "lexical_declaration"}, opening_info=opening_info,
                )
            imported = legacy._import_declaration(original_content, language)
            if imported and line.strip():
                add(
                    "import", imported, absolute, absolute + len(original_content),
                    line_number, absolute, current_line,
                    details={"declaration": "import"}, force_line=True,
                )
            constant = legacy._constant_declaration(line, language)
            if constant and line.strip():
                add(
                    "constant", constant, absolute, absolute + len(original_content),
                    line_number, absolute, current_line,
                    details={"declaration": "constant"}, force_line=True,
                )
            absolute += len(original_line)
    finally:
        original.detach()
        masked.detach()
        raw.seek(0)
        prepared.masked.seek(0)


def _assign_brace_parents(connection: sqlite3.Connection) -> int | None:
    module = connection.execute(
        "SELECT seed FROM stream_candidates WHERE kind = 'module' AND range_kind = 'file'",
    ).fetchone()
    if module is None:
        return None
    module_seed = int(module[0])
    cursor = connection.execute(
        "SELECT seed, kind, start, end, range_kind FROM stream_candidates "
        "ORDER BY start ASC, end DESC, kind ASC, name ASC, seed ASC"
    )
    active: list[tuple[int, str, int, int, str]] = []
    for row in cursor:
        seed, kind, start, end, range_kind = int(row[0]), row[1], int(row[2]), int(row[3]), row[4]
        active = [parent for parent in active if parent[3] >= start]
        if seed == module_seed:
            parent_seed = None
        else:
            best = None
            best_key = None
            for parent in active:
                parent_seed_value, _kind, parent_start, parent_end, _range = parent
                if (
                    parent_start <= start and parent_end >= end
                    and (parent_start < start or parent_end > end)
                ):
                    key = (parent_end - parent_start, -parent_start, parent_seed_value)
                    if best_key is None or key < best_key:
                        best = parent
                        best_key = key
            parent_seed = int(best[0]) if best is not None else module_seed
        connection.execute(
            "UPDATE stream_candidates SET parent_seed = ? WHERE seed = ?",
            (parent_seed, seed),
        )
        if kind in legacy._CONTAINER_KINDS and (
            range_kind not in ("declaration_line", "ast_node") or kind == "module"
        ):
            active.append((seed, kind, start, end, range_kind))
    cursor.close()
    return module_seed


def _prepare_brace_identities(connection: sqlite3.Connection) -> None:
    if connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'stream_ordinals'"
    ).fetchone():
        return
    cursor = connection.execute(
        "SELECT seed, parent_seed, kind, name, line_start, line_end, recognition, details "
        "FROM stream_candidates ORDER BY seed"
    )
    for row in cursor:
        raw = [row[1], row[2], row[3], row[4], row[5], row[6], json.loads(row[7])]
        key = hashlib.sha256(_IDENTITY_DOMAIN + legacy._canonical(raw)).hexdigest()
        connection.execute(
            "UPDATE stream_candidates SET identity_key = ? WHERE seed = ?", (key, row[0]),
        )
    cursor.close()
    connection.execute(
        "CREATE INDEX stream_candidates_by_identity ON stream_candidates(identity_key, seed)"
    )
    connection.execute(
        "CREATE TABLE stream_ordinals AS "
        "SELECT seed, COUNT(*) OVER (PARTITION BY identity_key) AS group_count, "
        "ROW_NUMBER() OVER (PARTITION BY identity_key ORDER BY seed) AS declaration_ordinal "
        "FROM stream_candidates"
    )
    connection.execute("CREATE UNIQUE INDEX stream_ordinals_by_seed ON stream_ordinals(seed)")


def _brace_children(connection: sqlite3.Connection, parent_seed: int | None):
    return connection.execute(
        "SELECT c.seed, c.kind, c.name, c.line_start, c.line_end, c.recognition, "
        "c.evidence, c.confidence, c.range_kind, c.details, "
        "o.group_count, o.declaration_ordinal "
        "FROM stream_candidates AS c JOIN stream_ordinals AS o ON o.seed = c.seed "
        "WHERE c.parent_seed IS ? "
        "ORDER BY c.line_start ASC, c.line_end ASC, c.kind ASC, c.name ASC, c.seed ASC",
        (parent_seed,),
    )


def _emit_brace_symbols(
    connection: sqlite3.Connection,
    path: str,
    size: int,
    emit: Callable[[dict], None],
) -> int:
    _prepare_brace_identities(connection)
    ordinal = 0
    emitted = 0
    stack = [(None, None, None, -1, _brace_children(connection, None))]
    active_seeds: set[int] = set()
    while stack:
        parent_seed, parent_id, parent_name, parent_depth, cursor = stack[-1]
        row = cursor.fetchone()
        if row is None:
            cursor.close()
            stack.pop()
            if parent_seed is not None:
                active_seeds.remove(parent_seed)
            continue
        seed = int(row[0])
        if seed in active_seeds:
            raise ValueError("Cycle in streaming structural index containment")
        kind, name = row[1], row[2]
        line_start, line_end = int(row[3]), int(row[4])
        recognition, evidence, confidence, range_kind = row[5], row[6], row[7], row[8]
        details = json.loads(row[9])
        if int(row[10]) > 1:
            details["declaration_ordinal"] = int(row[11])
        qualified = name if not parent_name else parent_name + "." + name
        identity = {
            "path": path,
            "kind": kind,
            "name": name,
            "qualified_name": qualified,
            "line_start": line_start,
            "line_end": line_end,
            "container_id": parent_id,
            "recognition": recognition,
        }
        identifier = legacy._symbol_identifier(identity, details)
        record = {
            "id": identifier,
            "path": path,
            "kind": kind,
            "name": name,
            "qualified_name": qualified,
            "line_start": line_start,
            "line_end": line_end,
            "container_id": parent_id,
            "recognition": recognition,
            "evidence": evidence,
            "confidence": confidence,
            "range_kind": range_kind,
        }
        record.update(details)
        depth = parent_depth + 1
        _emit_python_record(
            connection, record, path=path, size=size,
            ordinal=ordinal, depth=depth, emit=emit,
        )
        ordinal += 1
        emitted += 1
        active_seeds.add(seed)
        stack.append((seed, identifier, qualified, depth, _brace_children(connection, seed)))
    expected = connection.execute("SELECT COUNT(*) FROM stream_candidates").fetchone()[0]
    if emitted != int(expected):
        raise ValueError("Unconnected streaming structural index containment")
    return emitted


def _brace(
    connection: sqlite3.Connection,
    path: str,
    language: str,
    raw,
    size: int,
    prepared: _Prepared,
    emit: Callable[[dict], None],
) -> tuple[int, list[str]]:
    _scan_brace_candidates(connection, path, language, raw, prepared)
    if connection.execute("SELECT 1 FROM stream_candidates LIMIT 1").fetchone() is None:
        return 0, ["heuristic_analysis", "construct_coverage_limited"]
    _assign_brace_parents(connection)
    count = _emit_brace_symbols(connection, path, size, emit)
    warnings = ["heuristic_analysis", "construct_coverage_limited"]
    if prepared.invalid_braces:
        warnings.append("unbalanced_or_unmatched_braces")
    return count, warnings


def analyze(
    connection: sqlite3.Connection,
    path: str,
    raw,
    size: int,
    sha256: str,
    language: str,
    emit: Callable[[dict], None],
) -> dict:
    entry = _entry(path, size, sha256, language)
    if language == "unknown":
        entry["warnings"] = ["unsupported_language"]
        return entry
    warning = _validate_source(raw)
    if warning is not None:
        entry["warnings"] = [warning]
        return entry
    entry["indexable"] = True
    prepared: _Prepared | None = None
    try:
        prepared = _prepare(connection, raw, mask=language != "python")
        if language == "python":
            try:
                count = _python(connection, path, raw, size, prepared.total_lines, emit)
                warnings: list[str] = []
            except _PythonParseFailed:
                count = 0
                warnings = ["python_parse_failed"]
            entry.update({
                "analyzer": "python_ast",
                "evidence": "structural",
                "index_status": "partial" if warnings else "indexed",
                "partial": bool(warnings),
                "warnings": warnings,
                "completeness": "RECOGNIZED_CONSTRUCTS_ONLY",
                "symbol_count": count,
            })
            return entry
        count, warnings = _brace(connection, path, language, raw, size, prepared, emit)
        entry.update({
            "analyzer": "lexical_brace",
            "evidence": "heuristic",
            "index_status": "partial",
            "partial": True,
            "warnings": sorted(set(warnings)),
            "completeness": "RECOGNIZED_CONSTRUCTS_ONLY",
            "symbol_count": count,
        })
        return entry
    except (RecursionError, ValueError, MemoryError):
        entry["warnings"] = ["analysis_failed"]
        entry["symbol_count"] = 0
        return entry
    finally:
        if prepared is not None:
            prepared.close()
