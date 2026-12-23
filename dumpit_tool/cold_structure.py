"""Deterministic L4 structural indexes and data-only symbol selection.

Python uses the standard-library AST. Other supported languages use conservative
lexical patterns and matched braces. Heuristic results are always partial and
never replace or modify the original source payloads. No dependency graph is
constructed: imports are declarations only, leaving resolution to a later level.
"""
from __future__ import annotations

import ast
import bisect
import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Mapping

SCHEMA = "DUMP-COLD-L4-STRUCTURE/1"
ANALYZER_VERSION = "1.0.0"
MAX_INDEX_BYTES = 64 * 1024 * 1024
MAX_INDEXED_SOURCE_BYTES = 64 * 1024 * 1024
MAX_LINE_LENGTH = 4096
MAX_SYMBOLS_PER_FILE = 20000
MAX_CANDIDATE_LOOKAHEAD = 512

_LANGUAGES = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".cs": "csharp",
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp",
    ".go": "go", ".rs": "rust",
}
_JAVASCRIPT = {"javascript", "typescript"}
_C_LIKE = {"java", "csharp", "c", "cpp"}
_CONTAINER_KINDS = {"module", "namespace", "class", "struct", "interface", "enum", "trait", "function", "method"}
_CONTROL_WORDS = {
    "if", "for", "while", "switch", "catch", "with", "return", "throw", "new", "delete",
    "typeof", "instanceof", "sizeof", "alignof", "require", "assert", "print", "echo",
    "func", "function", "class", "struct", "interface", "enum", "trait", "namespace",
}
_CONSTANT_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
_IDENTIFIER = r"[A-Za-z_$][A-Za-z_0-9$]*"
_CLASS_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|export|default|abstract|final|sealed|static|unsafe|partial|pub)\s+)*"
    r"(class|struct|interface|enum|trait)\s+(" + _IDENTIFIER + r")"
)
_NAMESPACE_RE = re.compile(r"^\s*(?:pub\s+)?namespace\s+([A-Za-z_][A-Za-z_0-9]*(?:::[A-Za-z_][A-Za-z_0-9]*)*)")
_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z_0-9.]*)\s*;")
_GO_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z_0-9]*)\s*$")
_RUST_MOD_RE = re.compile(r"^\s*(?:pub\s+)?mod\s+([A-Za-z_][A-Za-z_0-9]*)")
_JS_FUNCTION_RE = re.compile(r"\b(?:async\s+)?function\s*\*?\s+(" + _IDENTIFIER + r")\s*\([^(){};]*\)")
_JS_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|async|get|set|override|abstract)\s+)*"
    r"(\*?\s*" + _IDENTIFIER + r")\s*\([^(){};]*\)\s*\{"
)
_ARROW_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(" + _IDENTIFIER + r")\s*=\s*"
    r"(?:async\s*)?(?:\([^(){};]*\)|" + _IDENTIFIER + r")\s*=>"
)
_GO_FUNCTION_RE = re.compile(r"\bfunc\s+(?:\([^(){};]*\)\s*)?(" + _IDENTIFIER + r")\s*\([^(){};]*\)")
_RUST_FUNCTION_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(" + _IDENTIFIER + r")\s*\([^(){};]*\)"
)
_C_FUNCTION_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|native|inline|virtual|"
    r"constexpr|consteval|explicit|export|async|override|sealed|unsafe|extern|register)\s+)*"
    r"(?:[A-Za-z_$][A-Za-z_0-9$:<>\[\],.&*?~]*\s+)+(" + _IDENTIFIER + r")\s*"
    r"\([^(){};]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:->[^{;]+)?"
)


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _line_starts(text: str) -> list[int]:
    starts = [0]
    position = 0
    while position < len(text):
        char = text[position]
        if char == "\r":
            position += 2 if position + 1 < len(text) and text[position + 1] == "\n" else 1
            starts.append(position)
        elif char == "\n":
            position += 1
            starts.append(position)
        else:
            position += 1
    return starts


def _line_count(text: str) -> int:
    if not text:
        return 0
    count = 1
    position = 0
    while position < len(text):
        char = text[position]
        if char == "\r":
            position += 2 if position + 1 < len(text) and text[position + 1] == "\n" else 1
            if position < len(text):
                count += 1
        elif char == "\n":
            position += 1
            if position < len(text):
                count += 1
        else:
            position += 1
    return count


def _physical_lines(text: str) -> list[tuple[int, str]]:
    """Return (byte-independent character offset, content) for CR/LF lines only."""
    lines: list[tuple[int, str]] = []
    start = 0
    position = 0
    while position < len(text):
        char = text[position]
        if char not in "\r\n":
            position += 1
            continue
        lines.append((start, text[start:position]))
        if char == "\r" and position + 1 < len(text) and text[position + 1] == "\n":
            position += 2
        else:
            position += 1
        start = position
    if start < len(text):
        lines.append((start, text[start:]))
    return lines


def _line_at(starts: list[int], offset: int) -> int:
    return bisect.bisect_right(starts, offset)


def _binary_controls(text: str) -> bool:
    return any(
        ord(char) == 0 or (ord(char) < 32 and char not in "\t\n\r\f") or 0x7F <= ord(char) <= 0x9F
        for char in text
    )


def _new_candidate(
    candidates: list[dict],
    *,
    kind: str,
    name: str,
    start: int,
    end: int,
    line_start: int,
    line_end: int,
    parent: int | None,
    recognition: str,
    evidence: str,
    confidence: str,
    range_kind: str,
    details: dict | None = None,
    enforce_symbol_limit: bool = True,
) -> int | None:
    if enforce_symbol_limit and len(candidates) >= MAX_SYMBOLS_PER_FILE:
        return None
    candidates.append({
        "kind": kind, "name": name, "start": start, "end": end,
        "line_start": line_start, "line_end": line_end, "parent": parent,
        "recognition": recognition, "evidence": evidence, "confidence": confidence,
        "range_kind": range_kind, "details": details or {},
    })
    return len(candidates) - 1


def _python_scan(
    text: str, path: str, *, enforce_symbol_limit: bool = True,
    tree: ast.AST | None = None,
) -> tuple[list[dict], list[str]]:
    try:
        if tree is None:
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return [], ["python_parse_failed"]
    starts = _line_starts(text)
    total_lines = _line_count(text)
    candidates: list[dict] = []
    truncated = False
    module = None
    if total_lines:
        module = _new_candidate(
            candidates, kind="module", name=PurePosixPath(path).name,
            start=0, end=len(text), line_start=1, line_end=total_lines, parent=None,
            recognition="python_ast", evidence="structural", confidence="high", range_kind="ast_node",
            enforce_symbol_limit=enforce_symbol_limit,
        )

    def add(node: ast.AST, kind: str, name: str, parent: int | None, details: dict | None = None) -> int | None:
        nonlocal truncated
        line_start = getattr(node, "lineno", None)
        line_end = getattr(node, "end_lineno", line_start)
        if type(line_start) is not int or type(line_end) is not int:
            truncated = True
            return None
        offset = starts[line_start - 1] if 0 < line_start <= len(starts) else 0
        result = _new_candidate(
            candidates, kind=kind, name=name, start=offset, end=offset,
            line_start=line_start, line_end=line_end, parent=parent,
            recognition="python_ast", evidence="structural", confidence="high",
            range_kind="ast_node", details=details,
            enforce_symbol_limit=enforce_symbol_limit,
        )
        if result is None:
            truncated = True
        return result

    def walk(node: ast.AST, parent: int | None, parent_kind: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if isinstance(child, ast.ClassDef):
                    kind = "class"
                else:
                    kind = "method" if parent_kind == "class" else "function"
                details = {"async": True} if isinstance(child, ast.AsyncFunctionDef) else {}
                index = add(child, kind, child.name, parent, details)
                walk(child, index, kind)
                continue
            if isinstance(child, ast.Import):
                for alias in child.names:
                    add(child, "import", alias.name, parent, {"alias": alias.asname} if alias.asname else {})
                continue
            if isinstance(child, ast.ImportFrom):
                module_name = "." * child.level + (child.module or "")
                for alias in child.names:
                    separator = "." if module_name and not module_name.endswith(".") and alias.name else ""
                    name = module_name + separator + alias.name
                    details = {"module": module_name}
                    if alias.asname:
                        details["alias"] = alias.asname
                    add(child, "import", name, parent, details)
                continue
            if isinstance(child, (ast.Assign, ast.AnnAssign)) and parent_kind in ("module", "class"):
                targets = child.targets if isinstance(child, ast.Assign) else [child.target]
                for target in targets:
                    if isinstance(target, ast.Name) and _CONSTANT_NAME.fullmatch(target.id):
                        add(child, "constant", target.id, parent)
            walk(child, parent, parent_kind)

    walk(tree, module, "module")
    limited = enforce_symbol_limit and (truncated or len(candidates) >= MAX_SYMBOLS_PER_FILE)
    warnings = ["symbol_limit_exceeded"] if limited else []
    return candidates, warnings


def _mask_noncode(text: str) -> str:
    """Blank comments and quoted contents while preserving every offset and line."""
    output = list(text)
    state = "code"
    quote = ""
    escaped = False
    position = 0
    while position < len(text):
        char = text[position]
        following = text[position + 1] if position + 1 < len(text) else ""
        if state == "line_comment":
            if char in "\r\n":
                state = "code"
            else:
                output[position] = " "
        elif state == "block_comment":
            if char == "*" and following == "/":
                output[position] = output[position + 1] = " "
                position += 2
                state = "code"
                continue
            if char not in "\r\n":
                output[position] = " "
        elif state == "string":
            if char not in "\r\n":
                output[position] = " "
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                state = "code"
        else:
            if char == "/" and following == "/":
                output[position] = output[position + 1] = " "
                position += 2
                state = "line_comment"
                continue
            if char == "/" and following == "*":
                output[position] = output[position + 1] = " "
                position += 2
                state = "block_comment"
                continue
            if char in ("'", '"', "`"):
                output[position] = " "
                quote = char
                escaped = False
                state = "string"
        position += 1
    return "".join(output)


def _brace_pairs(masked: str) -> tuple[dict[int, int], bool]:
    pairs: dict[int, int] = {}
    stack: list[int] = []
    invalid = False
    for position, char in enumerate(masked):
        if char == "{":
            stack.append(position)
        elif char == "}":
            if stack:
                opening = stack.pop()
                pairs[opening] = position
                pairs[position] = opening
            else:
                invalid = True
    return pairs, invalid or bool(stack)


def _opening_brace(masked: str, position: int, pairs: Mapping[int, int]) -> tuple[int | None, int | None]:
    newline_count = 0
    limit = min(len(masked), position + MAX_CANDIDATE_LOOKAHEAD)
    while position < limit:
        char = masked[position]
        if char == "{":
            return position, pairs.get(position)
        if char in ";}=":
            break
        if char in "\r\n":
            newline_count += 1
            if newline_count > 2:
                break
        position += 1
    return None, None


def _import_declaration(line: str, language: str) -> str | None:
    patterns: tuple[str, ...]
    if language in _JAVASCRIPT:
        patterns = (
            r"^\s*(?:import|export)\b.*?\bfrom\s*['\"]([^'\"]+)['\"]",
            r"^\s*import\s*['\"]([^'\"]+)['\"]",
            r"^\s*(?:(?:const|let|var)\s+" + _IDENTIFIER + r"\s*=\s*)?require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",
        )
    elif language == "java":
        patterns = (r"^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z_0-9.]*)",)
    elif language == "csharp":
        patterns = (r"^\s*using\s+([A-Za-z_][A-Za-z_0-9.]*)\s*;",)
    elif language in ("c", "cpp"):
        patterns = (r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]",)
    elif language == "go":
        patterns = (r"^\s*import\s+(?:[A-Za-z_][A-Za-z_0-9]*\s+)?\"([^\"]+)\"",)
    elif language == "rust":
        patterns = (r"^\s*(?:pub\s+)?use\s+([^;]+)",)
    else:
        return None
    for pattern in patterns:
        match = re.search(pattern, line)
        if match:
            return match.group(1).strip()
    return None


def _constant_declaration(line: str, language: str) -> str | None:
    if language in _JAVASCRIPT:
        pattern = r"^\s*(?:export\s+)?const\s+([A-Z][A-Z0-9_$]*)\s*="
    elif language in ("c", "cpp"):
        pattern = r"^\s*#\s*define\s+([A-Z][A-Z0-9_]*)\b"
    elif language == "go":
        pattern = r"^\s*const\s+([A-Z][A-Z0-9_]*)\b"
    elif language == "rust":
        pattern = r"^\s*(?:pub\s+)?(?:const|static)\s+(?:mut\s+)?([A-Z][A-Z0-9_]*)\b"
    else:
        pattern = r"^\s*(?=.*\b(?:static|final|const|constexpr|consteval)\b)(?=.*\b([A-Z][A-Z0-9_]*)\s*=).*\b([A-Z][A-Z0-9_]*)\s*="
    match = re.search(pattern, line)
    if not match:
        return None
    name = match.group(1)
    return name if _CONSTANT_NAME.fullmatch(name.replace("$", "_")) else None


def _heuristic_scan(text: str, path: str, language: str) -> tuple[list[dict], list[str]]:
    masked = _mask_noncode(text)
    pairs, invalid_braces = _brace_pairs(masked)
    starts = _line_starts(text)
    total_lines = _line_count(text)
    candidates: list[dict] = []
    warnings = ["heuristic_analysis", "construct_coverage_limited"]
    if invalid_braces:
        warnings.append("unbalanced_or_unmatched_braces")
    module = None
    if total_lines:
        module = _new_candidate(
            candidates, kind="module", name=PurePosixPath(path).name,
            start=0, end=len(text), line_start=1, line_end=total_lines, parent=None,
            recognition="lexical_pattern", evidence="heuristic", confidence="medium", range_kind="file",
        )

    def add(
        kind: str, name: str, start: int, match_end: int, line_start: int,
        parent: int | None = None, details: dict | None = None, force_line: bool = False,
    ) -> None:
        clean_name = name.replace("*", "").strip()
        if not clean_name or clean_name in _CONTROL_WORDS or len(candidates) >= MAX_SYMBOLS_PER_FILE:
            if len(candidates) >= MAX_SYMBOLS_PER_FILE and "symbol_limit_exceeded" not in warnings:
                warnings.append("symbol_limit_exceeded")
            return
        opening, closing = (None, None) if force_line else _opening_brace(masked, match_end, pairs)
        if closing is not None and opening is not None:
            end = closing + 1
            line_end = _line_at(starts, closing)
            range_kind = "heuristic_block"
            recognition = "lexical_brace"
            confidence = "medium"
        else:
            end = start
            line_end = line_start
            range_kind = "declaration_line"
            recognition = "lexical_pattern"
            confidence = "low"
        _new_candidate(
            candidates, kind=kind, name=clean_name, start=start, end=end,
            line_start=line_start, line_end=line_end, parent=parent,
            recognition=recognition, evidence="heuristic", confidence=confidence,
            range_kind=range_kind, details=details,
        )

    for line_start, (absolute, original_line) in enumerate(_physical_lines(text), 1):
        line = masked[absolute:absolute + len(original_line)]
        if len(original_line) > MAX_LINE_LENGTH:
            if "long_lines_skipped" not in warnings:
                warnings.append("long_lines_skipped")
            continue
        match = _CLASS_RE.search(line)
        if match:
            kind = match.group(1)
            add(kind, match.group(2), absolute + match.start(2), absolute + match.end(2), line_start)
        match = _NAMESPACE_RE.search(line)
        if match:
            add("namespace", match.group(1), absolute + match.start(1), absolute + match.end(1), line_start)
        if language == "java":
            match = _PACKAGE_RE.search(line)
            if match:
                add("namespace", match.group(1), absolute + match.start(1), absolute + match.end(1), line_start,
                    details={"declaration": "package"}, force_line=True)
        elif language == "go":
            match = _GO_PACKAGE_RE.search(line)
            if match:
                add("namespace", match.group(1), absolute + match.start(1), absolute + match.end(1), line_start,
                    details={"declaration": "package"}, force_line=True)
        elif language == "rust":
            match = _RUST_MOD_RE.search(line)
            if match:
                add("namespace", match.group(1), absolute + match.start(1), absolute + match.end(1), line_start,
                    details={"declaration": "module"})
        function_matches: list[tuple[re.Match[str], str]] = []
        if language in _JAVASCRIPT:
            function_matches.extend((item, "function") for item in _JS_FUNCTION_RE.finditer(line))
            function_matches.extend((item, "method") for item in _JS_METHOD_RE.finditer(line))
            function_matches.extend((item, "function") for item in _ARROW_RE.finditer(line))
        elif language == "go":
            function_matches.extend((item, "function") for item in _GO_FUNCTION_RE.finditer(line))
        elif language == "rust":
            function_matches.extend((item, "function") for item in _RUST_FUNCTION_RE.finditer(line))
        elif language in _C_LIKE and not re.match(r"^\s*(?:return|throw|new|delete|await|yield)\b", line):
            function_matches.extend((item, "function") for item in _C_FUNCTION_RE.finditer(line))
        seen_functions: set[tuple[str, int]] = set()
        for match, kind in function_matches:
            name = match.group(1)
            opening, _closing = _opening_brace(masked, absolute + match.end(), pairs)
            key = (name, opening if opening is not None else absolute + match.start(1))
            if key in seen_functions:
                continue
            seen_functions.add(key)
            add(kind, name, absolute + match.start(1), absolute + match.end(), line_start,
                details={"pattern": "lexical_declaration"})
        imported = _import_declaration(original_line, language)
        if imported and line.strip():
            add("import", imported, absolute, absolute + len(original_line), line_start,
                details={"declaration": "import"}, force_line=True)
        constant = _constant_declaration(line, language)
        if constant and line.strip():
            add("constant", constant, absolute, absolute + len(original_line), line_start,
                details={"declaration": "constant"}, force_line=True)

    # Remove exact duplicate declarations produced by overlapping lexical patterns.
    unique: list[dict] = []
    seen: set[tuple] = set()
    for candidate in candidates:
        key = (
            candidate["kind"], candidate["name"], candidate["line_start"],
            candidate["line_end"], candidate["range_kind"],
        )
        if key not in seen:
            seen.add(key)
            unique.append(candidate)
    candidates = unique
    if not candidates:
        return candidates, warnings

    # Assign the smallest containing block as parent. Line-only declarations
    # cannot become containers. The module is the outermost fallback.
    order = sorted(range(len(candidates)), key=lambda i: (
        candidates[i]["start"], -candidates[i]["end"], candidates[i]["kind"], candidates[i]["name"],
    ))
    for index in order:
        candidate = candidates[index]
        if index == module:
            candidate["parent"] = None
            continue
        containers = []
        for parent_index, parent in enumerate(candidates):
            if parent_index == index or parent["kind"] not in _CONTAINER_KINDS:
                continue
            if parent["range_kind"] in ("declaration_line", "ast_node") and parent["kind"] != "module":
                continue
            if parent["start"] <= candidate["start"] and parent["end"] >= candidate["end"]:
                if parent["start"] < candidate["start"] or parent["end"] > candidate["end"]:
                    containers.append(parent_index)
        if containers:
            candidate["parent"] = min(containers, key=lambda i: (
                candidates[i]["end"] - candidates[i]["start"], -candidates[i]["start"], i,
            ))
        else:
            candidate["parent"] = module
    return candidates, warnings


_SYMBOL_BASE_FIELDS = {
    "id", "path", "kind", "name", "qualified_name", "line_start", "line_end",
    "container_id", "recognition", "evidence", "confidence", "range_kind", "depth",
}


def _symbol_identifier(symbol: Mapping[str, object], details: Mapping[str, object]) -> str:
    identity = {
        "path": symbol["path"], "kind": symbol["kind"], "name": symbol["name"],
        "qualified_name": symbol["qualified_name"], "line_start": symbol["line_start"],
        "line_end": symbol["line_end"], "container_id": symbol["container_id"],
        "recognition": symbol["recognition"], "details": dict(details),
    }
    return "l4:" + hashlib.sha256(b"DUMP-COLD-L4-SYMBOL/1\x00" + _canonical(identity)).hexdigest()


def _finalize(
    path: str, candidates: list[dict], *, disambiguate: bool = True,
) -> list[dict]:
    # Legal repeated declarations can share every ordinary identity field, for
    # example `import os, os` or `A = 1; A = 2`. Disambiguate only those groups
    # with a source-order ordinal; all other identifiers retain their compact form.
    if disambiguate:
        identity_groups: dict[tuple, list[int]] = {}
        for index, candidate in enumerate(candidates):
            key = (
                candidate["parent"], candidate["kind"], candidate["name"],
                candidate["line_start"], candidate["line_end"], candidate["recognition"],
                _canonical(candidate["details"]),
            )
            identity_groups.setdefault(key, []).append(index)
        for indexes in identity_groups.values():
            if len(indexes) < 2:
                continue
            for ordinal, index in enumerate(indexes, 1):
                details = dict(candidates[index]["details"])
                details["declaration_ordinal"] = ordinal
                candidates[index]["details"] = details

    children: dict[int | None, list[int]] = {}
    for index, candidate in enumerate(candidates):
        children.setdefault(candidate["parent"], []).append(index)
    for indexes in children.values():
        indexes.sort(key=lambda i: (
            candidates[i]["line_start"], candidates[i]["line_end"],
            candidates[i]["kind"], candidates[i]["name"], i,
        ))
    output: list[dict] = []
    visiting: set[int] = set()

    def emit(index: int, parent_id: str | None, parent_name: str | None) -> None:
        if index in visiting:
            raise ValueError("Cycle in structural index containment")
        visiting.add(index)
        candidate = candidates[index]
        name = str(candidate["name"])
        qualified = name if not parent_name else parent_name + "." + name
        identity_record = {
            "path": path, "kind": candidate["kind"], "name": name,
            "qualified_name": qualified, "line_start": candidate["line_start"],
            "line_end": candidate["line_end"], "container_id": parent_id,
            "recognition": candidate["recognition"],
        }
        identifier = _symbol_identifier(identity_record, candidate["details"])
        record = {
            "id": identifier, "path": path, "kind": candidate["kind"], "name": name,
            "qualified_name": qualified, "line_start": candidate["line_start"],
            "line_end": candidate["line_end"], "container_id": parent_id,
            "recognition": candidate["recognition"], "evidence": candidate["evidence"],
            "confidence": candidate["confidence"], "range_kind": candidate["range_kind"],
        }
        record.update(candidate["details"])
        output.append(record)
        for child in children.get(index, []):
            emit(child, identifier, qualified)
        visiting.remove(index)

    for root in children.get(None, []):
        emit(root, None, None)
    if len(output) != len(candidates):
        raise ValueError("Unconnected structural index containment")
    return output


def source_inventory_digest(inventory: Mapping[str, Mapping[str, object]]) -> str:
    rows = [
        {"path": path, "size": inventory[path]["size"], "sha256": inventory[path]["sha256"]}
        for path in sorted(inventory)
    ]
    return hashlib.sha256(b"DUMP-COLD-L4-SOURCE-INVENTORY/1\x00" + _canonical(rows)).hexdigest()


def build_structure_index(files: Mapping[str, bytes], *, observer=None) -> bytes:
    entries: list[dict] = []
    inventory: dict[str, dict[str, object]] = {}
    if observer is not None:
        observer.set_metric("source_file_count", len(files))
        observer.set_metric("source_total_bytes", sum(len(data) for data in files.values()))
    for file_index, path in enumerate(sorted(files), 1):
        if observer is not None:
            observer.checkpoint()
            if file_index % 32 == 0 or file_index == len(files):
                observer.progress("structural_indexing", file_index, len(files), "files", path)
        data = files[path]
        suffix = PurePosixPath(path).suffix.lower()
        language = _LANGUAGES.get(suffix, "unknown")
        digest = hashlib.sha256(data).hexdigest()
        inventory[path] = {"size": len(data), "sha256": digest}
        entry: dict = {
            "path": path, "size": len(data), "sha256": digest,
            "exportable": True, "indexable": False, "language": language,
            "analyzer": "none", "evidence": "none", "index_status": "not_indexed",
            "partial": False, "warnings": [], "completeness": "NOT_INDEXED", "symbols": [],
        }
        if language == "unknown":
            entry["warnings"] = ["unsupported_language"]
            entries.append(entry)
            continue
        if len(data) > MAX_INDEXED_SOURCE_BYTES:
            entry["warnings"] = ["file_too_large"]
            entries.append(entry)
            continue
        try:
            text = data.decode("utf-8-sig", "strict")
        except UnicodeDecodeError:
            entry["warnings"] = ["non_utf8_source"]
            entries.append(entry)
            continue
        if _binary_controls(text):
            entry["warnings"] = ["binary_control_characters"]
            entries.append(entry)
            continue
        entry["indexable"] = True
        analyzer = "python_ast" if language == "python" else "lexical_brace"
        evidence = "structural" if language == "python" else "heuristic"
        try:
            if language == "python":
                candidates, warnings = _python_scan(text, path)
            else:
                candidates, warnings = _heuristic_scan(text, path, language)
            symbols = _finalize(path, candidates)
        except (RecursionError, ValueError, MemoryError):
            # Analysis is optional and conservative: preserve the original payload
            # and explicitly report that no reliable structural result is available.
            warnings = ["analysis_failed"]
            symbols = []
        partial = evidence == "heuristic" or bool(warnings)
        entry.update({
            "analyzer": analyzer, "evidence": evidence,
            "index_status": "partial" if partial else "indexed",
            "partial": partial, "warnings": sorted(set(warnings)),
            "completeness": "RECOGNIZED_CONSTRUCTS_ONLY", "symbols": symbols,
        })
        entries.append(entry)
    coverage = {
        "exported_files": len(entries),
        "indexable_files": sum(bool(entry["indexable"]) for entry in entries),
        "analyzed_files": sum(entry["analyzer"] != "none" for entry in entries),
        "partial_files": sum(bool(entry["partial"]) for entry in entries),
        "not_indexed_files": sum(entry["index_status"] == "not_indexed" for entry in entries),
        "recognized_symbols": sum(len(entry["symbols"]) for entry in entries),
    }
    index = {
        "schema": SCHEMA, "level": "L4", "analyzer_version": ANALYZER_VERSION,
        "source_files": len(entries), "source_inventory_sha256": source_inventory_digest(inventory),
        "coverage": coverage, "completeness": "NOT_GUARANTEED",
        "warning": "Recognized constructs only; absence from the index does not prove absence from source.",
        "dependency_graph": "NOT_CONSTRUCTED", "files": entries,
    }
    result = _canonical(index) + b"\n"
    if observer is not None:
        observer.set_metric("structure_file_count", len(entries))
        observer.set_metric("recognized_symbol_count", coverage["recognized_symbols"])
        observer.set_metric("structure_bytes", len(result))
        observer.checkpoint()
    if len(result) > MAX_INDEX_BYTES:
        raise ValueError("COLD L4 index exceeds bounded size; choose L3 or reduce the export scope")
    validate_structure_index(json.loads(result))
    return result


def _object(value: object, name: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"Invalid L4 index {name}")
    return value


def _integer(value: object, name: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"Invalid L4 index {name}")
    return value


def validate_structure_index(index: object) -> dict:
    root = _object(index, "root")
    if root.get("schema") != SCHEMA or root.get("level") != "L4":
        raise ValueError("Invalid COLD L4 structural index schema")
    if not isinstance(root.get("analyzer_version"), str) or not isinstance(root.get("source_inventory_sha256"), str):
        raise ValueError("Invalid L4 index versioning")
    if re.fullmatch(r"[0-9a-f]{64}", root["source_inventory_sha256"]) is None:
        raise ValueError("Invalid L4 source inventory digest")
    entries = root.get("files")
    if not isinstance(entries, list) or len(entries) != root.get("source_files") or len(entries) > 50000:
        raise ValueError("Invalid L4 index file inventory")
    paths: set[str] = set()
    inventory: dict[str, dict[str, object]] = {}
    for raw_entry in entries:
        entry = _object(raw_entry, "file")
        path = entry.get("path")
        if not isinstance(path, str) or not path or path in paths:
            raise ValueError("Invalid or duplicate L4 index path")
        paths.add(path)
        size = _integer(entry.get("size"), "file size")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("Invalid L4 source digest")
        inventory[path] = {"size": size, "sha256": digest}
        if entry.get("exportable") is not True or type(entry.get("indexable")) is not bool:
            raise ValueError("Invalid L4 export/index eligibility")
        if entry.get("index_status") not in ("indexed", "partial", "not_indexed"):
            raise ValueError("Invalid L4 file index status")
        if type(entry.get("partial")) is not bool:
            raise ValueError("Invalid L4 partial status")
        if any(not isinstance(entry.get(key), str) or not entry.get(key) for key in ("language", "analyzer", "evidence", "completeness")):
            raise ValueError("Invalid L4 file analyzer metadata")
        warnings = entry.get("warnings")
        if not isinstance(warnings, list) or any(not isinstance(item, str) for item in warnings):
            raise ValueError("Invalid L4 file warnings")
        symbols = entry.get("symbols")
        if not isinstance(symbols, list) or len(symbols) > MAX_SYMBOLS_PER_FILE:
            raise ValueError("Invalid L4 symbol inventory")
        identifiers: set[str] = set()
        for raw_symbol in symbols:
            symbol = _object(raw_symbol, "symbol")
            required = ("id", "path", "kind", "name", "qualified_name", "recognition", "evidence", "confidence", "range_kind")
            if any(not isinstance(symbol.get(key), str) or not symbol.get(key) for key in required):
                raise ValueError("Invalid L4 symbol fields")
            if symbol["path"] != path or symbol["id"] in identifiers or re.fullmatch(r"l4:[0-9a-f]{64}", symbol["id"]) is None:
                raise ValueError("Invalid or duplicate L4 symbol identity")
            identifiers.add(symbol["id"])
            first = _integer(symbol.get("line_start"), "symbol start", minimum=1)
            last = _integer(symbol.get("line_end"), "symbol end", minimum=1)
            if last < first:
                raise ValueError("Invalid L4 symbol line interval")
            container = symbol.get("container_id")
            if container is not None and (not isinstance(container, str) or re.fullmatch(r"l4:[0-9a-f]{64}", container) is None):
                raise ValueError("Invalid L4 symbol container")
            if symbol["evidence"] not in ("structural", "heuristic") or symbol["confidence"] not in ("high", "medium", "low"):
                raise ValueError("Invalid L4 recognition metadata")
            details = {key: value for key, value in symbol.items() if key not in _SYMBOL_BASE_FIELDS}
            if _symbol_identifier(symbol, details) != symbol["id"]:
                raise ValueError("L4 symbol identifier is not deterministic")
        entry["_identifiers"] = identifiers
    if root["source_inventory_sha256"] != source_inventory_digest(inventory):
        raise ValueError("L4 source inventory digest mismatch")
    coverage = {
        "exported_files": len(entries),
        "indexable_files": sum(bool(entry["indexable"]) for entry in entries),
        "analyzed_files": sum(entry["analyzer"] != "none" for entry in entries),
        "partial_files": sum(bool(entry["partial"]) for entry in entries),
        "not_indexed_files": sum(entry["index_status"] == "not_indexed" for entry in entries),
        "recognized_symbols": sum(len(entry["symbols"]) for entry in entries),
    }
    if root.get("coverage") != coverage:
        raise ValueError("L4 coverage counts do not match the file inventory")
    for raw_entry in entries:
        entry = _object(raw_entry, "file")
        identifiers = entry.pop("_identifiers")
        by_id = {symbol["id"]: symbol for symbol in entry["symbols"]}
        for symbol in entry["symbols"]:
            container = symbol["container_id"]
            if container is not None and container not in identifiers:
                raise ValueError("L4 symbol container is outside its file")
            seen: set[str] = set()
            current = symbol
            while current["container_id"] is not None:
                if current["id"] in seen:
                    raise ValueError("Cycle in L4 symbol containment")
                seen.add(current["id"])
                current = by_id[current["container_id"]]
    return root


def validate_association(index: dict, inventory: Mapping[str, Mapping[str, object]]) -> None:
    if index.get("schema") != SCHEMA:
        raise ValueError("L4 association validation requires the L4 structural schema")
    entries = index.get("files")
    if not isinstance(entries, list):
        raise ValueError("Invalid L4 index files")
    indexed = {entry["path"]: {"size": entry["size"], "sha256": entry["sha256"]} for entry in entries}
    if indexed != dict(inventory) or index.get("source_inventory_sha256") != source_inventory_digest(inventory):
        raise ValueError("L4 index does not match the archive source inventory")


def file_entry(index: dict, path: str) -> dict:
    for entry in index["files"]:
        if entry["path"] == path:
            return entry
    raise ValueError("File not present in L4 source inventory")


def select_symbols(
    index: dict, query: str = "", *, path: str | None = None,
    kinds: tuple[str, ...] = (), exact: bool = False,
) -> list[dict]:
    folded = query.casefold()
    selected_kinds = {kind.casefold() for kind in kinds}
    matches: list[dict] = []
    for entry in index["files"]:
        if path is not None and entry["path"] != path:
            continue
        for symbol in entry["symbols"]:
            if selected_kinds and symbol["kind"].casefold() not in selected_kinds:
                continue
            if folded:
                names = [symbol["name"].casefold(), symbol["qualified_name"].casefold()]
                if exact:
                    names.append(symbol["id"].casefold())
                    if folded not in names:
                        continue
                elif not any(folded in name for name in names):
                    continue
            matches.append(symbol)
    matches.sort(key=lambda symbol: (
        symbol["path"], symbol["line_start"], symbol["line_end"],
        symbol["qualified_name"], symbol["kind"], symbol["id"],
    ))
    return matches


def structure_symbols(index: dict, path: str) -> tuple[dict, list[dict]]:
    entry = file_entry(index, path)
    symbols = [dict(symbol) for symbol in entry["symbols"]]
    by_id = {symbol["id"]: symbol for symbol in symbols}
    children: dict[str | None, list[dict]] = {}
    for symbol in symbols:
        children.setdefault(symbol["container_id"], []).append(symbol)
    for group in children.values():
        group.sort(key=lambda symbol: (symbol["line_start"], symbol["line_end"], symbol["qualified_name"], symbol["id"]))
    ordered: list[dict] = []

    def emit(symbol: dict, depth: int) -> None:
        record = dict(symbol)
        record["depth"] = depth
        ordered.append(record)
        for child in children.get(symbol["id"], []):
            emit(child, depth + 1)

    for root in children.get(None, []):
        emit(root, 0)
    if len(ordered) != len(symbols):
        raise ValueError("Invalid L4 structure hierarchy")
    return entry, ordered
