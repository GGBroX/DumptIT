"""Deterministic, optional COLD source indexes. No execution of archived code.

L4: deterministic hierarchical structural symbols. L5: dependency graph
and task-oriented context assembly over verified L4/L5 payloads. Legacy L6
readers remain for existing archives. Unresolved/dynamic
references are never proof of context completeness. Indexes do not replace
original source files.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Mapping

INDEX_PATH = ".dumpit-cold/level-index.json"
GRAPH_PATH = ".dumpit-cold/dependency-graph.json"
GRAPH_PREFIX = ".dumpit-cold/graph/"
# Reserved now; populated by the indexed retrieval builder in phase B.
CONTEXT_INDEX_PATH = ".dumpit-cold/context-index.json"
CONTEXT_PREFIX = ".dumpit-cold/context/"
CONTEXT_INDEX_SCHEMA = "DUMP-COLD-L5-CONTEXT-INDEX/1"
CONTEXT_RESULT_SCHEMA = "DUMP-COLD-L5-CONTEXT-RESULT/1"
LEVELS = ("L3", "L4", "L5")
LEGACY_LEVELS = ("L6",)
DEFAULT_LEVEL = "L5"
MAX_INDEX_BYTES = 64 * 1024 * 1024
MAX_INDEXED_SOURCE_BYTES = 64 * 1024 * 1024
MAX_LINE_LENGTH = 4096
MAX_SYMBOLS_PER_FILE = 20000
MAX_EDGES_PER_FILE = 20000
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z_0-9]{2,}")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
MAX_TOKENS_PER_FILE = 4096


def is_cold_metadata_path(path: str) -> bool:
    """Identify internal payloads that are not original project sources."""
    return (
        path in {
            INDEX_PATH, GRAPH_PATH, GRAPH_PREFIX.rstrip("/"),
            CONTEXT_INDEX_PATH, CONTEXT_PREFIX.rstrip("/"),
        }
        or path.startswith(GRAPH_PREFIX)
        or path.startswith(CONTEXT_PREFIX)
    )


def _terms(value: str) -> set[str]:
    value = _CAMEL_BOUNDARY.sub(" ", value)
    terms = set(_TOKEN.findall(value.lower()))
    for term in tuple(terms):
        terms.update(piece for piece in term.split("_") if len(piece) >= 3)
    return terms
_CLASSIC_DEFINITION = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?(?:function|class|interface|type|enum|struct|trait|fn|func|def)\s+([A-Za-z_][A-Za-z_0-9]*)")
_JS_IMPORT = re.compile(r"(?:\b(?:import|export)\b[^\n]*?\bfrom\s*|\bimport\s*\(|\brequire\s*\()\s*['\"]([^'\"]+)['\"]")
_RUST_MOD = re.compile(r"^\s*(?:pub\s+)?(?:mod|use)\s+([A-Za-z_][A-Za-z_0-9:]*)")


def normalize_level(level: str, *, allow_legacy: bool = False) -> str:
    """Normalize export levels; legacy L6 is explicitly opt-in for old fixtures."""
    value = str(level).strip().upper()
    if value not in LEVELS and not (allow_legacy and value in LEGACY_LEVELS):
        raise ValueError(f"Unsupported COLD level: {level!r}")
    return value


def _python_scan(text: str) -> tuple[list[dict], list[dict], list[str]]:
    symbols: list[dict] = []
    imports: list[dict] = []
    unresolved: list[str] = []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return symbols, imports, ["python_parse_failed"]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            symbols.append({"name": node.name, "kind": type(node).__name__, "line": node.lineno})
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imports.append({"name": alias.name, "line": node.lineno, "kind": "python_import"})
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            name = prefix + (node.module or "")
            imports.append({"name": name, "line": node.lineno, "kind": "python_from"})
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("__import__", "eval", "exec"):
            unresolved.append("dynamic_python_reference")
    return symbols[:MAX_SYMBOLS_PER_FILE], imports[:MAX_EDGES_PER_FILE], sorted(set(unresolved))


def _generic_scan(text: str, suffix: str) -> tuple[list[dict], list[dict], list[str]]:
    symbols: list[dict] = []
    imports: list[dict] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if len(line) > MAX_LINE_LENGTH:
            continue
        match = _CLASSIC_DEFINITION.search(line)
        if match and len(symbols) < MAX_SYMBOLS_PER_FILE:
            symbols.append({"name": match.group(1), "kind": "text_pattern", "line": line_number})
        if suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            for dep in _JS_IMPORT.finditer(line):
                if len(imports) < MAX_EDGES_PER_FILE:
                    imports.append({"name": dep.group(1), "line": line_number, "kind": "js_static_pattern"})
        if suffix == ".rs":
            match = _RUST_MOD.search(line)
            if match and len(imports) < MAX_EDGES_PER_FILE:
                imports.append({"name": match.group(1), "line": line_number, "kind": "rust_pattern"})
    return symbols, imports, []


def _resolve(dep: str, path: str, paths: set[str], kind: str) -> str | None:
    if kind.startswith("python"):
        if dep.startswith("."):
            dots = len(dep) - len(dep.lstrip("."))
            components = path.split("/")[:-1]
            if dots > len(components) + 1:
                return None
            prefix = components[:len(components) - (dots - 1)]
            rest = dep.lstrip(".").replace(".", "/")
            base = "/".join(prefix + ([rest] if rest else []))
        else:
            base = dep.replace(".", "/")
        candidates = [base + ".py", base + "/__init__.py"]
    elif dep.startswith(".") and kind == "js_static_pattern":
        parts = path.split("/")[:-1]
        for item in dep.replace("\\", "/").split("/"):
            if item == "..":
                if not parts:
                    return None
                parts.pop()
            elif item not in ("", "."):
                parts.append(item)
        base = "/".join(parts)
        candidates = [base] + [base + ext for ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")]
        candidates += [base + "/index" + ext for ext in (".js", ".ts", ".tsx")]
    else:
        return None
    for candidate in candidates:
        if candidate in paths:
            return candidate
    return None


def build_index(
    files: Mapping[str, bytes], level: str, *, allow_legacy: bool = False, observer=None,
) -> bytes:
    # The legacy option is for constructing historical fixtures, never new exports.
    level = normalize_level(level, allow_legacy=allow_legacy)
    if level == "L3":
        raise ValueError("L3 does not require an index")
    for path in files:
        if is_cold_metadata_path(path):
            raise ValueError(f"Reserved COLD path already exists: {path}")
    if level == "L4":
        from .cold_structure import build_structure_index
        return build_structure_index(files, observer=observer)
    if level == "L5":
        from .cold_structure import build_structure_index
        from .cold_graph import build_dependency_graph
        structure_raw = build_structure_index(files, observer=observer)
        return build_dependency_graph(files, structure_raw)
    paths = set(files)
    entries: list[dict] = []
    for path in sorted(files):
        data = files[path]
        entry: dict = {"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        suffix = PurePosixPath(path).suffix.lower()
        entry["extension"] = suffix
        if len(data) > MAX_INDEXED_SOURCE_BYTES:
            entry.update({"symbols": [], "imports": [], "unresolved": ["file_too_large"], "indexed": False})
            entries.append(entry)
            continue
        try:
            text = data.decode("utf-8-sig", "strict")
        except UnicodeDecodeError:
            entry.update({"symbols": [], "imports": [], "unresolved": ["non_utf8_source"], "indexed": False})
            entries.append(entry)
            continue
        if suffix == ".py":
            symbols, imports, unresolved = _python_scan(text)
        else:
            symbols, imports, unresolved = _generic_scan(text, suffix)
        entry["symbols"] = symbols
        entry["indexed"] = True
        if level == "L6":
            tokens = sorted(_terms(text))
            entry["lexical_tokens"] = tokens[:MAX_TOKENS_PER_FILE]
            entry["lexical_truncated"] = len(tokens) > MAX_TOKENS_PER_FILE
        if level in ("L5", "L6"):
            edges: list[dict] = []
            for dep in imports:
                target = _resolve(dep["name"], path, paths, dep["kind"])
                edges.append({"target": target, "name": dep["name"], "line": dep["line"],
                              "evidence": dep["kind"], "confidence": "static" if target else "unresolved"})
            entry["imports"] = edges
            entry["unresolved"] = sorted(set(unresolved + (["unresolved_dependencies"] if any(e["target"] is None for e in edges) else [])))
        else:
            entry["imports"] = []
            entry["unresolved"] = unresolved
        entries.append(entry)
    index = {"schema": "DUMP-COLD-LEVEL-INDEX/1", "level": level, "source_files": len(files),
             "integrity": "source-sha256-per-entry", "limits": {"indexed_source_bytes": MAX_INDEXED_SOURCE_BYTES},
             "coverage": "static_evidence_only", "files": entries}
    result = (json.dumps(index, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(result) > MAX_INDEX_BYTES:
        raise ValueError("COLD index exceeds bounded size; choose L3 or reduce the export scope")
    return result


def read_index(raw: bytes) -> dict:
    if len(raw) > MAX_INDEX_BYTES:
        raise ValueError("Index exceeds maximum size")
    obj = json.loads(raw)
    if isinstance(obj, dict) and obj.get("schema") == "DUMP-COLD-L4-STRUCTURE/1":
        from .cold_structure import validate_structure_index
        return validate_structure_index(obj)
    if not isinstance(obj, dict) or obj.get("schema") != "DUMP-COLD-LEVEL-INDEX/1" or obj.get("level") not in LEVELS[1:] + LEGACY_LEVELS:
        raise ValueError("Invalid COLD level index")
    entries = obj.get("files")
    if not isinstance(entries, list) or len(entries) != obj.get("source_files"):
        raise ValueError("Invalid COLD index file inventory")
    if len(entries) > 50000 or any(not isinstance(e, dict) or not isinstance(e.get("path"), str) for e in entries):
        raise ValueError("Invalid COLD index entries")
    return obj


def symbols(index: dict, query: str = "", *, limit: int = 100, offset: int = 0) -> dict:
    query = query.lower()
    matches = [{"path": e["path"], **s} for e in index["files"] for s in e.get("symbols", [])
               if query in s["name"].lower()]
    return {"operation": "symbols", "level": index["level"], "total": len(matches),
            "results": matches[offset:offset + limit], "next_offset": offset + limit if offset + limit < len(matches) else None,
            "completeness": "NOT_GUARANTEED"}


def dependencies(index: dict, path: str, *, reverse: bool = False, limit: int = 100, offset: int = 0) -> dict:
    if index["level"] == "L4":
        raise ValueError("Dependency graph requires L5 or L6")
    entries = {e["path"]: e for e in index["files"]}
    if path not in entries:
        raise ValueError("File not present in source inventory")
    if reverse:
        matches = [{"source": entry["path"], **edge} for entry in index["files"] for edge in entry.get("imports", []) if edge["target"] == path]
    else:
        matches = entries[path].get("imports", [])
    return {"operation": "dependencies", "path": path, "direction": "inbound" if reverse else "outbound",
            "total": len(matches), "results": matches[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(matches) else None,
            "unresolved": entries[path].get("unresolved", []), "completeness": "NOT_GUARANTEED"}


def context(index: dict, task: str, *, limit: int = 50, offset: int = 0) -> dict:
    if index["level"] != "L6":
        raise ValueError("Task retrieval requires L6")
    terms = _terms(task)
    if not terms:
        raise ValueError("Task must include searchable terms")
    entries = index["files"]
    ranked = []
    for entry in entries:
        path = entry["path"]
        path_tokens = _terms(path)
        symbol_tokens = _terms(" ".join(s["name"] for s in entry.get("symbols", [])))
        source_tokens = set(entry.get("lexical_tokens", []))
        matches = sorted(terms & (path_tokens | symbol_tokens | source_tokens))
        score = 5 * len(terms & path_tokens) + 3 * len(terms & symbol_tokens) + len(terms & source_tokens)
        if score:
            ranked.append({"path": path, "score": score, "matched_terms": matches,
                           "unresolved": entry.get("unresolved", []), "indexed": entry.get("indexed", False)})
    # Include immediate static graph neighbors as lower-priority candidates;
    # never silently discard the files which did not match or resolve.
    matched = {item["path"] for item in ranked}
    dependents: dict[str, set[str]] = {}
    for entry in entries:
        for edge in entry.get("imports", []):
            target = edge.get("target")
            if target:
                dependents.setdefault(target, set()).add(entry["path"])
    linked: dict[str, set[str]] = {}
    by_path = {entry["path"]: entry for entry in entries}
    for entry in entries:
        path = entry["path"]
        if path not in matched:
            continue
        for edge in entry.get("imports", []):
            target = edge.get("target")
            if target and target not in matched:
                linked.setdefault(target, set()).add(path)
        for source in dependents.get(path, set()):
            if source not in matched:
                linked.setdefault(source, set()).add(path)
    for path in sorted(linked):
        entry = by_path[path]
        ranked.append({"path": path, "score": 0, "matched_terms": [],
                       "related_via": sorted(linked[path])[:20],
                       "unresolved": entry.get("unresolved", []), "indexed": entry.get("indexed", False)})
    ranked.sort(key=lambda e: (-e["score"], e["path"]))
    return {"operation": "context", "level": "L6", "task": task,
            "total_candidates": len(ranked), "results": ranked[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(ranked) else None,
            "unranked_files": len(entries) - len(ranked), "source_files": len(entries),
            "completeness": "NOT_GUARANTEED", "warning": "Lexical and static evidence only; non-matches may be relevant."}
