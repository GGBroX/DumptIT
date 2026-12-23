"""Deterministic L5 dependency graph and data-only graph navigation.

The original payloads and the L4 structural index remain authoritative. Python
uses conservative AST evidence; other languages reuse L4 lexical import
 declarations and never promote heuristic matches to resolved relationships.
No runtime code is executed and no claim of dependency completeness is made.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import deque
from pathlib import PurePosixPath
from typing import Iterable, Mapping

from .cold_levels import GRAPH_PATH
from .cold_structure import (
    SCHEMA as STRUCTURE_SCHEMA,
    _LANGUAGES,
    select_symbols,
    source_inventory_digest,
    validate_association as validate_structure_association,
)

SCHEMA = "DUMP-COLD-L5-DEPENDENCY-GRAPH/1"
ANALYZER_VERSION = "1.0.0"
MAX_GRAPH_BYTES = 64 * 1024 * 1024
MAX_NODES = 200_000
MAX_EDGES = 200_000
MAX_EDGES_PER_FILE = 20_000
MAX_CANDIDATES_PER_REFERENCE = 8
MAX_TARGETS_PER_QUERY = 64
MAX_EXPLORATION_DEPTH = 4
MAX_EXPLORED_NODES = 5_000


class GraphConstructionLimit(ValueError):
    """The legacy monolithic construction ceiling requires partitioned storage."""


RELATION_TYPES = (
    "imports", "references", "calls", "inherits",
    "dynamic_import", "dynamic_reference", "dynamic_dispatch",
)
RESOLUTION_STATES = ("resolved", "candidate", "unresolved")
DIRECTIONS = ("outbound", "inbound", "both")
_CALLABLE_KINDS = {"function", "method", "class", "struct", "trait"}
_REFERENCE_KINDS = _CALLABLE_KINDS | {"constant", "namespace", "interface", "enum"}
_CONTAINER_KINDS = {"module", "namespace", "class", "struct", "interface", "enum", "trait", "function", "method"}
_DYNAMIC_CALLS = {
    "__import__": ("dynamic_import", "dynamic_import"),
    "import_module": ("dynamic_import", "importlib_import_module"),
    "eval": ("dynamic_reference", "dynamic_code"),
    "exec": ("dynamic_reference", "dynamic_code"),
    "compile": ("dynamic_reference", "dynamic_code"),
    "getattr": ("dynamic_dispatch", "reflection"),
    "setattr": ("dynamic_dispatch", "reflection"),
    "delattr": ("dynamic_dispatch", "reflection"),
    "register": ("dynamic_dispatch", "registry"),
    "unregister": ("dynamic_dispatch", "registry"),
    "dispatch": ("dynamic_dispatch", "dispatch"),
    "emit": ("dynamic_dispatch", "event_bus"),
    "publish": ("dynamic_dispatch", "event_bus"),
    "subscribe": ("dynamic_dispatch", "event_bus"),
    "load_plugin": ("dynamic_dispatch", "plugin"),
    "create_plugin": ("dynamic_dispatch", "plugin_factory"),
    "get_handler": ("dynamic_dispatch", "registry"),
    "get_strategy": ("dynamic_dispatch", "registry"),
    "resolve_handler": ("dynamic_dispatch", "registry"),
}


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def file_node_id(path: str) -> str:
    return "l5f:" + hashlib.sha256(b"DUMP-COLD-L5-FILE/1\x00" + path.encode("utf-8")).hexdigest()


def _edge_id(record: Mapping[str, object]) -> str:
    body = {key: value for key, value in record.items() if key != "id"}
    return "l5e:" + hashlib.sha256(b"DUMP-COLD-L5-EDGE/1\x00" + _canonical(body)).hexdigest()


def _module_name(path: str) -> str | None:
    if not path.endswith(".py"):
        return None
    value = path[:-3].replace("/", ".")
    if value.endswith(".__init__"):
        value = value[:-9]
    elif value == "__init__":
        value = ""
    return value


def _dotted_name(node: ast.AST) -> list[str] | None:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return parent + [node.attr] if parent is not None else None
    return None


def _literal_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class _GraphBuilder:
    def __init__(self, files: Mapping[str, bytes], structure: dict):
        self.files = files
        self.structure = structure
        self.entries = {entry["path"]: entry for entry in structure["files"]}
        self.symbols = {
            symbol["id"]: symbol
            for entry in structure["files"]
            for symbol in entry["symbols"]
        }
        self.file_nodes = {path: file_node_id(path) for path in self.entries}
        self.nodes: dict[str, dict] = {}
        for path in sorted(self.entries):
            identifier = self.file_nodes[path]
            self.nodes[identifier] = {"id": identifier, "type": "file", "path": path}
            for symbol in self.entries[path]["symbols"]:
                self.nodes[symbol["id"]] = {
                    "id": symbol["id"], "type": "symbol", "path": path,
                }
        self.edges: list[dict] = []
        self.edge_ids: set[str] = set()
        self.edge_counts = {path: 0 for path in self.entries}
        self.warnings = {path: set(entry["warnings"]) for path, entry in self.entries.items()}
        self.module_paths: dict[str, list[str]] = {}
        for path in sorted(self.entries):
            module = _module_name(path)
            if module:
                self.module_paths.setdefault(module, []).append(path)
        self.global_definitions: dict[str, list[str]] = {}
        for identifier, symbol in self.symbols.items():
            if symbol["kind"] not in _REFERENCE_KINDS:
                continue
            self.global_definitions.setdefault(symbol["name"], []).append(identifier)
        for identifiers in self.global_definitions.values():
            identifiers.sort()
        self.direct_imports: dict[str, dict[str, set[str]]] = {path: {} for path in self.entries}
        self.module_imports: dict[str, list[tuple[str, str, tuple[str, ...]]]] = {
            path: [] for path in self.entries
        }

    def module_id(self, path: str) -> str | None:
        for symbol in self.entries[path]["symbols"]:
            if symbol["kind"] == "module" and symbol["container_id"] is None:
                return symbol["id"]
        return None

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
        if self.edge_counts[path] >= MAX_EDGES_PER_FILE:
            self.warnings[path].add("edge_limit_exceeded")
            return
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
        record["id"] = _edge_id(record)
        if record["id"] in self.edge_ids:
            return
        self.edge_ids.add(record["id"])
        self.edges.append(record)
        self.edge_counts[path] += 1
        if len(self.edges) > MAX_EDGES:
            raise GraphConstructionLimit("COLD L5 graph exceeds bounded node or edge count")

    def resolve_module(self, name: str, current_path: str, level: int = 0) -> tuple[str, list[str]]:
        if level:
            package = current_path.split("/")[:-1]
            remove = level - 1
            if remove > len(package):
                return name, []
            parts = package[:len(package) - remove] if remove else package
            absolute = ".".join(parts + ([name] if name else []))
        else:
            absolute = name
        if not absolute:
            return absolute, []
        matches = list(self.module_paths.get(absolute, []))
        if not matches:
            suffix = "." + absolute
            matches = [
                path for module, paths in self.module_paths.items()
                if module.endswith(suffix) for path in paths
            ]
        return absolute, sorted(set(matches))

    def top_level_symbols(self, path: str, name: str) -> list[str]:
        module = self.module_id(path)
        if module is None:
            return []
        return sorted(
            symbol["id"] for symbol in self.entries[path]["symbols"]
            if symbol["name"] == name and symbol["container_id"] == module
            and symbol["kind"] in _REFERENCE_KINDS
        )

    def symbol_path(self, path: str, parts: list[str], kinds: set[str]) -> list[str]:
        if not parts:
            return []
        container = self.module_id(path)
        if container is None:
            return []
        current: list[str] = [container]
        for index, part in enumerate(parts):
            following: list[str] = []
            for parent in current:
                for symbol in self.entries[path]["symbols"]:
                    if symbol["container_id"] != parent or symbol["name"] != part:
                        continue
                    if index == len(parts) - 1:
                        if symbol["kind"] in kinds:
                            following.append(symbol["id"])
                    elif symbol["kind"] in _CONTAINER_KINDS:
                        following.append(symbol["id"])
            current = sorted(set(following))
            if not current:
                break
        return current

    def add_module_edges(
        self,
        path: str,
        imported: str,
        paths: list[str],
        line: int,
        column: int,
        details: Mapping[str, object] | None = None,
        force_candidate: bool = False,
    ) -> None:
        base = {"imported": imported, **dict(details or {})}
        if not paths:
            self.add_edge(
                self.file_nodes[path], None, "imports", path, line, column,
                "python_ast_import", "unresolved", base,
            )
            return
        resolution = "candidate" if force_candidate or len(paths) != 1 else "resolved"
        for target in paths:
            self.add_edge(
                self.file_nodes[path], self.file_nodes[target], "imports", path,
                line, column, "python_ast_import", resolution,
                {**base, "target_path": target},
            )

    def prepare_python_imports(self, path: str, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    absolute, paths = self.resolve_module(alias.name, path)
                    details = {"alias": alias.asname} if alias.asname else {}
                    self.add_module_edges(path, alias.name, paths, node.lineno, node.col_offset, details)
                    local = alias.asname or alias.name
                    self.module_imports[path].append((local, absolute, tuple(paths)))
            elif isinstance(node, ast.ImportFrom):
                module_name = node.module or ""
                base_name, base_paths = self.resolve_module(module_name, path, node.level)
                for alias in node.names:
                    local = alias.asname or alias.name
                    details = {"module": module_name, "level": node.level}
                    if alias.asname:
                        details["alias"] = alias.asname
                    if alias.name == "*":
                        self.add_module_edges(
                            path, base_name, base_paths, node.lineno, node.col_offset, details,
                        )
                        continue
                    full_name, full_paths = self.resolve_module(
                        ".".join(piece for piece in (module_name, alias.name) if piece),
                        path,
                        node.level,
                    )
                    symbol_targets = sorted({
                        identifier
                        for target_path in base_paths
                        for identifier in self.top_level_symbols(target_path, alias.name)
                    })
                    self.add_module_edges(
                        path, base_name, base_paths, node.lineno, node.col_offset, details,
                    )
                    if full_paths:
                        self.add_module_edges(
                            path, full_name, full_paths, node.lineno, node.col_offset,
                            {**details, "imported_symbol": alias.name},
                            force_candidate=bool(symbol_targets),
                        )
                        self.module_imports[path].append((local, full_name, tuple(full_paths)))
                    for identifier in symbol_targets:
                        resolution = "candidate" if len(symbol_targets) != 1 or full_paths else "resolved"
                        self.add_edge(
                            self.module_id(path) or self.file_nodes[path], identifier,
                            "imports", path, node.lineno, node.col_offset,
                            "python_ast_from_import", resolution,
                            {**details, "imported_symbol": alias.name},
                        )
                        self.direct_imports[path].setdefault(local, set()).add(identifier)
                    if not full_paths and not symbol_targets and base_paths:
                        self.add_edge(
                            self.file_nodes[path], None, "imports", path,
                            node.lineno, node.col_offset, "python_ast_from_import", "unresolved",
                            {**details, "imported_symbol": alias.name,
                             "reason": "imported_symbol_not_recognized"},
                        )
        self.module_imports[path].sort(key=lambda item: (item[0], item[1], item[2]))

    def definition_id(self, node: ast.AST, name: str, kind: str) -> str:
        path = self.current_path
        matches = [
            symbol["id"] for symbol in self.entries[path]["symbols"]
            if symbol["name"] == name and symbol["kind"] == kind
            and symbol["line_start"] == getattr(node, "lineno", None)
        ]
        return matches[0] if len(matches) == 1 else self.file_nodes[path]

    def ancestors(self, scope: str) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        current = scope
        while current in self.symbols and current not in seen:
            seen.add(current)
            result.append(current)
            parent = self.symbols[current]["container_id"]
            if parent is None:
                break
            current = parent
        return result

    def nearest_class(self, scope: str) -> str | None:
        for identifier in self.ancestors(scope):
            if self.symbols[identifier]["kind"] in {"class", "struct", "trait"}:
                return identifier
        return None

    def local_candidates(self, path: str, scope: str, name: str, kinds: set[str]) -> list[str]:
        ancestors = self.ancestors(scope)
        visible: set[str] = set()
        for identifier in ancestors:
            kind = self.symbols[identifier]["kind"]
            if kind in {"module", "function", "method"} or identifier == scope and kind in {"class", "struct", "trait"}:
                visible.add(identifier)
        module = self.module_id(path)
        if module is not None:
            visible.add(module)
        local = {
            symbol["id"] for symbol in self.entries[path]["symbols"]
            if symbol["name"] == name and symbol["kind"] in kinds
            and symbol["container_id"] in visible
        }
        imported = self.direct_imports[path].get(name, set())
        return sorted(local | imported)

    def add_candidate_edges(
        self,
        source: str,
        identifiers: Iterable[str],
        relation: str,
        path: str,
        line: int,
        column: int,
        detection: str,
        details: Mapping[str, object] | None = None,
        unresolved_if_empty: bool = False,
    ) -> None:
        matches = sorted(set(identifiers))
        if not matches:
            if unresolved_if_empty:
                self.add_edge(
                    source, None, relation, path, line, column, detection, "unresolved",
                    {**dict(details or {}), "reason": "destination_not_resolved"},
                )
            return
        if len(matches) > MAX_CANDIDATES_PER_REFERENCE:
            self.add_edge(
                source, None, relation, path, line, column, detection, "unresolved",
                {**dict(details or {}), "reason": "ambiguous_candidates",
                 "candidate_count": len(matches),
                 "candidates": matches[:MAX_CANDIDATES_PER_REFERENCE],
                 "candidates_truncated": True},
            )
            return
        resolution = "resolved" if len(matches) == 1 and detection in {
            "python_ast_local", "python_ast_import", "python_ast_import_attribute", "python_ast_self_attribute",
        } else "candidate"
        for identifier in matches:
            self.add_edge(
                source, identifier, relation, path, line, column, detection, resolution,
                dict(details or {}),
            )

    def resolve_name(
        self,
        source: str,
        scope: str,
        name: str,
        relation: str,
        line: int,
        column: int,
        kinds: set[str],
        *,
        global_candidates: bool,
        unresolved_if_empty: bool = False,
    ) -> None:
        path = self.current_path
        local = self.local_candidates(path, scope, name, kinds)
        if local:
            imported = self.direct_imports[path].get(name, set())
            detection = "python_ast_import" if local and set(local) <= set(imported) else "python_ast_local"
            self.add_candidate_edges(
                source, local, relation, path, line, column, detection, {"name": name},
                unresolved_if_empty=unresolved_if_empty,
            )
            return
        if global_candidates:
            matches = [
                identifier for identifier in self.global_definitions.get(name, [])
                if self.symbols[identifier]["kind"] in kinds
            ]
            self.add_candidate_edges(
                source, matches, relation, path, line, column, "python_ast_name_candidate",
                {"name": name, "match_model": "NAME_ONLY_NOT_CALL_PROOF"},
                unresolved_if_empty=unresolved_if_empty,
            )
        elif unresolved_if_empty:
            self.add_edge(
                source, None, relation, path, line, column, "python_ast_name", "unresolved",
                {"name": name, "reason": "destination_not_resolved"},
            )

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
            matches = [] if class_id is None else sorted(
                symbol["id"] for symbol in self.entries[path]["symbols"]
                if symbol["container_id"] == class_id and symbol["name"] == parts[1]
                and symbol["kind"] in kinds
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
        class_matches = [] if class_id is None or len(parts) != 2 else sorted(
            symbol["id"] for symbol in self.entries[path]["symbols"]
            if symbol["container_id"] == class_id and symbol["name"] == parts[-1]
            and symbol["kind"] in kinds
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

    def scan_python(
        self,
        path: str,
        text: str,
        *,
        tree: ast.AST | None = None,
        line_offset: int = 0,
        scope: str | None = None,
        class_scope: str | None = None,
        skip_root_class: bool = False,
    ) -> None:
        self.current_path = path
        if tree is None:
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self.warnings[path].add("python_parse_failed")
                return
        elif line_offset:
            for node in ast.walk(tree):
                if hasattr(node, "lineno"):
                    node.lineno += line_offset
                if hasattr(node, "end_lineno") and node.end_lineno is not None:
                    node.end_lineno += line_offset
        self.prepare_python_imports(path, tree)
        self.warnings[path].update({"static_resolution_conservative", "dynamic_analysis_not_exhaustive"})

        def visit(node: ast.AST, scope: str, class_id: str | None) -> None:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                return
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if isinstance(node, ast.ClassDef):
                    kind = "class"
                    identifier = self.definition_id(node, node.name, kind)
                    for base in node.bases:
                        parts = _dotted_name(base)
                        if parts is None:
                            self.add_edge(
                                identifier, None, "inherits", path, base.lineno, base.col_offset,
                                "python_ast_inheritance", "unresolved",
                                {"reason": "base_expression_not_static"},
                            )
                        elif len(parts) == 1:
                            self.resolve_name(
                                identifier, scope, parts[0], "inherits", base.lineno, base.col_offset,
                                {"class", "struct", "trait"}, global_candidates=True, unresolved_if_empty=True,
                            )
                        else:
                            self.resolve_attribute(
                                identifier, scope, parts, "inherits", base.lineno, base.col_offset,
                                {"class", "struct", "trait"},
                            )
                    for decorator in node.decorator_list:
                        visit(decorator, scope, class_id)
                    for child in node.body:
                        visit(child, identifier, identifier)
                    return
                parent_kind = self.symbols.get(scope, {}).get("kind")
                kind = "method" if parent_kind in {"class", "struct", "trait"} else "function"
                identifier = self.definition_id(node, node.name, kind)
                for decorator in node.decorator_list:
                    visit(decorator, scope, class_id)
                for child in node.body:
                    visit(child, identifier, class_id)
                return
            if isinstance(node, ast.Call):
                parts = _dotted_name(node.func)
                mechanism = _DYNAMIC_CALLS.get(parts[-1]) if parts else None
                if mechanism is not None:
                    relation, dynamic_kind = mechanism
                    literal = _literal_string(node.args[0]) if node.args else None
                    details: dict = {"mechanism": dynamic_kind}
                    if parts:
                        details["reference"] = ".".join(parts)
                    if literal is not None:
                        details["literal"] = literal
                    self.add_edge(
                        scope, None, relation, path, node.lineno, node.col_offset,
                        "python_ast_dynamic_call", "unresolved", details,
                    )
                elif parts and len(parts) == 1:
                    self.resolve_name(
                        scope, scope, parts[0], "calls", node.lineno, node.col_offset,
                        _CALLABLE_KINDS, global_candidates=True,
                    )
                elif parts:
                    self.resolve_attribute(
                        scope, scope, parts, "calls", node.lineno, node.col_offset, _CALLABLE_KINDS,
                    )
                else:
                    self.add_edge(
                        scope, None, "calls", path, node.lineno, node.col_offset,
                        "python_ast_call", "unresolved", {"reason": "call_expression_not_static"},
                    )
                if parts is None:
                    visit(node.func, scope, class_id)
                for argument in node.args:
                    visit(argument, scope, class_id)
                for keyword in node.keywords:
                    visit(keyword.value, scope, class_id)
                return
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self.resolve_name(
                    scope, scope, node.id, "references", node.lineno, node.col_offset,
                    _REFERENCE_KINDS, global_candidates=True,
                )
                return
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                parts = _dotted_name(node)
                if parts and len(parts) > 1:
                    self.resolve_attribute(
                        scope, scope, parts, "references", node.lineno, node.col_offset, _REFERENCE_KINDS,
                    )
                    return
            for child in ast.iter_child_nodes(node):
                visit(child, scope, class_id)

        if skip_root_class:
            if (
                scope is None or class_scope is None or len(tree.body) != 1
                or not isinstance(tree.body[0], ast.ClassDef)
                or tree.body[0].name != "_DUMPIT_STREAM_CONTAINER"
            ):
                raise ValueError("Invalid synthetic Python class fragment")
            for child in tree.body[0].body:
                visit(child, scope, class_scope)
            return
        module = scope or self.module_id(path) or self.file_nodes[path]
        for child in ast.iter_child_nodes(tree):
            visit(child, module, None if scope is None else class_scope)

    def scan_lexical_imports(self, path: str) -> None:
        entry = self.entries[path]
        language = entry["language"]
        if entry["analyzer"] == "none":
            self.warnings[path].add("dependency_analysis_not_available")
            return
        self.warnings[path].update({
            "dependency_resolution_partial", "call_analysis_not_constructed",
            "dynamic_analysis_not_exhaustive",
        })
        for symbol in entry["symbols"]:
            if symbol["kind"] != "import":
                continue
            imported = symbol["name"]
            targets = self.resolve_lexical(path, imported, language)
            identifiers = [self.file_nodes[target] for target in targets]
            details = {
                "imported": imported, "language": language,
                "match_model": "HEURISTIC_NOT_RESOLVED",
            }
            if not identifiers and language in {"java", "csharp", "go", "rust"}:
                tail = re.split(r"[.:]", imported)[-1]
                identifiers = sorted(
                    candidate["id"] for candidate in self.symbols.values()
                    if candidate["kind"] in _REFERENCE_KINDS
                    and (
                        candidate["name"] == tail
                        or candidate["qualified_name"] == imported
                        or candidate["qualified_name"].endswith("." + imported)
                        or candidate["qualified_name"].endswith("::" + imported)
                    )
                )
                details["match_model"] = "LEXICAL_NAME_CANDIDATE_NOT_RESOLVED"
            self.add_candidate_edges(
                self.file_nodes[path], identifiers, "imports", path,
                symbol["line_start"], 0, "lexical_import", details,
                unresolved_if_empty=True,
            )

    def resolve_lexical(self, path: str, imported: str, language: str) -> list[str]:
        paths = sorted(self.entries)
        suffix = PurePosixPath(path).suffix.lower()
        if language in {"javascript", "typescript"} and imported.startswith("."):
            parts = path.split("/")[:-1]
            for item in imported.replace("\\", "/").split("/"):
                if item == "..":
                    if not parts:
                        return []
                    parts.pop()
                elif item not in ("", "."):
                    parts.append(item)
            base = "/".join(parts)
            extensions = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json")
            candidates = [base] + [base + ext for ext in extensions]
            candidates += [base + "/index" + ext for ext in extensions]
            return [candidate for candidate in candidates if candidate in self.entries]
        if language in {"c", "cpp"}:
            base = "/".join(path.split("/")[:-1] + [imported])
            exact = [base] if base in self.entries else []
            if exact:
                return exact
        normalized = imported.replace(".", "/").replace("::", "/").strip()
        normalized = normalized.strip("{} ")
        if not normalized or normalized.startswith(("<", ">")):
            return []
        matches: list[str] = []
        for candidate in paths:
            if candidate == normalized:
                matches.append(candidate)
                continue
            candidate_noext = str(PurePosixPath(candidate).with_suffix(""))
            if candidate_noext.endswith("/" + normalized) or candidate_noext == normalized:
                matches.append(candidate)
                continue
            if language in {"java", "csharp", "go", "rust"} and "/" + normalized.replace("/", ".") in candidate:
                matches.append(candidate)
        return sorted(set(matches))

    def finish(self, structure_raw: bytes) -> bytes:
        for path in sorted(self.entries):
            entry = self.entries[path]
            if entry["language"] == "python" and entry["analyzer"] != "none":
                try:
                    text = self.files[path].decode("utf-8-sig", "strict")
                except UnicodeDecodeError:
                    self.warnings[path].add("non_utf8_source")
                else:
                    self.scan_python(path, text)
            else:
                self.scan_lexical_imports(path)
        self.edges.sort(key=lambda edge: (
            edge["path"], edge["line"], edge["column"], edge["relation"],
            edge["source"], edge["target"] or "", edge["resolution"], edge["id"],
        ))
        if len(self.nodes) > MAX_NODES or len(self.edges) > MAX_EDGES:
            raise GraphConstructionLimit("COLD L5 graph exceeds bounded node or edge count")
        files: list[dict] = []
        for path in sorted(self.entries):
            entry = self.entries[path]
            if entry["analyzer"] == "none":
                analysis = "NOT_AVAILABLE"
            elif entry["language"] == "python":
                analysis = "PYTHON_AST_CONSERVATIVE"
            else:
                analysis = "LEXICAL_IMPORTS_ONLY"
            warnings = sorted(self.warnings[path])
            files.append({
                "path": path, "node_id": self.file_nodes[path], "language": entry["language"],
                "analysis": analysis, "partial": bool(warnings), "warnings": warnings,
                "completeness": "NOT_GUARANTEED",
            })
        relation_counts = {relation: 0 for relation in RELATION_TYPES}
        resolution_counts = {resolution: 0 for resolution in RESOLUTION_STATES}
        for edge in self.edges:
            relation_counts[edge["relation"]] += 1
            resolution_counts[edge["resolution"]] += 1
        truncated = any("edge_limit_exceeded" in self.warnings[path] for path in self.entries)
        graph = {
            "schema": SCHEMA,
            "level": "L5",
            "analyzer_version": ANALYZER_VERSION,
            "structure_schema": STRUCTURE_SCHEMA,
            "structure_sha256": hashlib.sha256(structure_raw).hexdigest(),
            "source_files": len(files),
            "source_inventory_sha256": self.structure["source_inventory_sha256"],
            "completeness": "NOT_GUARANTEED",
            "partial": any(file["partial"] for file in files),
            "truncated": truncated,
            "warning": "Static evidence only; absence of an edge does not prove absence of a dependency.",
            "dynamic_coverage": "DETECTED_EVIDENCE_ONLY_NOT_EXHAUSTIVE",
            "limits": {
                "graph_bytes": MAX_GRAPH_BYTES, "nodes": MAX_NODES, "edges": MAX_EDGES,
                "edges_per_file": MAX_EDGES_PER_FILE,
                "candidates_per_reference": MAX_CANDIDATES_PER_REFERENCE,
                "exploration_depth": MAX_EXPLORATION_DEPTH,
                "explored_nodes_per_query": MAX_EXPLORED_NODES,
            },
            "coverage": {
                "source_files": len(files), "nodes": len(self.nodes), "relations": len(self.edges),
                "partial_files": sum(file["partial"] for file in files),
                "relation_types": relation_counts, "resolutions": resolution_counts,
            },
            "files": files,
            "nodes": [self.nodes[identifier] for identifier in sorted(self.nodes, key=lambda item: (self.nodes[item]["path"], self.nodes[item]["type"], item))],
            "edges": self.edges,
        }
        result = _canonical(graph) + b"\n"
        if len(result) > MAX_GRAPH_BYTES:
            raise GraphConstructionLimit("COLD L5 graph exceeds bounded size; choose L3/L4 or reduce the export scope")
        validate_graph(json.loads(result), self.structure)
        return result


def build_dependency_graph(files: Mapping[str, bytes], structure_raw: bytes) -> bytes:
    structure = json.loads(structure_raw)
    if structure.get("schema") != STRUCTURE_SCHEMA:
        raise ValueError("L5 graph construction requires the L4 structural index")
    inventory = {
        path: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        for path, data in files.items()
    }
    validate_structure_association(structure, inventory)
    node_count = sum(1 + len(entry["symbols"]) for entry in structure["files"])
    if node_count > MAX_NODES:
        raise GraphConstructionLimit("COLD L5 graph exceeds bounded node or edge count")
    return _GraphBuilder(files, structure).finish(structure_raw)


def _object(value: object, name: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"Invalid L5 graph {name}")
    return value


def validate_graph(graph: object, structure: dict) -> dict:
    root = _object(graph, "root")
    if root.get("schema") != SCHEMA or root.get("level") != "L5":
        raise ValueError("Invalid COLD L5 graph schema")
    if root.get("structure_schema") != STRUCTURE_SCHEMA:
        raise ValueError("L5 graph requires the L4 structural schema")
    for key in ("structure_sha256", "source_inventory_sha256"):
        if not isinstance(root.get(key), str) or re.fullmatch(r"[0-9a-f]{64}", root[key]) is None:
            raise ValueError("Invalid L5 graph association digest")
    if root.get("source_inventory_sha256") != structure.get("source_inventory_sha256"):
        raise ValueError("L5 graph and L4 index source inventories differ")
    files = root.get("files")
    nodes = root.get("nodes")
    edges = root.get("edges")
    if not isinstance(files, list) or len(files) != root.get("source_files") or len(files) > 50000:
        raise ValueError("Invalid L5 graph file inventory")
    if not isinstance(nodes, list) or len(nodes) > MAX_NODES or not isinstance(edges, list) or len(edges) > MAX_EDGES:
        raise ValueError("Invalid L5 graph size")
    file_paths = {entry["path"] for entry in structure["files"]}
    expected_nodes = {file_node_id(path) for path in file_paths} | {
        symbol["id"] for entry in structure["files"] for symbol in entry["symbols"]
    }
    seen_files: set[str] = set()
    for raw in files:
        entry = _object(raw, "file")
        path = entry.get("path")
        if not isinstance(path, str) or path not in file_paths or path in seen_files:
            raise ValueError("Invalid or duplicate L5 graph file")
        seen_files.add(path)
        if entry.get("node_id") != file_node_id(path) or entry.get("completeness") != "NOT_GUARANTEED":
            raise ValueError("Invalid L5 graph file association")
        if entry.get("analysis") not in {"PYTHON_AST_CONSERVATIVE", "LEXICAL_IMPORTS_ONLY", "NOT_AVAILABLE"}:
            raise ValueError("Invalid L5 graph analysis coverage")
        if type(entry.get("partial")) is not bool or not isinstance(entry.get("warnings"), list):
            raise ValueError("Invalid L5 graph file status")
    if seen_files != file_paths:
        raise ValueError("L5 graph file inventory is incomplete")
    symbol_nodes_by_path: dict[str, set[str]] = {path: set() for path in file_paths}
    for entry in structure["files"]:
        symbol_nodes_by_path[entry["path"]] = {symbol["id"] for symbol in entry["symbols"]}
    seen_nodes: set[str] = set()
    for raw in nodes:
        node = _object(raw, "node")
        identifier = node.get("id")
        if not isinstance(identifier, str) or identifier in seen_nodes or identifier not in expected_nodes:
            raise ValueError("Invalid or duplicate L5 graph node")
        if node.get("type") not in {"file", "symbol"} or node.get("path") not in file_paths:
            raise ValueError("Invalid L5 graph node metadata")
        if node["type"] == "file" and identifier != file_node_id(node["path"]):
            raise ValueError("Invalid L5 file node identity")
        if node["type"] == "symbol" and identifier not in symbol_nodes_by_path[node["path"]]:
            raise ValueError("L5 symbol node does not belong to its L4 file")
        seen_nodes.add(identifier)
    if seen_nodes != expected_nodes:
        raise ValueError("L5 graph does not reference the complete L4 node inventory")
    seen_edges: set[str] = set()
    relation_counts = {relation: 0 for relation in RELATION_TYPES}
    resolution_counts = {resolution: 0 for resolution in RESOLUTION_STATES}
    for raw in edges:
        edge = _object(raw, "edge")
        identifier = edge.get("id")
        if not isinstance(identifier, str) or identifier in seen_edges or _edge_id(edge) != identifier:
            raise ValueError("Invalid or duplicate L5 relationship identity")
        if edge.get("source") not in seen_nodes or edge.get("target") not in seen_nodes | {None}:
            raise ValueError("Invalid L5 relationship endpoint")
        if edge.get("relation") not in RELATION_TYPES or edge.get("resolution") not in RESOLUTION_STATES:
            raise ValueError("Invalid L5 relationship type or resolution")
        if edge.get("path") not in file_paths or type(edge.get("line")) is not int or edge["line"] < 1:
            raise ValueError("Invalid L5 relationship evidence")
        if type(edge.get("column")) is not int or edge["column"] < 0:
            raise ValueError("Invalid L5 relationship column")
        if not isinstance(edge.get("detection"), str) or not edge["detection"] or not isinstance(edge.get("details"), dict):
            raise ValueError("Invalid L5 relationship detection metadata")
        seen_edges.add(identifier)
        relation_counts[edge["relation"]] += 1
        resolution_counts[edge["resolution"]] += 1
    coverage = root.get("coverage")
    expected_coverage = {
        "source_files": len(files), "nodes": len(nodes), "relations": len(edges),
        "partial_files": sum(bool(entry["partial"]) for entry in files),
        "relation_types": relation_counts, "resolutions": resolution_counts,
    }
    if coverage != expected_coverage:
        raise ValueError("L5 graph coverage counts do not match its contents")
    if root.get("completeness") != "NOT_GUARANTEED" or type(root.get("partial")) is not bool or type(root.get("truncated")) is not bool:
        raise ValueError("Invalid L5 graph completeness metadata")
    if root["partial"] != any(bool(entry["partial"]) for entry in files):
        raise ValueError("L5 graph partial status does not match file coverage")
    if root["truncated"] != any("edge_limit_exceeded" in entry["warnings"] for entry in files):
        raise ValueError("L5 graph truncation status does not match file coverage")
    return root


def validate_association(
    graph: dict,
    structure: dict,
    inventory: Mapping[str, Mapping[str, object]],
    structure_raw: bytes,
) -> None:
    validate_structure_association(structure, inventory)
    validate_graph(graph, structure)
    if graph.get("structure_sha256") != hashlib.sha256(structure_raw).hexdigest():
        raise ValueError("L5 graph does not match the archived L4 structural index")
    if graph.get("source_inventory_sha256") != source_inventory_digest(inventory):
        raise ValueError("L5 graph does not match the archive source inventory")


def read_graph(raw: bytes, structure: dict) -> dict:
    if len(raw) > MAX_GRAPH_BYTES:
        raise ValueError("L5 graph exceeds maximum size")
    try:
        graph = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Malformed L5 graph JSON") from exc
    return validate_graph(graph, structure)


def _query_indexes(graph: dict, structure: dict) -> tuple[dict, dict, dict]:
    nodes = {node["id"]: node for node in graph["nodes"]}
    files = {entry["path"]: entry for entry in graph["files"]}
    symbols = {
        symbol["id"]: symbol
        for entry in structure["files"]
        for symbol in entry["symbols"]
    }
    return nodes, files, symbols


def _node_summary(
    graph: dict,
    structure: dict,
    identifier: str,
    indexes: tuple[dict, dict, dict] | None = None,
) -> dict:
    nodes, files, symbols = indexes or _query_indexes(graph, structure)
    node = nodes[identifier]
    if node["type"] == "file":
        entry = files[node["path"]]
        return {
            "id": identifier, "type": "file", "path": node["path"],
            "language": entry["language"], "analysis": entry["analysis"],
        }
    symbol = symbols[identifier]
    return {
        "id": identifier, "type": "symbol", "path": node["path"],
        "kind": symbol["kind"], "name": symbol["name"],
        "qualified_name": symbol["qualified_name"],
        "line_start": symbol["line_start"], "line_end": symbol["line_end"],
        "recognition": symbol["recognition"], "evidence": symbol["evidence"],
    }


def resolve_targets(graph: dict, structure: dict, query: str, path: str | None = None) -> list[dict]:
    if not isinstance(query, str) or not query or "\n" in query or "\r" in query or len(query) > 4096:
        raise ValueError("Graph target must be a nonempty single-line string of at most 4096 characters")
    if path is None:
        file_matches = [node["id"] for node in graph["nodes"] if node["type"] == "file" and node["path"] == query]
        if file_matches:
            identifiers = file_matches
        elif any(node["id"] == query for node in graph["nodes"]):
            identifiers = [query]
        else:
            identifiers = [symbol["id"] for symbol in select_symbols(structure, query, exact=True)]
    else:
        identifiers = [symbol["id"] for symbol in select_symbols(structure, query, path=path, exact=True)]
    identifiers = sorted(set(identifiers))
    if not identifiers:
        raise ValueError("Graph target not found; use an exact path, symbol name, qualified name or stable identifier")
    if len(identifiers) > MAX_TARGETS_PER_QUERY:
        raise ValueError("Graph target is ambiguous; narrow it with --path or a stable identifier")
    indexes = _query_indexes(graph, structure)
    return [_node_summary(graph, structure, identifier, indexes) for identifier in identifiers]


def _validate_filters(graph: dict, relations: Iterable[str], resolutions: Iterable[str], direction: str) -> tuple[set[str], set[str]]:
    relation_set = set(relations)
    resolution_set = set(resolutions)
    if any(not isinstance(item, str) or not item for item in relation_set | resolution_set):
        raise ValueError("Graph filters must be nonempty strings")
    if not relation_set <= set(RELATION_TYPES) or not resolution_set <= set(RESOLUTION_STATES):
        raise ValueError("Unknown graph relation or resolution filter")
    if direction not in DIRECTIONS:
        raise ValueError("Invalid graph traversal direction")
    return relation_set, resolution_set


def _present_edge(
    graph: dict,
    structure: dict,
    edge: dict,
    indexes: tuple[dict, dict, dict] | None = None,
) -> dict:
    record = dict(edge)
    record["source_node"] = _node_summary(graph, structure, edge["source"], indexes)
    record["target_node"] = _node_summary(graph, structure, edge["target"], indexes) if edge["target"] is not None else None
    return record


def _stats(relations: list[dict], unresolved: list[dict]) -> dict:
    return {
        "relation_total": len(relations),
        "unresolved_evidence_total": len(unresolved),
        "resolved_total": sum(edge["resolution"] == "resolved" for edge in relations),
        "candidate_total": sum(edge["resolution"] == "candidate" for edge in relations),
        "unresolved_total": sum(edge["resolution"] == "unresolved" for edge in relations) + len(unresolved),
    }


def _expanded_endpoint_ids(graph: dict, targets: list[dict]) -> set[str]:
    identifiers = {target["id"] for target in targets}
    file_paths = {target["path"] for target in targets if target["type"] == "file"}
    if file_paths:
        identifiers.update(
            node["id"] for node in graph["nodes"] if node["path"] in file_paths
        )
    return identifiers


def direct_query(
    graph: dict,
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
    relation_set, resolution_set = _validate_filters(graph, relations, resolutions, direction)
    targets = resolve_targets(graph, structure, query, path)
    identifiers = _expanded_endpoint_ids(graph, targets)

    def selected(edge: dict) -> bool:
        return (not relation_set or edge["relation"] in relation_set) and (
            not resolution_set or edge["resolution"] in resolution_set
        )

    if direction == "outbound":
        matches = [edge for edge in graph["edges"] if edge["source"] in identifiers and selected(edge)]
        local = []
    else:
        matches = [edge for edge in graph["edges"] if edge["target"] in identifiers and selected(edge)]
        local = [
            edge for edge in graph["edges"]
            if edge["source"] in identifiers and edge["resolution"] == "unresolved" and selected(edge)
        ]
    indexes = _query_indexes(graph, structure)
    relations_out = [_present_edge(graph, structure, edge, indexes) for edge in matches]
    unresolved_out = [_present_edge(graph, structure, edge, indexes) for edge in local]
    stats = _stats(relations_out, unresolved_out)
    stats["endpoint_node_total"] = len(identifiers)
    stats["expansion"] = "DIRECT_ONLY"
    return {"targets": targets, "relations": relations_out, "unresolved": unresolved_out, "stats": stats}


def explore_query(
    graph: dict,
    structure: dict,
    query: str,
    *,
    path: str | None = None,
    direction: str = "inbound",
    depth: int = 1,
    relations: Iterable[str] = (),
    resolutions: Iterable[str] = (),
) -> dict:
    relation_set, resolution_set = _validate_filters(graph, relations, resolutions, direction)
    if type(depth) is not int or not 0 <= depth <= MAX_EXPLORATION_DEPTH:
        raise ValueError(f"Graph depth must be an integer in 0..{MAX_EXPLORATION_DEPTH}")
    targets = resolve_targets(graph, structure, query, path)
    roots = _expanded_endpoint_ids(graph, targets)
    outgoing: dict[str, list[dict]] = {node["id"]: [] for node in graph["nodes"]}
    incoming: dict[str, list[dict]] = {node["id"]: [] for node in graph["nodes"]}
    for edge in graph["edges"]:
        if relation_set and edge["relation"] not in relation_set:
            continue
        if resolution_set and edge["resolution"] not in resolution_set:
            continue
        outgoing[edge["source"]].append(edge)
        if edge["target"] is not None:
            incoming[edge["target"]].append(edge)
    for adjacency in (outgoing, incoming):
        for group in adjacency.values():
            group.sort(key=lambda edge: edge["id"])

    def incident(identifier: str) -> list[tuple[dict, str | None]]:
        found: dict[str, tuple[dict, str | None]] = {}
        if direction in {"outbound", "both"}:
            for edge in outgoing[identifier]:
                found[edge["id"]] = (edge, edge["target"])
        if direction in {"inbound", "both"}:
            for edge in incoming[identifier]:
                found[edge["id"]] = (edge, edge["source"])
        return [found[key] for key in sorted(found)]

    depths = {identifier: 0 for identifier in roots}
    queue = deque(sorted(roots))
    selected: dict[str, tuple[dict, int]] = {}
    cycle_edges: set[str] = set()
    while queue:
        identifier = queue.popleft()
        current_depth = depths[identifier]
        if current_depth >= depth:
            continue
        for edge, following in incident(identifier):
            selected.setdefault(edge["id"], (edge, current_depth + 1))
            if following is None:
                continue
            if following in depths:
                cycle_edges.add(edge["id"])
                continue
            if len(depths) >= MAX_EXPLORED_NODES:
                raise ValueError("Graph exploration node limit exceeded; narrow the target, filters or depth")
            depths[following] = current_depth + 1
            queue.append(following)
    if len(depths) > MAX_EXPLORED_NODES:
        raise ValueError("Graph exploration node limit exceeded")
    visited = set(depths)
    frontier = {identifier for identifier, value in depths.items() if value == depth}
    relation_records = [
        (edge, edge_depth) for edge, edge_depth in selected.values()
    ]
    relation_records.sort(key=lambda item: (item[1], item[0]["path"], item[0]["line"], item[0]["id"]))
    relations_out = []
    indexes = _query_indexes(graph, structure)
    for edge, edge_depth in relation_records:
        record = _present_edge(graph, structure, edge, indexes)
        record["traversal_depth"] = edge_depth
        record["evidence_only"] = False
        relations_out.append(record)
    returned_ids = set(selected)
    local: list[dict] = []
    for edge in graph["edges"]:
        if edge["id"] in returned_ids or edge["source"] not in visited or edge["resolution"] != "unresolved":
            continue
        if relation_set and edge["relation"] not in relation_set:
            continue
        if resolution_set and edge["resolution"] not in resolution_set:
            continue
        record = _present_edge(graph, structure, edge, indexes)
        record["traversal_depth"] = depths[edge["source"]]
        record["evidence_only"] = True
        local.append(record)
        returned_ids.add(edge["id"])
    local.sort(key=lambda edge: (edge["traversal_depth"], edge["path"], edge["line"], edge["id"]))
    pending: set[str] = set()
    for identifier in frontier:
        for edge, _following in incident(identifier):
            if edge["id"] not in returned_ids:
                pending.add(edge["id"])
    nodes_out = []
    for identifier in sorted(visited, key=lambda item: (depths[item], item)):
        record = _node_summary(graph, structure, identifier, indexes)
        record["depth"] = depths[identifier]
        record["root"] = identifier in roots
        nodes_out.append(record)
    frontier_out = [_node_summary(graph, structure, identifier, indexes) for identifier in sorted(frontier) if any(
        edge["id"] in pending for edge, _following in incident(identifier)
    )]
    stats = _stats(relations_out, local)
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
    })
    return {
        "targets": targets, "nodes": nodes_out, "relations": relations_out,
        "unresolved": local, "frontier": frontier_out, "stats": stats,
    }
