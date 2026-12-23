"""Technical L5 dependency graph tests; standard library only."""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    import tkinter as _tkinter
except ImportError:
    _tkinter = types.ModuleType("tkinter")
    _tkinter.Tk = object
    for _name in ("ttk", "filedialog", "messagebox", "simpledialog"):
        _module = types.ModuleType(f"tkinter.{_name}")
        setattr(_tkinter, _name, _module)
        sys.modules[f"tkinter.{_name}"] = _module
    sys.modules["tkinter"] = _tkinter

import exporter_gui as gui
import dumpit_tool.cold_codec as cold
import dumpit_tool.cold_partitions as cold_partitions
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_levels import INDEX_PATH, GRAPH_PATH
from dumpit_tool.cold_structure import build_structure_index, validate_structure_index
from dumpit_tool.cold_graph import (
    SCHEMA,
    build_dependency_graph,
    direct_query,
    explore_query,
    read_graph,
    validate_graph,
)
from tests.cold_legacy_fixtures import write_legacy_l5_fixture
from tests.cold_source_identity import canonical_lf


def _sources() -> dict[str, bytes]:
    return {
        "pkg/__init__.py": b"",
        "pkg/base.py": (
            b"class Base:\n"
            b"    pass\n"
            b"def helper():\n"
            b"    return 1\n"
            b"def homonym():\n"
            b"    return 'base'\n"
        ),
        "pkg/other.py": (
            b"def homonym():\n"
            b"    return 'other'\n"
            b"def helper():\n"
            b"    return 2\n"
        ),
        "pkg/a.py": (
            b"from pkg.base import Base, helper\n"
            b"from pkg import other\n"
            b"import importlib\n"
            b"class Local(Base):\n"
            b"    def method(self):\n"
            b"        return helper()\n"
            b"    def homonym(self):\n"
            b"        return 1\n"
            b"def run():\n"
            b"    return other.homonym()\n"
            b"def dynamic(name):\n"
            b"    return importlib.import_module(name)\n"
            b"def dispatch(name):\n"
            b"    return getattr(other, name)\n"
        ),
        "pkg/b.py": (
            b"from pkg.a import run\n"
            b"def helper():\n"
            b"    return run()\n"
        ),
        "pkg/c.py": (
            b"from pkg.b import helper\n"
            b"def loop():\n"
            b"    return helper()\n"
        ),
        "pkg/d.py": (
            b"def load(name):\n"
            b"    return __import__(name)\n"
            b"def event(callback):\n"
            b"    return dispatch(callback)\n"
        ),
        "pkg/crlf.py": b"def crlf():\r\n    return 1\r\n",
        "src/a.js": (
            b"import { helper } from \"./b.js\";\n"
            b"function run() { return helper(); }\n"
        ),
        "src/b.js": b"export function helper() { return 1; }\n",
        "README.md": b"plain text\n",
        "binary.py": b"\xff\x00",
        "broken.py": b"def broken(:\n",
    }


class ColdGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = _sources()
        cls.structure_raw = build_structure_index(cls.sources)
        cls.structure = validate_structure_index(json.loads(cls.structure_raw))
        cls.graph_raw = build_dependency_graph(cls.sources, cls.structure_raw)
        cls.graph = read_graph(cls.graph_raw, cls.structure)
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name)
        cls.archive = base / "graph.cold"
        write_legacy_l5_fixture(cls.archive, cls.sources)
        cls.decoder = base / "DumpIt_COLD_L6_decoder.txt"
        cls.decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def _call(self, operation: str, *args, **kwargs):
        function = {
            "structure": cold.structure_cold,
            "symbols": cold.symbols_cold,
            "symbol": cold.symbol_cold,
            "dependencies": cold.dependencies_cold,
            "references": cold.references_cold,
            "impact": cold.impact_cold,
            "graph": cold.graph_cold,
        }[operation]
        with self.archive.open("rb") as stream:
            return function(stream, *args, **kwargs)

    def _run(self, standalone: bool, *args):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT)
        prefix = [sys.executable, str(self.decoder)] if standalone else [
            sys.executable, "-m", "dumpit_tool.cold_codec",
        ]
        return subprocess.run(
            [*prefix, *(str(item) for item in args)],
            capture_output=True,
            env=environment,
            timeout=30,
        )

    def test_deterministic_graph_and_stable_unique_identities(self):
        reversed_sources = {path: self.sources[path] for path in reversed(sorted(self.sources))}
        structure = build_structure_index(reversed_sources)
        self.assertEqual(structure, self.structure_raw)
        self.assertEqual(build_dependency_graph(reversed_sources, structure), self.graph_raw)
        self.assertEqual(self.graph["schema"], SCHEMA)
        self.assertEqual(self.graph["level"], "L5")
        self.assertEqual(self.graph["completeness"], "NOT_GUARANTEED")
        self.assertEqual(
            self.graph["structure_sha256"], hashlib.sha256(self.structure_raw).hexdigest(),
        )
        node_ids = [node["id"] for node in self.graph["nodes"]]
        edge_ids = [edge["id"] for edge in self.graph["edges"]]
        self.assertEqual(len(node_ids), len(set(node_ids)))
        self.assertEqual(len(edge_ids), len(set(edge_ids)))
        l4_ids = {
            symbol["id"] for entry in self.structure["files"] for symbol in entry["symbols"]
        }
        self.assertTrue(l4_ids <= set(node_ids))
        for edge in self.graph["edges"]:
            self.assertIn(edge["resolution"], {"resolved", "candidate", "unresolved"})
            self.assertIn(edge["relation"], {
                "imports", "references", "calls", "inherits",
                "dynamic_import", "dynamic_reference", "dynamic_dispatch",
            })
            self.assertGreaterEqual(edge["line"], 1)
            self.assertIn(edge["path"], self.sources)

    def test_archive_preserves_sources_and_l3_l4_navigation(self):
        with self.archive.open("rb") as stream:
            decoded = cold.decode_cold(stream)
        self.assertIn(INDEX_PATH, decoded)
        self.assertIn(GRAPH_PATH, decoded)
        self.assertEqual(decoded[INDEX_PATH], self.structure_raw)
        manifest = json.loads(decoded[GRAPH_PATH])
        self.assertEqual(manifest["schema"], cold_partitions.SCHEMA)
        for key, value in self.graph["coverage"].items():
            self.assertEqual(manifest["coverage"][key], value, key)
        for path, data in self.sources.items():
            self.assertEqual(decoded[path], data)
            with self.archive.open("rb") as stream:
                self.assertEqual(cold.extract_cold(stream, path), data)
        self.assertEqual(gui._read_cold_files(self.archive), self.sources)
        with self.archive.open("rb") as stream:
            verified = cold.verify_cold(stream)
        self.assertEqual(verified["payload_scope"], "FULL")
        self.assertEqual(verified["verification_scope"], "FULL")
        self.assertEqual(self._call("structure", "pkg/a.py")["operation"], "structure")
        self.assertEqual(self._call("symbols", "helper")["total"] >= 3, True)
        symbol = self._call("symbol", "a.py.Local.method", include_code=True)
        self.assertEqual(symbol["matches"][0]["qualified_name"], "a.py.Local.method")
        self.assertTrue(symbol["code"])

    def test_direct_and_inverse_imports_with_filters(self):
        outgoing = self._call("dependencies", "pkg/a.py", output_bytes=None)
        imports = [edge for edge in outgoing["relations"] if edge["relation"] == "imports"]
        self.assertTrue(any(
            edge["target_node"]["path"] == "pkg/base.py" and edge["resolution"] == "resolved"
            for edge in imports
        ))
        self.assertTrue(any(
            edge["target_node"]["path"] == "pkg/other.py" and edge["resolution"] == "resolved"
            for edge in imports
        ))
        incoming = self._call("references", "pkg/base.py", output_bytes=None)
        self.assertTrue(any(
            edge["relation"] == "imports" and edge["source_node"]["path"] == "pkg/a.py"
            for edge in incoming["relations"]
        ))
        filtered = self._call(
            "dependencies", "pkg/a.py", relations=("imports",),
            resolutions=("resolved",), output_bytes=None,
        )
        self.assertTrue(filtered["relations"])
        self.assertTrue(all(
            edge["relation"] == "imports" and edge["resolution"] == "resolved"
            for edge in filtered["relations"]
        ))
        with self.assertRaisesRegex(ValueError, "Unknown graph relation"):
            self._call("dependencies", "pkg/a.py", relations=("not-a-relation",))

    def test_supported_calls_references_and_inheritance(self):
        method = self._call("dependencies", "a.py.Local.method", output_bytes=None)
        self.assertTrue(any(
            edge["relation"] == "calls" and edge["resolution"] == "resolved"
            and edge["target_node"]["qualified_name"] == "base.py.helper"
            for edge in method["relations"]
        ))
        references = self._call("references", "base.py.helper", output_bytes=None)
        self.assertTrue(any(
            edge["relation"] == "calls" and edge["source_node"]["qualified_name"] == "a.py.Local.method"
            for edge in references["relations"]
        ))
        inheritance = self._call(
            "dependencies", "a.py.Local", relations=("inherits",), output_bytes=None,
        )
        self.assertTrue(any(
            edge["resolution"] == "resolved"
            and edge["target_node"]["qualified_name"] == "base.py.Base"
            for edge in inheritance["relations"]
        ))

    def test_homonyms_remain_distinct_and_path_disambiguates(self):
        result = direct_query(self.graph, self.structure, "homonym", direction="outbound")
        self.assertGreaterEqual(len(result["targets"]), 3)
        self.assertEqual(
            len({target["id"] for target in result["targets"]}), len(result["targets"]),
        )
        narrowed = direct_query(
            self.graph, self.structure, "homonym", path="pkg/other.py", direction="outbound",
        )
        self.assertEqual(len(narrowed["targets"]), 1)
        self.assertEqual(narrowed["targets"][0]["path"], "pkg/other.py")
        run = self._call("dependencies", "a.py.run", output_bytes=None)
        self.assertTrue(any(
            edge["relation"] == "calls" and edge["resolution"] == "resolved"
            and edge["target_node"]["qualified_name"] == "other.py.homonym"
            for edge in run["relations"]
        ))

    def test_cycles_are_bounded_and_not_duplicated(self):
        result = self._call("impact", "pkg/a.py", direction="both", depth=4, output_bytes=None)
        self.assertLessEqual(result["stats"]["max_depth"], 4)
        identifiers = [edge["id"] for edge in result["relations"]]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        node_ids = [node["id"] for node in result["nodes"]]
        self.assertEqual(len(node_ids), len(set(node_ids)))
        self.assertGreater(result["stats"]["cycle_relation_total"], 0)
        with self.assertRaisesRegex(ValueError, "depth"):
            self._call("impact", "pkg/a.py", depth=5)

    def test_multilanguage_lexical_coverage_is_explicit_and_partial(self):
        sources = {
            "demo/B.java": b"package demo;\npublic class B {\n}\n",
            "demo/A.java": b"package demo;\nimport demo.B;\nclass A {\n}\n",
            "Demo/B.cs": b"namespace Demo {\nclass B {\n}\n}\n",
            "Demo/A.cs": b"using Demo;\nnamespace Demo {\nclass A {\n}\n}\n",
            "src/b.hpp": b"#pragma once\nvoid helper();\n",
            "src/a.cpp": b"#include \"b.hpp\"\nvoid run() { helper(); }\n",
            "demo/b/b.go": b"package b\nfunc Helper() {\n}\n",
            "demo/a/a.go": b"package a\nimport \"demo/b\"\nfunc Run() {\n}\n",
            "src/b.rs": b"pub fn helper() {\n}\n",
            "src/a.rs": b"use crate::b;\npub fn run() {\n}\n",
            "src/b.ts": b"export function helper() { return 1; }\n",
            "src/a.ts": b"import { helper } from \"./b\";\nexport function run() { return helper(); }\n",
        }
        structure_raw = build_structure_index(sources)
        structure = validate_structure_index(json.loads(structure_raw))
        graph = read_graph(build_dependency_graph(sources, structure_raw), structure)
        for path in (
            "demo/A.java", "Demo/A.cs", "src/a.cpp", "demo/a/a.go", "src/a.rs", "src/a.ts",
        ):
            with self.subTest(path=path):
                result = direct_query(graph, structure, path, direction="outbound")
                imports = [edge for edge in result["relations"] if edge["relation"] == "imports"]
                self.assertTrue(imports)
                self.assertTrue(all(edge["resolution"] in {"candidate", "unresolved"} for edge in imports))
                self.assertFalse(any(edge["resolution"] == "resolved" for edge in imports))
                self.assertEqual(result["targets"][0]["analysis"], "LEXICAL_IMPORTS_ONLY")
        for path, expected in (
            ("demo/A.java", "demo/B.java"),
            ("src/a.cpp", "src/b.hpp"),
            ("src/a.ts", "src/b.ts"),
        ):
            result = direct_query(graph, structure, path, direction="outbound")
            self.assertTrue(any(
                edge["resolution"] == "candidate" and edge["target_node"]["path"] == expected
                for edge in result["relations"]
            ))

    def test_dynamic_references_are_visible_and_unresolved(self):
        dynamic = self._call("dependencies", "a.py.dynamic", output_bytes=None)
        self.assertTrue(any(
            edge["relation"] == "dynamic_import" and edge["resolution"] == "unresolved"
            and edge["target"] is None and edge["details"]["mechanism"] == "importlib_import_module"
            for edge in dynamic["relations"]
        ))
        dispatch = self._call("dependencies", "a.py.dispatch", output_bytes=None)
        self.assertTrue(any(
            edge["relation"] == "dynamic_dispatch" and edge["resolution"] == "unresolved"
            and edge["details"]["mechanism"] == "reflection"
            for edge in dispatch["relations"]
        ))
        load = self._call("dependencies", "d.py.load", output_bytes=None)
        self.assertTrue(any(edge["relation"] == "dynamic_import" for edge in load["relations"]))
        impact = self._call("impact", "pkg/d.py", direction="inbound", output_bytes=None)
        self.assertTrue(impact["unresolved"])
        self.assertTrue(all(edge["evidence_only"] for edge in impact["unresolved"]))
        self.assertEqual(impact["completeness"], "NOT_GUARANTEED")

    def test_lexical_candidates_are_not_promoted_and_unknown_files_remain_available(self):
        javascript = self._call("dependencies", "src/a.js", output_bytes=None)
        imports = [edge for edge in javascript["relations"] if edge["relation"] == "imports"]
        self.assertTrue(imports)
        self.assertTrue(all(edge["resolution"] == "candidate" for edge in imports))
        self.assertTrue(any(edge["target_node"]["path"] == "src/b.js" for edge in imports))
        self.assertFalse(any(edge["relation"] == "calls" for edge in javascript["relations"]))
        self.assertEqual(javascript["targets"][0]["analysis"], "LEXICAL_IMPORTS_ONLY")
        plain = self._call("dependencies", "README.md", output_bytes=None)
        self.assertEqual(plain["relations"], [])
        self.assertEqual(plain["targets"][0]["analysis"], "NOT_AVAILABLE")
        with self.archive.open("rb") as stream:
            self.assertEqual(cold.extract_cold(stream, "README.md"), self.sources["README.md"])
            self.assertEqual(cold.extract_cold(stream, "binary.py"), self.sources["binary.py"])
            self.assertEqual(cold.extract_cold(stream, "broken.py"), self.sources["broken.py"])

    def test_indirect_impact_depth_frontier_and_continuation(self):
        first = self._call("impact", "pkg/a.py", direction="inbound", depth=1, output_bytes=None)
        self.assertTrue(any(node["path"] == "pkg/b.py" for node in first["nodes"]))
        self.assertFalse(any(node["path"] == "pkg/c.py" for node in first["nodes"]))
        self.assertTrue(first["stats"]["depth_limited"])
        self.assertGreater(first["stats"]["unexplored_relation_total"], 0)
        self.assertTrue(first["frontier"])
        frontier = next(node for node in first["frontier"] if node["path"] == "pkg/b.py")
        continued = self._call("impact", frontier["id"], direction="inbound", depth=1, output_bytes=None)
        self.assertTrue(any(node["path"] == "pkg/c.py" for node in continued["nodes"]))
        second = self._call("impact", "pkg/a.py", direction="inbound", depth=2, output_bytes=None)
        self.assertTrue(any(node["path"] == "pkg/c.py" for node in second["nodes"]))

    def test_graph_returns_structured_text_subset(self):
        result = self._call("graph", "pkg/a.py", direction="both", depth=2, output_bytes=None)
        self.assertEqual(result["operation"], "graph")
        self.assertTrue(result["nodes"])
        self.assertTrue(result["relations"])
        self.assertIn("stats", result)
        self.assertIn("graph_coverage", result)
        json.dumps(result, ensure_ascii=False, allow_nan=False)
        for edge in result["relations"]:
            self.assertIn("source_node", edge)
            self.assertIn("target_node", edge)
            self.assertIn("traversal_depth", edge)

    def test_budget_pagination_is_lossless_for_all_l5_commands(self):
        cases = (
            ("dependencies", ("pkg/a.py",), {}),
            ("references", ("base.py.helper",), {}),
            ("impact", ("pkg/a.py",), {"direction": "inbound", "depth": 2}),
            ("graph", ("pkg/a.py",), {"direction": "both", "depth": 1}),
        )
        for operation, args, options in cases:
            with self.subTest(operation=operation):
                unbounded = self._call(operation, *args, **options, output_bytes=None)
                keys = ("targets", "relations", "unresolved")
                if operation in ("impact", "graph"):
                    keys += ("nodes", "frontier")
                collected = {key: [] for key in keys}
                cursor = None
                pages = 0
                while True:
                    result = self._call(
                        operation, *args, **options, limit=1,
                        output_bytes=16384, cursor=cursor,
                    )
                    self.assertLessEqual(len(cold._navigation_json_output(result)), 16384)
                    for key in keys:
                        collected[key].extend(result[key])
                    pages += 1
                    self.assertLess(pages, 500)
                    if result["output"]["complete"]:
                        self.assertIsNone(result["output"]["next_cursor"])
                        break
                    self.assertFalse(result["complete"])
                    self.assertGreater(result["output"]["omitted"], 0)
                    cursor = result["output"]["next_cursor"]
                for key in keys:
                    self.assertEqual(collected[key], unbounded[key], key)

    def test_tiny_budget_and_cross_operation_cursor_fail_closed(self):
        with self.assertRaises(cold.ColdArchiveError):
            self._call("dependencies", "pkg/a.py", output_bytes=1)
        first = self._call("dependencies", "pkg/a.py", limit=1, output_bytes=4096)
        cursor = first["output"]["next_cursor"]
        self.assertIsNotNone(cursor)
        with self.assertRaises(cold.ColdArchiveError):
            self._call("references", "base.py.helper", cursor=cursor, output_bytes=4096)

    def test_stale_or_tampered_graph_association_is_rejected(self):
        changed = dict(self.sources)
        changed["pkg/other.py"] = b"def changed():\n    pass\n"
        changed[INDEX_PATH] = self.structure_raw
        changed[GRAPH_PATH] = self.graph_raw
        stale = self.archive.with_name("stale.cold")
        with stale.open("wb") as stream:
            cold.write_cold(changed, stream, method="zlib")
        with stale.open("rb") as stream:
            with self.assertRaisesRegex(ValueError, "does not match"):
                cold.dependencies_cold(stream, "pkg/a.py")
        tampered = json.loads(self.graph_raw)
        original_resolution = tampered["edges"][0]["resolution"]
        tampered["edges"][0]["resolution"] = "unresolved" if original_resolution != "unresolved" else "candidate"
        changed = dict(self.sources)
        changed[INDEX_PATH] = self.structure_raw
        changed[GRAPH_PATH] = (json.dumps(tampered, sort_keys=True, separators=(",", ":")) + "\n").encode()
        invalid = self.archive.with_name("tampered.cold")
        with invalid.open("wb") as stream:
            cold.write_cold(changed, stream, method="zlib")
        with invalid.open("rb") as stream:
            with self.assertRaisesRegex(ValueError, "identity"):
                cold.graph_cold(stream, "pkg/a.py")

    def test_import_and_diff_exclude_internal_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            target = base / "imported"
            plan = gui.build_dump_import_plan(
                dump_path=self.archive,
                target_root=target,
                overwrite_existing=False,
            )
            result = gui.execute_dump_import_plan(
                plan,
                overwrite_existing=False,
                backup_overwritten=False,
            )
            self.assertEqual(result.created, len(self.sources))
            for path, data in self.sources.items():
                self.assertEqual((target / path).read_bytes(), data)
            self.assertFalse((target / INDEX_PATH).exists())
            self.assertFalse((target / GRAPH_PATH).exists())
            utf8_sources = {
                path: data for path, data in self.sources.items()
                if path != "binary.py"
            }
            first_utf8 = base / "first-utf8.cold"
            write_legacy_l5_fixture(first_utf8, utf8_sources)
            changed_sources = dict(utf8_sources)
            changed_sources["pkg/other.py"] = b"def changed():\n    pass\n"
            second = base / "second.cold"
            write_legacy_l5_fixture(second, changed_sources)
            diff = gui.load_dump_diff(first_utf8, second)
            self.assertEqual(diff.modified, ["pkg/other.py"])
            self.assertNotIn(INDEX_PATH, diff.modified + diff.added + diff.removed)
            self.assertNotIn(GRAPH_PATH, diff.modified + diff.added + diff.removed)

    def test_integrated_and_standalone_decoder_are_byte_equivalent(self):
        commands = (
            ("structure", self.archive, "pkg/a.py", "--limit", 2, "--output-bytes", 8192),
            ("symbols", self.archive, "helper", "--limit", 2, "--output-bytes", 8192),
            ("symbol", self.archive, "a.py.Local.method", "--code", "--output-bytes", 8192),
            ("dependencies", self.archive, "pkg/a.py", "--limit", 2, "--output-bytes", 8192),
            ("references", self.archive, "base.py.helper", "--limit", 2, "--output-bytes", 8192),
            ("impact", self.archive, "pkg/a.py", "--depth", 2, "--limit", 2, "--output-bytes", 8192),
            ("graph", self.archive, "pkg/a.py", "--depth", 1, "--limit", 2, "--output-bytes", 8192),
            ("context", self.archive, "run", "--depth", 1, "--limit", 2, "--output-bytes", 65536),
            ("extract", self.archive, "pkg/crlf.py"),
        )
        for command in commands:
            with self.subTest(command=command[0]):
                integrated = self._run(False, *command)
                standalone = self._run(True, *command)
                self.assertEqual(integrated.returncode, 0, integrated.stderr)
                self.assertEqual(standalone.returncode, 0, standalone.stderr)
                self.assertEqual(standalone.stdout, integrated.stdout)
                self.assertEqual(standalone.stderr, integrated.stderr)

    def test_standalone_payloads_are_current_canonical_sources(self):
        tree = ast.parse(DECODER_TEXT)
        assignment = next(
            node for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "_PAYLOADS" for target in node.targets)
        )
        payloads = ast.literal_eval(assignment.value)
        self.assertEqual(len(payloads), 16)
        for relative, encoded in payloads:
            with self.subTest(relative=relative):
                if isinstance(encoded, tuple):
                    encoded = "".join(encoded)
                self.assertEqual(
                    zlib.decompress(base64.b85decode(encoded)),
                    canonical_lf((ROOT / relative).read_bytes()),
                )


if __name__ == "__main__":
    unittest.main()
