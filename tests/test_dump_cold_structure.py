"""Technical L4 structural indexing tests; standard library only."""
from __future__ import annotations

import base64
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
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
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_levels import INDEX_PATH
from dumpit_tool.cold_structure import (
    SCHEMA,
    build_structure_index,
    select_symbols,
    structure_symbols,
    validate_structure_index,
)
from tests.cold_source_identity import canonical_lf


def _sources() -> dict[str, bytes]:
    return {
        "pkg/a.py": (
            b"from . import b\n"
            b"from pkg import c\n"
            b"LIMIT=10\n"
            b"class A:\n"
            b"    KIND=\"x\"\n"
            b"    def f(self):\n"
            b"        def inner():\n"
            b"            return 1\n"
            b"        return inner()\n"
            b"    async def stop(self):\n"
            b"        pass\n"
            b"def f():\n"
            b"    pass\n"
        ),
        "pkg/b.py": b"def f():\n    pass\n",
        "pkg/crlf.py": b"class C:\r\n    def f(self):\r\n        return 1\r\n",
        "pkg/duplicates.py": b"import os, os\nA=1; A=2\nA=3\n",
        "src/a.js": (
            b"import x from \"x\";\n"
            b"const LIMIT = 1;\n"
            b"class A {\n"
            b"  f() { return 1; }\n"
            b"}\n"
            b"function f() {\n"
            b"  return 2;\n"
            b"}\n"
        ),
        "src/comments.js": (
            b"/*\nconst FAKE = 1;\nimport fake from \"fake\";\n*/\n"
            b"import real from \"real\";\n"
            b"const REAL = 1;\n"
            b"const TEXT = `\nconst TEMPLATE_FAKE = 2;\n`;\n"
            b"const VALUE = 1; // require(\"fake\")\n"
            b"const required = require(\"real\");\n"
        ),
        "src/A.java": (
            b"package demo;\n"
            b"import java.util.List;\n"
            b"class A {\n"
            b"  void f() {\n"
            b"  }\n"
            b"}\n"
        ),
        "src/a.cs": (
            b"namespace Demo {\n"
            b"class A {\n"
            b"  void f() {\n"
            b"  }\n"
            b"}\n"
            b"}\n"
        ),
        "src/a.cpp": (
            b"#include <vector>\n"
            b"#define LIMIT 3\n"
            b"namespace demo {\n"
            b"struct A {\n"
            b"  void f() {}\n"
            b"};\n"
            b"}\n"
        ),
        "src/a.c": b"int f(void) {\n  return 0;\n}\n",
        "src/a.go": (
            b"package demo\n"
            b"import \"fmt\"\n"
            b"const LIMIT = 1\n"
            b"func f() {\n"
            b"}\n"
        ),
        "src/a.rs": (
            b"use std::fmt;\n"
            b"mod inner {\n"
            b"pub fn f() {\n"
            b"}\n"
            b"}\n"
            b"const LIMIT: u32 = 1;\n"
        ),
        "README.md": b"plain text\n",
        "binary.py": b"\xff\x00",
        "broken.py": b"def broken(:\n",
    }


class ColdStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = _sources()
        cls.raw_index = build_structure_index(cls.sources)
        cls.index = validate_structure_index(json.loads(cls.raw_index))
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name)
        cls.archive = base / "structure.cold"
        gui._write_cold_dump_atomic(cls.archive, cls.sources, cold_level="L4")
        cls.decoder = base / "DumpIt_COLD_L4_decoder.txt"
        cls.decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def _entry(self, path: str) -> dict:
        return next(entry for entry in self.index["files"] if entry["path"] == path)

    def _call(self, operation: str, *args, **kwargs):
        function = {
            "structure": cold.structure_cold,
            "symbols": cold.symbols_cold,
            "symbol": cold.symbol_cold,
        }[operation]
        with self.archive.open("rb") as stream:
            return function(stream, *args, **kwargs)

    def test_analyzer_failure_is_partial_and_does_not_change_payloads(self):
        originals = {"pkg/a.py": self.sources["pkg/a.py"]}
        with mock.patch("dumpit_tool.cold_structure._python_scan", side_effect=RecursionError):
            raw = build_structure_index(originals)
        index = validate_structure_index(json.loads(raw))
        entry = index["files"][0]
        self.assertEqual(entry["index_status"], "partial")
        self.assertTrue(entry["partial"])
        self.assertEqual(entry["warnings"], ["analysis_failed"])
        self.assertEqual(entry["symbols"], [])
        self.assertEqual(originals, {"pkg/a.py": self.sources["pkg/a.py"]})

    def test_deterministic_index_and_stable_unique_ids(self):
        reversed_sources = {path: self.sources[path] for path in reversed(sorted(self.sources))}
        self.assertEqual(build_structure_index(reversed_sources), self.raw_index)
        self.assertEqual(self.index["schema"], SCHEMA)
        self.assertEqual(self.index["level"], "L4")
        identifiers = []
        for entry in self.index["files"]:
            for symbol in entry["symbols"]:
                identifiers.append(symbol["id"])
                for key in (
                    "path", "kind", "name", "qualified_name", "line_start", "line_end",
                    "container_id", "recognition", "evidence", "confidence", "range_kind",
                ):
                    self.assertIn(key, symbol)
                self.assertGreaterEqual(symbol["line_end"], symbol["line_start"])
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertTrue(all(item.startswith("l4:") and len(item) == 67 for item in identifiers))

    def test_python_ast_hierarchy_intervals_and_declarations(self):
        symbols = {symbol["qualified_name"]: symbol for symbol in self._entry("pkg/a.py")["symbols"]}
        expected = {
            "a.py": ("module", 1, 13, None),
            "a.py.A": ("class", 4, 11, "a.py"),
            "a.py.A.f": ("method", 6, 9, "a.py.A"),
            "a.py.A.f.inner": ("function", 7, 8, "a.py.A.f"),
            "a.py.A.stop": ("method", 10, 11, "a.py.A"),
            "a.py.f": ("function", 12, 13, "a.py"),
            "a.py.LIMIT": ("constant", 3, 3, "a.py"),
            "a.py.A.KIND": ("constant", 5, 5, "a.py.A"),
        }
        by_name = {symbol["name"]: symbol for symbol in symbols.values()}
        for qualified, (kind, first, last, container_name) in expected.items():
            with self.subTest(qualified=qualified):
                symbol = symbols[qualified]
                self.assertEqual((symbol["kind"], symbol["line_start"], symbol["line_end"]), (kind, first, last))
                if container_name is None:
                    self.assertIsNone(symbol["container_id"])
                else:
                    self.assertEqual(symbol["container_id"], symbols[container_name]["id"])
                self.assertEqual(symbol["evidence"], "structural")
                self.assertEqual(symbol["confidence"], "high")
        imports = [symbol for symbol in symbols.values() if symbol["kind"] == "import"]
        self.assertEqual(len(imports), 2)
        self.assertTrue(any(symbol.get("module") == "." for symbol in imports))
        self.assertTrue(any(symbol.get("module") == "pkg" for symbol in imports))
        self.assertTrue(symbols["a.py.A.stop"].get("async"))
        self.assertIn("inner", by_name)

    def test_same_line_duplicate_declarations_have_distinct_stable_ids(self):
        entry = self._entry("pkg/duplicates.py")
        identifiers = [symbol["id"] for symbol in entry["symbols"]]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        imports = [symbol for symbol in entry["symbols"] if symbol["kind"] == "import"]
        self.assertEqual(len(imports), 2)
        self.assertEqual([symbol["declaration_ordinal"] for symbol in imports], [1, 2])
        repeated = [
            symbol for symbol in entry["symbols"]
            if symbol["kind"] == "constant" and symbol["line_start"] == 2
        ]
        self.assertEqual(len(repeated), 2)
        self.assertEqual([symbol["declaration_ordinal"] for symbol in repeated], [1, 2])
        result = self._call("symbol", "A", path="pkg/duplicates.py", include_code=True, output_bytes=None)
        self.assertEqual(len(result["matches"]), 3)
        self.assertEqual(len({match["id"] for match in result["matches"]}), 3)
        self.assertTrue(all(match["position_verified"] for match in result["matches"]))
        self.assertEqual(build_structure_index(self.sources), self.raw_index)

    def test_heuristic_language_coverage_is_explicit_and_partial(self):
        expected = {
            "src/a.js": {"module", "import", "constant", "class", "method", "function"},
            "src/comments.js": {"module", "import", "constant"},
            "src/A.java": {"module", "namespace", "import", "class", "function"},
            "src/a.cs": {"module", "namespace", "class", "function"},
            "src/a.cpp": {"module", "import", "constant", "namespace", "struct", "function"},
            "src/a.c": {"module", "function"},
            "src/a.go": {"module", "namespace", "import", "constant", "function"},
            "src/a.rs": {"module", "namespace", "import", "constant", "function"},
        }
        for path, kinds in expected.items():
            with self.subTest(path=path):
                entry = self._entry(path)
                self.assertEqual(entry["index_status"], "partial")
                self.assertTrue(entry["partial"])
                self.assertEqual(entry["evidence"], "heuristic")
                self.assertIn("heuristic_analysis", entry["warnings"])
                self.assertTrue(kinds.issubset({symbol["kind"] for symbol in entry["symbols"]}))
                self.assertTrue(all(symbol["evidence"] == "heuristic" for symbol in entry["symbols"]))
        self.assertIn("demo", {s["name"] for s in self._entry("src/A.java")["symbols"]})
        self.assertIn("demo", {s["name"] for s in self._entry("src/a.go")["symbols"]})
        self.assertIn("inner", {s["name"] for s in self._entry("src/a.rs")["symbols"]})
        comments = self._entry("src/comments.js")
        names = {symbol["name"] for symbol in comments["symbols"]}
        self.assertTrue({"REAL", "TEXT", "VALUE", "real"}.issubset(names))
        self.assertFalse({"FAKE", "TEMPLATE_FAKE", "fake"}.intersection(names))
        imports = [symbol["name"] for symbol in comments["symbols"] if symbol["kind"] == "import"]
        self.assertEqual(imports, ["real", "real"])

    def test_exported_indexable_and_recognized_are_distinct(self):
        self.assertEqual(self.index["coverage"]["exported_files"], len(self.sources))
        self.assertLess(self.index["coverage"]["indexable_files"], len(self.sources))
        self.assertEqual(self._entry("README.md")["index_status"], "not_indexed")
        self.assertEqual(self._entry("README.md")["warnings"], ["unsupported_language"])
        self.assertEqual(self._entry("binary.py")["warnings"], ["non_utf8_source"])
        self.assertEqual(self._entry("broken.py")["index_status"], "partial")
        self.assertIn("python_parse_failed", self._entry("broken.py")["warnings"])
        self.assertEqual(self.index["completeness"], "NOT_GUARANTEED")
        self.assertIn("absence", self.index["warning"])
        unrecognized = self._call("structure", "README.md")
        self.assertEqual(unrecognized["total"], 0)
        self.assertEqual(unrecognized["file"]["index_status"], "not_indexed")
        self.assertTrue(unrecognized["complete"])
        partial = self._call("structure", "broken.py", output_bytes=None)
        self.assertEqual(partial["file"]["index_status"], "partial")
        self.assertIn("python_parse_failed", partial["file"]["warnings"])
        self.assertEqual(partial["completeness"], "NOT_GUARANTEED")

    def test_symbol_filters_and_homonyms(self):
        exact = select_symbols(self.index, "f", exact=True)
        self.assertGreater(len(exact), 2)
        self.assertTrue(all(symbol["name"] == "f" for symbol in exact))
        self.assertEqual(len({symbol["id"] for symbol in exact}), len(exact))
        qualified = select_symbols(self.index, "a.py.f", exact=True)
        self.assertEqual(len(qualified), 1)
        self.assertEqual(qualified[0]["kind"], "function")
        functions = select_symbols(self.index, "f", kinds=("function",), exact=True)
        self.assertTrue(functions)
        self.assertTrue(all(symbol["kind"] == "function" for symbol in functions))
        one_file = select_symbols(self.index, "f", path="pkg/a.py", exact=True)
        self.assertEqual({symbol["kind"] for symbol in one_file}, {"method", "function"})
        stable = select_symbols(self.index, qualified[0]["id"], exact=True)
        self.assertEqual([symbol["id"] for symbol in stable], [qualified[0]["id"]])
        self.assertEqual(select_symbols(self.index, "l4:"), [])

    def test_structure_is_preorder_with_depth_and_file_status(self):
        entry, records = structure_symbols(self.index, "pkg/a.py")
        self.assertEqual(entry["path"], "pkg/a.py")
        positions = {record["qualified_name"]: record["depth"] for record in records}
        self.assertEqual(positions["a.py"], 0)
        self.assertEqual(positions["a.py.A"], 1)
        self.assertEqual(positions["a.py.A.f"], 2)
        self.assertEqual(positions["a.py.A.f.inner"], 3)
        self.assertEqual(positions["a.py.f"], 1)
        self.assertLess(
            [r["qualified_name"] for r in records].index("a.py.A.f"),
            [r["qualified_name"] for r in records].index("a.py.A.f.inner"),
        )

    def test_archive_generation_preserves_every_original_byte(self):
        with self.archive.open("rb") as stream:
            cold2 = cold._is_cold2(stream)
            decoded = cold.decode_cold(stream)
        if cold2:
            # L4/2 stores paginated Merkle metadata, not the legacy monolithic
            # JSON payload. Source bytes remain independent from parser coverage.
            self.assertNotIn(INDEX_PATH, decoded)
            with self.archive.open("rb") as stream:
                report = cold.verify_cold(stream)
            self.assertEqual(report["structure"]["schema"], "DUMP-COLD-L4-STRUCTURE/2")
        else:
            self.assertIn(INDEX_PATH, decoded)
            self.assertEqual(decoded.pop(INDEX_PATH), self.raw_index)
        self.assertEqual(decoded, self.sources)
        self.assertEqual(gui._read_cold_files(self.archive), self.sources)
        second = self.archive.with_name("second.cold")
        reversed_sources = {path: self.sources[path] for path in reversed(sorted(self.sources))}
        gui._write_cold_dump_atomic(second, reversed_sources, cold_level="L4")
        self.assertEqual(second.read_bytes(), self.archive.read_bytes())
        l3 = self.archive.with_name("level3.cold")
        gui._write_cold_dump_atomic(l3, self.sources, cold_level="L3")
        with l3.open("rb") as stream:
            self.assertNotIn(INDEX_PATH, cold.decode_cold(stream))

    def test_symbol_verifies_payload_and_recovers_exact_code(self):
        result = self._call("symbol", "f", include_code=True, output_bytes=None)
        self.assertGreater(len(result["matches"]), 2)
        self.assertEqual(len({match["id"] for match in result["matches"]}), len(result["matches"]))
        for match in result["matches"]:
            self.assertTrue(match["position_verified"])
            self.assertEqual(match["source_sha256"], self._entry(match["path"])["sha256"])
            records = [line for line in result["code"] if line["symbol_id"] == match["id"]]
            self.assertEqual([line["line"] for line in records], list(range(match["line_start"], match["line_end"] + 1)))
            actual = "".join(line["text"] + line["ending"] for line in records)
            original_lines = list(cold._navigation_lines(self.sources[match["path"]].decode("utf-8")))
            expected = "".join(
                text + ending for text, ending in original_lines[match["line_start"] - 1:match["line_end"]]
            )
            self.assertEqual(actual, expected)
        crlf = next(match for match in result["matches"] if match["path"] == "pkg/crlf.py")
        crlf_code = [line for line in result["code"] if line["symbol_id"] == crlf["id"]]
        self.assertTrue(all(line["ending"] == "\r\n" for line in crlf_code))
        stable = self._call("symbol", crlf["id"], output_bytes=None)
        self.assertEqual([match["id"] for match in stable["matches"]], [crlf["id"]])
        with self.assertRaises(cold.NavigationResourceError):
            self._call("symbol", "f", max_bytes=1, output_bytes=None)

    def test_budget_pagination_is_lossless_for_all_l4_commands(self):
        cases = (
            ("structure", ("pkg/a.py",), {}, "elements"),
            ("symbols", ("f",), {"kinds": ("function", "method")}, "matches"),
            ("symbol", ("f",), {"include_code": True}, "matches"),
            ("symbol", ("f",), {"include_code": True}, "code"),
        )
        for operation, args, options, key in cases:
            with self.subTest(operation=operation, key=key):
                unbounded = self._call(operation, *args, **options, output_bytes=None)
                collected = []
                cursor = None
                pages = 0
                while True:
                    result = self._call(
                        operation, *args, **options, limit=2, output_bytes=4096, cursor=cursor,
                    )
                    self.assertLessEqual(len(cold._navigation_json_output(result)), 4096)
                    collected.extend(result[key])
                    pages += 1
                    self.assertLess(pages, 100)
                    if result["output"]["complete"]:
                        self.assertIsNone(result["output"]["next_cursor"])
                        break
                    self.assertFalse(result["complete"])
                    self.assertGreater(result["output"]["omitted"], 0)
                    cursor = result["output"]["next_cursor"]
                self.assertEqual(collected, unbounded[key])

    def test_tiny_budget_and_cross_operation_cursor_fail_closed(self):
        with self.assertRaises(cold.ColdArchiveError):
            self._call("structure", "pkg/a.py", output_bytes=1)
        first = self._call("structure", "pkg/a.py", limit=1, output_bytes=4096)
        cursor = first["output"]["next_cursor"]
        self.assertIsNotNone(cursor)
        with self.assertRaises(cold.ColdArchiveError):
            self._call("symbols", "f", cursor=cursor, output_bytes=4096)

    def test_stale_index_association_is_rejected(self):
        changed = dict(self.sources)
        changed["pkg/b.py"] = b"def changed():\n    pass\n"
        changed[INDEX_PATH] = self.raw_index
        stale = self.archive.with_name("stale.cold")
        with stale.open("wb") as stream:
            cold.write_cold(changed, stream, method="zlib")
        with stale.open("rb") as stream:
            with self.assertRaisesRegex(ValueError, "does not match"):
                cold.structure_cold(stream, "pkg/a.py")
        with stale.open("rb") as stream:
            with self.assertRaisesRegex(ValueError, "does not match"):
                cold.symbol_cold(stream, "f")

    def test_tampered_symbol_id_is_rejected(self):
        changed = json.loads(self.raw_index)
        symbol = next(symbol for entry in changed["files"] for symbol in entry["symbols"])
        symbol["line_end"] += 1
        with self.assertRaisesRegex(ValueError, "deterministic"):
            validate_structure_index(changed)

    def test_no_dependency_graph_is_constructed(self):
        self.assertEqual(self.index["dependency_graph"], "NOT_CONSTRUCTED")
        self.assertTrue(any(
            symbol["kind"] == "import" for entry in self.index["files"] for symbol in entry["symbols"]
        ))
        with self.archive.open("rb") as stream:
            with self.assertRaisesRegex(ValueError, "requires L5 or L6"):
                cold._index_command(stream, "dependencies", path="pkg/a.py")

    def test_integrated_and_standalone_decoder_are_byte_equivalent(self):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT)
        commands = (
            ("structure", self.archive, "pkg/a.py", "--limit", 2, "--output-bytes", 4096),
            ("symbols", self.archive, "f", "--kind", "function", "--limit", 2, "--output-bytes", 4096),
            ("symbol", self.archive, "a.py.A.f", "--code", "--limit", 2, "--output-bytes", 4096),
            ("grep-count", self.archive, "f", "--output-bytes", 4096),
            ("outline", self.archive, "pkg/a.py", "--output-bytes", 4096),
            ("batch", self.archive, '[{"op":"outline","path":"pkg/a.py"}]', "--output-bytes", 8192),
        )
        for command in commands:
            with self.subTest(command=command[0]):
                integrated = subprocess.run(
                    [sys.executable, "-m", "dumpit_tool.cold_codec", *(str(item) for item in command)],
                    capture_output=True, env=environment, timeout=30,
                )
                standalone = subprocess.run(
                    [sys.executable, str(self.decoder), *(str(item) for item in command)],
                    capture_output=True, timeout=30,
                )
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
