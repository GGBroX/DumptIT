from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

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
from dumpit_tool.cold_context import SCHEMA, build_task_context
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_graph import build_dependency_graph, resolve_targets
from dumpit_tool.cold_levels import GRAPH_PATH, INDEX_PATH, build_index
from dumpit_tool.cold_structure import build_structure_index, validate_structure_index
from tests.cold_legacy_fixtures import write_legacy_l5_fixture


def _sources() -> dict[str, bytes]:
    long_text = "def long():\r\n    return '" + ("à" * 10000) + "'\r\n"
    return {
        "pkg/__init__.py": b"",
        "pkg/base.py": (
            b"class Base:\n    pass\n"
            b"def helper():\n    return 1\n"
            b"def homonym():\n    return 'base'\n"
        ),
        "pkg/other.py": (
            b"def homonym():\n    return 'other'\n"
            b"def helper():\n    return 2\n"
        ),
        "pkg/a.py": (
            b"from pkg.base import Base, helper\n"
            b"from pkg import other\n"
            b"import importlib\n"
            b"class Local(Base):\n"
            b"    def method(self):\n        return helper()\n"
            b"def run():\n    return other.homonym()\n"
            b"def dynamic(name):\n    return importlib.import_module(name)\n"
            b"def dispatch(name):\n    return getattr(other, name)\n"
        ),
        "pkg/b.py": b"from pkg.a import run\ndef helper():\n    return run()\n",
        "pkg/c.py": b"from pkg.b import helper\ndef loop():\n    return helper()\n",
        "pkg/d.py": (
            b"def load(name):\n    return __import__(name)\n"
            b"def event(callback):\n    return dispatch(callback)\n"
        ),
        "pkg/crlf.py": b"def crlf():\r\n    return 1\r\n",
        "pkg/bom.py": b"\xef\xbb\xbfdef bom():\r\n    return 1\r\n",
        "pkg/empty.py": b"",
        "pkg/long.py": long_text.encode("utf-8"),
        "src/a.js": b"import { helper } from \"./b.js\";\nfunction run() { return helper(); }\n",
        "src/b.js": b"export function helper() { return 1; }\n",
        "README.md": b"plain text\n",
        "binary.py": b"\xff\x00",
        "broken.py": b"def broken(:\n",
    }


def _render(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8") + b"\n"


class ColdContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = _sources()
        cls.structure_raw = build_structure_index(cls.sources)
        cls.structure = validate_structure_index(json.loads(cls.structure_raw))
        cls.graph_raw = build_dependency_graph(cls.sources, cls.structure_raw)
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name)
        cls.l5_archive = base / "l5.cold"
        cls.l6_archive = base / "l6.cold"
        write_legacy_l5_fixture(cls.l5_archive, cls.sources)
        # Repacked L5 indexed fixture must retain its mandatory 0.4.0 decoder floor.
        with cls.l5_archive.open("rb") as stream:
            repacked_payloads = cold.decode_cold(stream)
        with cls.l6_archive.open("wb") as stream:
            cold.write_cold(
                repacked_payloads, stream, method="zlib", decoder_min="0.4.0",
                instructions=b"DUMP-COLD/1 | L5 | Repacked indexed L5 fixture.\n",
            )
        cls.decoder = base / "DumpIt_COLD_L6_decoder.txt"
        cls.decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def _call(self, task: str, *, archive: Path | None = None, **kwargs):
        with (archive or self.l6_archive).open("rb") as stream:
            return cold.context_cold(stream, task, **kwargs)

    def _full(self, task: str, **kwargs):
        return self._call(task, output_bytes=None, **kwargs)

    def _pages(self, task: str, *, budget: int, limit: int, **kwargs):
        cursor = None
        pages = []
        for _ in range(1000):
            page = self._call(
                task, output_bytes=budget, limit=limit, cursor=cursor, **kwargs,
            )
            self.assertLessEqual(len(_render(page)), budget)
            pages.append(page)
            if page["output"]["complete"]:
                return pages
            cursor = page["output"]["next_cursor"]
            self.assertIsNotNone(cursor)
        self.fail("L6 context pagination did not terminate")

    def test_deterministic_plan_and_verified_original_excerpts(self):
        reversed_sources = {path: self.sources[path] for path in reversed(sorted(self.sources))}
        first = build_task_context(
            task="pkg/a.py", sources=self.sources, structure=self.structure,
            graph=json.loads(self.graph_raw), depth=2,
        )
        second = build_task_context(
            task="pkg/a.py", sources=reversed_sources, structure=self.structure,
            graph=json.loads(self.graph_raw), depth=2,
        )
        self.assertEqual(_render(first), _render(second))
        result = self._full("pkg/a.py", depth=2)
        excerpts = [item for item in result["items"] if item["type"] == "excerpt"]
        self.assertTrue(excerpts)
        for item in excerpts:
            with self.subTest(excerpt=item["id"]):
                data = self.sources[item["path"]]
                slice_ = data[item["byte_start"]:item["byte_end"]]
                self.assertEqual(item["text"].encode("utf-8"), slice_)
                self.assertEqual(item["excerpt_sha256"], hashlib.sha256(slice_).hexdigest())
                self.assertEqual(item["source_sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(item["source_verification"], "VERIFIED_ORIGINAL_BYTE_SLICE")
                self.assertEqual(item["relevance"], "HEURISTIC_NOT_VERIFIED")
                self.assertGreaterEqual(item["line_start"], 1)
                self.assertGreaterEqual(item["line_end"], item["line_start"])
        identifiers = [item["id"] for item in result["items"]]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(result["evidence"]["completeness"], "NOT_GUARANTEED")

    def test_actual_budget_lossless_continuation_and_cursor_binding(self):
        full = self._full("pkg/a.py", depth=1)
        selected = None
        for budget in range(8192, 32769, 1024):
            try:
                page = self._call("pkg/a.py", depth=1, output_bytes=budget, limit=100)
            except cold.ColdArchiveError:
                continue
            if 0 < page["output"]["returned"] < len(full["items"]):
                selected = budget
                break
        self.assertIsNotNone(selected, "no budget caused record-boundary pagination")
        pages = self._pages("pkg/a.py", depth=1, budget=selected, limit=100)
        self.assertGreater(len(pages), 1)
        collected = [item for page in pages for item in page["items"]]
        self.assertEqual(collected, full["items"])
        identifiers = [item["id"] for item in collected]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        cursor = pages[0]["output"]["next_cursor"]
        with self.assertRaises(cold.ColdArchiveError):
            self._call("pkg/other.py", depth=1, output_bytes=selected, cursor=cursor)
        with self.assertRaises(cold.ColdArchiveError):
            with self.l6_archive.open("rb") as stream:
                cold.graph_cold(
                    stream, "run", depth=1, output_bytes=selected, cursor=cursor,
                )
        first = self._call("pkg/a.py", depth=1, output_bytes=1024 * 1024, limit=1)
        self.assertEqual(first["output"]["returned"], 1)
        second = self._call(
            "pkg/a.py", depth=1, output_bytes=1024 * 1024, limit=2,
            cursor=first["output"]["next_cursor"],
        )
        self.assertEqual(second["output"]["cursor"], 1)
        self.assertEqual(second["output"]["returned"], 2)

    def test_direction_depth_relation_filters_and_frontier_continuation(self):
        target = resolve_targets(json.loads(self.graph_raw), self.structure, "run")[0]
        identifier = target["id"]
        zero = self._full(identifier, direction="both", depth=0)
        self.assertEqual(zero["selection"]["mode"], "EXPLICIT_STABLE_TARGET")
        self.assertEqual(zero["selection"]["explicit_target_ids"], [identifier])
        self.assertEqual(zero["depth"], 0)
        outbound = self._full(identifier, direction="outbound", depth=1)
        inbound = self._full(identifier, direction="inbound", depth=1)
        self.assertGreater(outbound["selection"]["graph_nodes"], zero["selection"]["graph_nodes"])
        self.assertGreater(inbound["selection"]["graph_nodes"], zero["selection"]["graph_nodes"])
        for result in (zero, outbound, inbound):
            for item in result["items"]:
                if item["type"] == "relation":
                    self.assertLessEqual(item["traversal_depth"], result["depth"])
            self.assertEqual(
                result["selection"]["depth_limited"],
                bool(result["selection"]["frontier_total"]),
            )
        calls = self._full(identifier, direction="both", depth=2, relations=["calls"])
        self.assertTrue(calls["selection"]["graph_relations"] > 0)
        self.assertEqual(
            {item["relation"] for item in calls["items"] if item["type"] == "relation"},
            {"calls"},
        )
        frontier = outbound["selection"]["frontier"]
        if frontier:
            continued = self._full(frontier[0]["id"], direction="outbound", depth=0)
            self.assertEqual(continued["selection"]["explicit_target_ids"], [frontier[0]["id"]])
            self.assertEqual(continued["selection"]["mode"], "EXPLICIT_STABLE_TARGET")
        with self.assertRaises(ValueError):
            self._full("no_such_term", relations=["not_a_relation"])

    def test_resolution_dynamic_and_unresolved_evidence_remain_distinct(self):
        result = self._full("pkg/a.py", direction="both", depth=1)
        relations = [item for item in result["items"] if item["type"] == "relation"]
        states = {item["resolution"] for item in relations}
        self.assertIn("resolved", states)
        self.assertIn("unresolved", states)
        self.assertGreater(result["evidence"]["dynamic_relation_total"], 0)
        self.assertTrue(any(
            item["relation"] in {"dynamic_import", "dynamic_reference", "dynamic_dispatch"}
            for item in relations
        ))
        self.assertEqual(result["evidence"]["dynamic_coverage"], "DETECTED_EVIDENCE_ONLY_NOT_EXHAUSTIVE")
        for item in relations:
            self.assertEqual(item["relevance"], "STATIC_EVIDENCE_NOT_COMPLETENESS")

    def test_crlf_long_utf8_empty_and_binary_sources(self):
        crlf = self._full("crlf")
        crlf_excerpts = [
            item for item in crlf["items"]
            if item["type"] == "excerpt" and item["path"] == "pkg/crlf.py"
        ]
        self.assertTrue(crlf_excerpts)
        self.assertIn("\r\n", "".join(item["text"] for item in crlf_excerpts))
        bom = self._full("bom")
        bom_excerpts = [
            item for item in bom["items"]
            if item["type"] == "excerpt" and item["path"] == "pkg/bom.py"
        ]
        self.assertTrue(bom_excerpts)
        self.assertTrue(bom_excerpts[0]["text"].startswith("\ufeff"))
        self.assertEqual(
            bom_excerpts[0]["text"].encode("utf-8"),
            self.sources["pkg/bom.py"][
                bom_excerpts[0]["byte_start"]:bom_excerpts[0]["byte_end"]
            ],
        )
        long = self._full("long")
        pieces = [
            item for item in long["items"]
            if item["type"] == "excerpt" and item["path"] == "pkg/long.py"
        ]
        self.assertGreater(len(pieces), 2)
        self.assertTrue(any(not item["complete_line"] for item in pieces))
        self.assertTrue(all(item["byte_end"] - item["byte_start"] <= 16384 for item in pieces))
        ordered = sorted(pieces, key=lambda item: item["byte_start"])
        self.assertEqual(
            b"".join(self.sources["pkg/long.py"][item["byte_start"]:item["byte_end"]] for item in ordered),
            self.sources["pkg/long.py"],
        )
        line_two = [item for item in ordered if item["line_start"] == 2]
        self.assertEqual(line_two[0]["column_start"], 1)
        for prior, following in zip(line_two, line_two[1:]):
            self.assertEqual(following["column_start"], prior["column_end"] + 1)
            self.assertEqual(following["byte_start"], prior["byte_end"])
        self.assertTrue(line_two[-1]["line_ending_included"])
        empty = self._full("empty.py")
        self.assertFalse(any(
            item["type"] == "excerpt" and item["path"] == "pkg/empty.py"
            for item in empty["items"]
        ))
        self.assertIn("interval_out_of_range", empty["selection"]["omission_counts"])
        binary = self._full("binary.py")
        self.assertFalse(any(
            item["type"] == "excerpt" and item["path"] == "binary.py"
            for item in binary["items"]
        ))
        self.assertIn("source_not_text", binary["selection"]["omission_counts"])

    def test_homonyms_no_match_omissions_and_resource_validation(self):
        homonyms = self._full("homonym", depth=0)
        symbol_ids = {
            symbol_id
            for item in homonyms["items"] if item["type"] == "excerpt"
            for symbol_id in item["symbol_ids"]
        }
        self.assertGreater(len(symbol_ids), 1)
        self.assertTrue({"pkg/base.py", "pkg/other.py"} <= set(homonyms["selection"]["direct_file_paths"]))
        missing = self._full("term_without_any_match")
        self.assertEqual(missing["selection"]["direct_files"], 0)
        self.assertTrue(any("No task term matched" in warning for warning in missing["warnings"]))
        bounded = self._call("run", max_bytes=1)
        self.assertIn("source_read_budget", bounded["selection"]["omission_counts"])
        self.assertLessEqual(bounded["resources"]["source_bytes_extracted"], 1)
        for kwargs in ({"depth": -1}, {"depth": 5}, {"context_lines": -1}, {"context_lines": 17}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self._call("run", **kwargs)
        with self.assertRaises(ValueError):
            self._call("")
        with self.assertRaises(cold.ColdArchiveError):
            self._call("run", output_bytes=1)

    def test_l6_export_preserves_l5_payloads_and_source_recovery(self):
        with self.l5_archive.open("rb") as stream:
            l5_index = cold.extract_cold(stream, INDEX_PATH)
            l5_graph = cold.extract_cold(stream, GRAPH_PATH)
        with self.l6_archive.open("rb") as stream:
            self.assertEqual(cold.extract_cold(stream, INDEX_PATH), l5_index)
            self.assertEqual(cold.extract_cold(stream, GRAPH_PATH), l5_graph)
            self.assertEqual(cold.verify_cold(stream)["verification_scope"], "FULL")
        self.assertEqual(gui._read_cold_files(self.l6_archive), self.sources)
        reversed_sources = {path: self.sources[path] for path in reversed(sorted(self.sources))}
        self.assertEqual(build_structure_index(reversed_sources), self.structure_raw)
        self.assertEqual(
            build_dependency_graph(reversed_sources, self.structure_raw), self.graph_raw,
        )

    def test_legacy_context_is_explicit_and_l3_l4_fail_closed(self):
        legacy_files = dict(self.sources)
        legacy_files[INDEX_PATH] = build_index(self.sources, "L6", allow_legacy=True)
        legacy = cold.encode_cold(legacy_files)
        result = cold.context_cold(io.BytesIO(legacy), "run")
        self.assertEqual(result["compatibility"], "LEGACY_READ_ONLY_UNBUDGETED")
        self.assertNotEqual(result.get("schema"), SCHEMA)
        with self.assertRaises(ValueError):
            cold.context_cold(io.BytesIO(legacy), "run", direction="inbound")
        with self.assertRaises(ValueError):
            cold.context_cold(io.BytesIO(legacy), "run", cursor="v1:bad:0")
        for level in ("L3", "L4"):
            with self.subTest(level=level):
                with tempfile.TemporaryDirectory() as folder:
                    archive = Path(folder) / "old.cold"
                    gui._write_cold_dump_atomic(archive, self.sources, cold_level=level)
                    with archive.open("rb") as stream:
                        with self.assertRaisesRegex(ValueError, "requires the current L4 index and L5 graph"):
                            cold.context_cold(stream, "run")

    def test_integrated_and_standalone_context_are_byte_equivalent(self):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT)
        arguments = [
            "context", str(self.l6_archive), "pkg/a.py", "--depth", "1",
            "--limit", "2", "--output-bytes", "65536",
        ]
        integrated = subprocess.run(
            [sys.executable, "-m", "dumpit_tool.cold_codec", *arguments],
            capture_output=True, env=environment, timeout=30,
        )
        standalone = subprocess.run(
            [sys.executable, str(self.decoder), *arguments],
            capture_output=True, timeout=30,
        )
        self.assertEqual(integrated.returncode, 0, integrated.stderr)
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        self.assertEqual(standalone.stdout, integrated.stdout)
        self.assertEqual(standalone.stderr, integrated.stderr)
        from dumpit_tool.cold_levels import CONTEXT_RESULT_SCHEMA
        self.assertEqual(json.loads(standalone.stdout)["schema"], CONTEXT_RESULT_SCHEMA)

    def test_context_does_not_parse_or_execute_archived_python(self):
        with mock.patch("ast.parse", side_effect=AssertionError("archived Python parsed")):
            result = self._call("run", output_bytes=65536)
        from dumpit_tool.cold_levels import CONTEXT_RESULT_SCHEMA
        self.assertEqual(result["schema"], CONTEXT_RESULT_SCHEMA)

    def test_indexed_path_does_not_read_entire_source_inventory(self):
        # The complete corpus exceeds max_bytes; only matching source files
        # should be extracted, without a global source inventory scan.
        full_corpus = sum(len(data) for data in self.sources.values())
        self.assertGreater(full_corpus, 512)
        result = self._full("pkg/b.py", depth=0, max_bytes=512)
        from dumpit_tool.cold_levels import CONTEXT_RESULT_SCHEMA
        self.assertEqual(result["schema"], CONTEXT_RESULT_SCHEMA)
        self.assertEqual(result["implementation"], "PRECOMPUTED_INDEX_SELECTIVE_RETRIEVAL")
        self.assertLess(result["resources"]["source_bytes_extracted"], full_corpus)
        self.assertLessEqual(result["resources"]["source_bytes_extracted"], 512)
        self.assertTrue(any(item["type"] == "excerpt" and item["path"] == "pkg/b.py"
                            for item in result["items"]))

    def test_historical_graph_without_context_index_remains_readable(self):
        historical = {path: data for path, data in self.sources.items()}
        historical[INDEX_PATH] = self.structure_raw
        historical[GRAPH_PATH] = self.graph_raw
        archive = cold.encode_cold(historical, decoder_min="0.3.0")
        result = cold.context_cold(io.BytesIO(archive), "run", output_bytes=None)
        self.assertEqual(result["schema"], SCHEMA)
        self.assertGreater(result["selection"]["source_bytes_scanned"], 0)
        self.assertTrue(any(item["type"] == "excerpt" for item in result["items"]))

    def test_original_line_offsets_are_verified_in_indexed_context(self):
        result = self._full("pkg/crlf.py", depth=0)
        excerpts = [item for item in result["items"] if item["type"] == "excerpt"
                    and item["path"] == "pkg/crlf.py"]
        self.assertTrue(excerpts)
        for item in excerpts:
            raw = self.sources[item["path"]][item["byte_start"]:item["byte_end"]]
            self.assertEqual(item["text"].encode("utf-8"), raw)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), item["excerpt_sha256"])


if __name__ == "__main__":
    unittest.main()
