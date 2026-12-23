"""Local phase-B checks: persistent L5 index and cross-index associations."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dumpit_tool import cold_codec as cold
from dumpit_tool import cold_codec_v2 as cold2
from dumpit_tool.cold_codec import encode_cold, extract_cold
from dumpit_tool.cold_context_v2 import SCHEMA as CONTEXT_V2_SCHEMA
from dumpit_tool.cold_graph import build_dependency_graph
from dumpit_tool.cold_levels import CONTEXT_INDEX_PATH, INDEX_PATH, GRAPH_PATH
from dumpit_tool.cold_search import (
    ContextIndex, _read_uint, _uint, build_context_index, tokenize,
)
from dumpit_tool.cold_structure import build_structure_index


SOURCES = {
    "pkg/core.py": (
        b"from pkg import helpers\r\n"
        b"class StrategyLifecycle:\r\n"
        b"    def run(self):\r\n"
        b"        return helpers.execute()\r\n"
    ),
    "pkg/helpers.py": b"def execute():\n    return 3\n",
    "README.md": b"StrategyLifecycle worker configuration\n",
    "empty.txt": b"",
    "bom.txt": b"\xef\xbb\xbfHelloWorld\rEnd\n",
    "binary.cfg": b"\xff\xfe\x00",
    "control.txt": b"ok\x00no\n",
    "very_long_line.txt": (b"lifecycle " * 5000) + b"\n",
}


class ContextIndexBuilderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.structure = build_structure_index(SOURCES)
        self.graph = build_dependency_graph(SOURCES, self.structure)

    def _index(self, files=None, structure=None, graph=None, folder=None):
        selected = files if files is not None else SOURCES
        l4 = structure if structure is not None else self.structure
        g = graph if graph is not None else self.graph
        payloads, desc = build_context_index(selected, l4, g, folder or self.folder)
        def extract(path):
            value = payloads[path]
            return value if type(value) is bytes else value.open().read()
        return payloads, desc, ContextIndex(payloads[CONTEXT_INDEX_PATH], l4, g, extract)

    def test_tokens_whole_camel_and_components(self):
        self.assertTrue({
            "strategylifecycle_manager", "strategylifecycle", "strategy", "lifecycle",
            "manager",
        }.issubset(set(tokenize("StrategyLifecycle_manager"))))
        self.assertIn("alpha", tokenize("$AlphaController"))
        self.assertEqual(len(tokenize("x" * 200)), 1)
        self.assertTrue(tokenize("x" * 200)[0].startswith("H:"))

    def test_uleb_roundtrip_and_reject_noncanonical(self):
        for number in (0, 1, 127, 128, 16384, 2**64 - 1):
            raw = _uint(number)
            self.assertEqual(_read_uint(raw, 0, len(raw)), (number, len(raw)))
        for raw in (b"\x80\x00", b"\x80", b"\xff" * 11):
            with self.assertRaises(ValueError):
                _read_uint(raw, 0, len(raw))

    def test_posting_localization_and_status(self):
        _, desc, index = self._index()
        names = [e["path"] for e in index.entries]
        postings = list(index.iter_postings("lifecycle"))
        self.assertIn((2, names.index("very_long_line.txt"), 1), postings)
        self.assertIn((2, names.index("pkg/core.py"), 2), postings)
        self.assertIn((2, names.index("README.md"), 1), postings)
        self.assertTrue(any(field == 1 and fid == names.index("pkg/core.py") for field, fid, _ in postings))
        self.assertEqual(index.statuses[names.index("binary.cfg")], 1)
        self.assertEqual(index.statuses[names.index("control.txt")], 2)
        self.assertEqual(desc["coverage"]["source_files_total"], len(SOURCES))
        self.assertEqual(desc["coverage"]["lexically_not_indexed_files"], 2)
        self.assertEqual(list(index.iter_line_ranges(names.index("empty.txt"))), [])

    def test_line_map_crlf_cr_lf_and_bom_byte_ranges(self):
        _, _, index = self._index()
        file_id = [entry["path"] for entry in index.entries].index("bom.txt")
        result = list(index.iter_line_ranges(file_id))
        self.assertEqual(result, [(1, 0, 13, 14), (2, 14, 17, 18)])
        data = SOURCES["bom.txt"]
        self.assertEqual(data[result[0][1]:result[0][2]], b"\xef\xbb\xbfHelloWorld")
        file_id = [entry["path"] for entry in index.entries].index("pkg/core.py")
        lines = list(index.iter_line_ranges(file_id))
        self.assertEqual(lines[-1][-1], len(SOURCES["pkg/core.py"]))
        self.assertTrue(all(SOURCES["pkg/core.py"][end-2:end] == b"\r\n" for _, _, _, end in lines))

    def test_determinism_independent_input_order(self):
        left_payloads, left_desc, _ = self._index()
        reordered = {p: SOURCES[p] for p in reversed(sorted(SOURCES))}
        right_dir = self.folder / "again"
        right_dir.mkdir()
        right_payloads, right_desc, _ = self._index(files=reordered, folder=right_dir)
        self.assertEqual(left_desc, right_desc)
        for name in left_payloads:
            a = left_payloads[name]
            b = right_payloads[name]
            a = a if type(a) is bytes else a.open().read()
            b = b if type(b) is bytes else b.open().read()
            self.assertEqual(a, b, name)

    def test_cross_index_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            self._index(files={**SOURCES, "added.py": b"new"})
        payloads, _, _ = self._index()
        with self.assertRaises(ValueError):
            ContextIndex(payloads[CONTEXT_INDEX_PATH], self.structure, b"other_graph", lambda _: b"")

    def test_chunk_tampering_rejected_on_demand(self):
        payloads, desc, _ = self._index()
        def read(path):
            payload = payloads[path]
            return payload if type(payload) is bytes else payload.open().read()
        index = ContextIndex(payloads[CONTEXT_INDEX_PATH], self.structure, self.graph,
                             lambda path: b"tampered" if path == desc["lexicon_chunks"][0]["path"] else read(path))
        with self.assertRaisesRegex(ValueError, "integrity"):
            list(index.iter_postings("lifecycle"))

    def test_productive_l5_export_persists_context_index(self):
        import exporter_gui as gui
        archive = self.folder / "actual-L5.cold"
        gui._write_cold_dump_atomic(archive, SOURCES, cold_level="L5")
        with archive.open("rb") as stream:
            root = cold2.Reader(stream).root
            self.assertEqual(root["context_index"]["schema"], CONTEXT_V2_SCHEMA)
            self.assertIsNotNone(root["structure_index"])
            self.assertIsNotNone(root["graph_index"])
            stream.seek(0)
            result = cold.context_cold(stream, "strategy", output_bytes=65536)
            self.assertTrue(any(
                item.get("path") == "pkg/core.py" for item in result["items"]
            ))
            self.assertEqual(result["context_coverage"]["source_files"], len(SOURCES))

    def test_roundtrip_into_cold_source_archive(self):
        payloads, desc, _ = self._index()
        archive = encode_cold({**SOURCES, INDEX_PATH: self.structure,
                               GRAPH_PATH: self.graph, **payloads}, decoder_min="0.4.0")
        loaded = json.loads(extract_cold(io.BytesIO(archive), CONTEXT_INDEX_PATH))
        self.assertEqual(loaded, desc)
        index = ContextIndex(
            extract_cold(io.BytesIO(archive), CONTEXT_INDEX_PATH),
            extract_cold(io.BytesIO(archive), INDEX_PATH),
            extract_cold(io.BytesIO(archive), GRAPH_PATH),
            lambda path: extract_cold(io.BytesIO(archive), path),
        )
        self.assertGreater(len(list(index.iter_postings("strategy"))), 0)

    def test_large_source_is_not_omitted_from_lexical_index(self):
        large = {"large.txt": b"repeatedKeyword " * 300000}
        l4 = build_structure_index(large)
        p, d = build_context_index(large, l4, b"graph-placeholder", self.folder)
        idx = ContextIndex(p[CONTEXT_INDEX_PATH], l4, b"graph-placeholder",
                           lambda path: p[path].open().read())
        self.assertEqual(d["coverage"]["lexically_indexed_files"], 1)
        self.assertIn((2, 0, 1), list(idx.iter_postings("repeated")))
        self.assertEqual(list(idx.iter_line_ranges(0))[-1][-1], len(large["large.txt"]))

    def test_external_merge_and_multi_segment_postings(self):
        from dumpit_tool import cold_search
        items = {f"part/{i:03d}.txt": ("WorkerLifecycle method " * 20).encode()
                 for i in range(7)}
        structure = build_structure_index(items)
        with mock.patch.object(cold_search, "MAX_SORT_RUN_ITEMS", 11), \
             mock.patch.object(cold_search, "MAX_MERGE_FANIN", 2), \
             mock.patch.object(cold_search, "MAX_POSTING_SEGMENT_BYTES", 25):
            outputs, descriptor = build_context_index(items, structure, b"graph", self.folder)
        index = ContextIndex(outputs[CONTEXT_INDEX_PATH], structure, b"graph",
                             lambda path: outputs[path].open().read())
        hits = list(index.iter_postings("worker"))
        self.assertEqual(len([v for v in hits if v[0] == 2]), 7)
        self.assertGreater(descriptor["coverage"]["posting_records"], 7)
        self.assertEqual(list(index.iter_postings("no_such_term")), [])

    def test_line_map_split_across_chunks(self):
        from dumpit_tool import cold_search
        items = {"manylines.txt": b"hello\r\n" * 50}
        structure = build_structure_index(items)
        with mock.patch.object(cold_search, "MAX_LINE_SEGMENT_BYTES", 9):
            payloads, desc = build_context_index(items, structure, b"graph", self.folder)
        index = ContextIndex(payloads[CONTEXT_INDEX_PATH], structure, b"graph",
                             lambda path: payloads[path].open().read())
        lines = list(index.iter_line_ranges(0))
        self.assertEqual(len(lines), 50)
        self.assertEqual(lines[-1], (50, 343, 348, 350))
        self.assertGreater(len(desc["line_map_chunks"][0]["first_key"]), 1)

    def test_hashed_overlong_term_is_searchable(self):
        very_long = "X" * 200
        items = {"tokens.txt": (very_long + "\n").encode("utf-8")}
        structure = build_structure_index(items)
        outputs, _ = build_context_index(items, structure, b"graph", self.folder)
        index = ContextIndex(outputs[CONTEXT_INDEX_PATH], structure, b"graph",
                             lambda path: outputs[path].open().read())
        self.assertIn((2, 0, 1), list(index.iter_postings(very_long)))
        self.assertIn((2, 0, 1), list(index.iter_postings(tokenize(very_long)[0])))


if __name__ == "__main__":
    unittest.main()
