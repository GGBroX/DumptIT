from __future__ import annotations

from collections import OrderedDict
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool.cold_block_optimizer import (
    _BlockOptimizer,
    _current_tree_specs,
    _logical_digest,
    optimize_cold2_file,
)
from dumpit_tool.cold_context_v2 import build_context_spool
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_graph_v2 import build_graph_spool
from dumpit_tool.cold_structure_v2 import build_structure_spool


def _sources():
    result = {}
    for index in range(40):
        following = (index + 1) % 40
        result[f"pkg/mod{index:02d}.py"] = (
            f"from pkg.mod{following:02d} import value as next_value\n"
            f"value = {index}\n"
            f"def run{index}():\n    return value + next_value\n"
        ).encode("utf-8")
        result[f"docs/doc{index:02d}.txt"] = (
            f"common helper token documentation {index}\nsecond line\n"
        ).encode("utf-8")
    return result


def _extract(reader):
    return {
        path: b"".join(reader.iter_file(path))
        for path, _desc in reader.files()
    }


class ColdBlockOptimizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold2-block-tests-")
        cls.base = Path(cls.temporary.name)
        cls.sources = _sources()
        cls.original_path = cls.base / "original.cold"
        cls.optimized_path = cls.base / "optimized.cold"
        with cls.original_path.open("wb") as stream:
            with build_structure_spool(cls.sources) as structure:
                with build_graph_spool(cls.sources, structure) as graph:
                    with build_context_spool(cls.sources, structure, graph) as context:
                        v2.write_cold2(
                            cls.sources, stream, method="zlib", level="L5",
                            structure=structure, graph=graph, context=context,
                        )
        cls.report = optimize_cold2_file(cls.original_path, cls.optimized_path)
        cls.original = cls.original_path.read_bytes()
        cls.optimized = cls.optimized_path.read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_old_and_optimized_archives_verify_with_identical_sources(self):
        with io.BytesIO(self.original) as stream:
            original = v2.Reader(stream)
            self.assertEqual(original.root["decoder_min"], "0.10.0")
            self.assertNotIn("metadata_blocks", original.root)
            self.assertEqual(original.verify()["integrity"], "VERIFIED")
            original_sources = _extract(original)
        with io.BytesIO(self.optimized) as stream:
            optimized = v2.Reader(stream)
            self.assertEqual(optimized.root["decoder_min"], "0.11.0")
            self.assertEqual(optimized.root["metadata_blocks"]["version"], 1)
            verified = optimized.verify()
            self.assertEqual(verified["integrity"], "VERIFIED")
            self.assertEqual(verified["metadata_blocks"]["pages"], self.report["pages"])
            self.assertEqual(verified["metadata_blocks"]["blocks"], self.report["blocks"])
            self.assertEqual(_extract(optimized), original_sources)
        start = self.report["metadata_start"]
        self.assertEqual(self.optimized[:start], self.original[:start])
        self.assertEqual(self.sources, original_sources)
        self.assertLess(len(self.optimized), len(self.original))

    def test_every_target_tree_uses_unique_logical_pages_and_preserves_records(self):
        with io.BytesIO(self.original) as left_stream, io.BytesIO(self.optimized) as right_stream:
            left = v2.Reader(left_stream)
            right = v2.Reader(right_stream)
            specs = _current_tree_specs(left.root)
            seen = set()
            for category, trees in specs:
                for field, kind in trees:
                    before = left.root[category][field]
                    after = right.root[category][field]
                    if before is None:
                        self.assertIsNone(after)
                        continue
                    self.assertEqual(set(after), {"page", "first", "last"})
                    self.assertEqual(
                        _logical_digest(left, before, kind),
                        _logical_digest(right, after, kind),
                    )
                    stack = [after]
                    while stack:
                        ref = stack.pop()
                        self.assertEqual(set(ref), {"page", "first", "last"})
                        self.assertNotIn(ref["page"], seen)
                        seen.add(ref["page"])
                        page = right._page(ref, kind)
                        if page["type"] == "branch":
                            stack.extend(page["children"])
            self.assertEqual(len(seen), self.report["pages"])

    def test_standalone_decoder_reads_optimized_archive(self):
        decoder = self.base / "decoder.txt"
        decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
        for operation in ("info", "verify", "grep"):
            command = [sys.executable, str(decoder), operation, str(self.optimized_path)]
            if operation == "grep":
                command.append("helper")
            result = subprocess.run(command, capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
            payload = json.loads(result.stdout)
            if operation == "info":
                self.assertEqual(payload["decoder"], "0.11.0")
                self.assertEqual(payload["header"]["decoder_min"], "0.11.0")
            elif operation == "verify":
                self.assertEqual(payload["integrity"], "VERIFIED")
            else:
                self.assertGreater(payload["returned"], 0)

    def test_old_decoder_version_gate_rejects_optimized_archive(self):
        support = dict(v2.LEVEL_DECODER_SUPPORT)
        support["L5"] = set(support["L5"]) - {v2.BLOCK_DECODER_MIN}
        with mock.patch.object(v2, "LEVEL_DECODER_SUPPORT", support):
            with self.assertRaises(v2.Cold2Error):
                v2.Reader(io.BytesIO(self.optimized))

    def test_block_and_directory_tampering_fail_closed(self):
        with io.BytesIO(self.optimized) as stream:
            reader = v2.Reader(stream)
            descriptor = reader.root["metadata_blocks"]
            block_offset, block_length, _digest = reader._block_entry(0)
            cases = {
                "block-directory": descriptor["block_directory"]["offset"],
                "page-directory": descriptor["page_directory"]["offset"],
                "block-payload": block_offset + block_length - 1,
            }
        for name, position in cases.items():
            with self.subTest(name=name):
                mutated = bytearray(self.optimized)
                mutated[position] ^= 1
                with self.assertRaises(v2.Cold2Error):
                    candidate = v2.Reader(io.BytesIO(mutated))
                    candidate.verify()

    def test_individual_logical_page_hash_is_enforced(self):
        raw = v2._json_bytes({
            "kind": "x", "type": "leaf",
            "entries": [{"key": "a", "value": None}],
        })
        table = v2.BLOCK_PAGE_ENTRY.pack(0, len(raw), hashlib.sha256(raw).digest())
        mutated_raw = raw[:-2] + bytes((raw[-2] ^ 1,)) + raw[-1:]
        payload = table + mutated_raw
        stored = v2.BLOCK_ENVELOPE.pack(
            v2.BLOCK_ENVELOPE_MAGIC,
            v2.BLOCK_METHOD_LITERAL,
            len(payload),
            1,
            hashlib.sha256(payload).digest(),
        ) + payload
        block_offset = v2.BLOCK_DIRECTORY_ENTRY.size + v2.PAGE_DIRECTORY_ENTRY.size
        block_directory = v2.BLOCK_DIRECTORY_ENTRY.pack(
            block_offset, len(stored), hashlib.sha256(stored).digest(),
        )
        page_directory = v2.PAGE_DIRECTORY_ENTRY.pack(0, 0)
        regions = (
            (0, block_directory),
            (v2.BLOCK_DIRECTORY_ENTRY.size, page_directory),
            (block_offset, stored),
        )

        reader = v2.Reader.__new__(v2.Reader)
        reader._metadata_page_count = 1
        reader._metadata_block_count = 1
        reader._block_directory_offset = 0
        reader._page_directory_offset = v2.BLOCK_DIRECTORY_ENTRY.size
        reader._block_cache_key = None
        reader._block_cache_value = None
        reader._logical_page_cache = OrderedDict()
        reader._logical_page_cache_bytes = 0

        def read_at(offset, length):
            for start, data in regions:
                if start == offset and len(data) == length:
                    return data
            raise AssertionError((offset, length))

        reader.read_at = read_at
        with self.assertRaisesRegex(v2.Cold2Error, "logical metadata page checksum"):
            reader._logical_page({"page": 0, "first": "a", "last": "a"})

    def test_malformed_references_and_block_bounds_fail_closed(self):
        with io.BytesIO(self.optimized) as stream:
            reader = v2.Reader(stream)
            with self.assertRaises(v2.Cold2Error):
                reader._page({
                    "page": reader._metadata_page_count,
                    "first": "a", "last": "a",
                }, "context-terms-v3")
            with self.assertRaises(v2.Cold2Error):
                v2._check_ref({"page": 0, "first": "a"})
            start = reader.root["metadata_blocks"]["metadata_start"]
            self.assertEqual(reader._physical_payload_end(), start)
            with self.assertRaisesRegex(v2.Cold2Error, "outside COLD/2 payload"):
                reader._physical_page({
                    "offset": start, "length": 1, "sha256": v2.EMPTY_SHA,
                    "first": "a", "last": "a",
                })
        with self.assertRaises(v2.Cold2Error):
            v2._encode_metadata_block([b""])
        with self.assertRaises(v2.Cold2Error):
            v2._encode_metadata_block([b"x" * (400 * 1024)] * 3)
        stored = v2._encode_metadata_block([b"bounded page"])
        for mutated in (stored[:-1], stored + b"trailer"):
            with self.assertRaises(v2.Cold2Error):
                v2._decode_metadata_block(mutated)

    def test_logical_page_cache_is_bounded(self):
        with io.BytesIO(self.optimized) as stream:
            reader = v2.Reader(stream)
            for page_id in range(min(reader._metadata_page_count, 130)):
                reader._logical_page({"page": page_id})
                self.assertLessEqual(len(reader._logical_page_cache), v2.MAX_LOGICAL_PAGE_CACHE_PAGES)
                self.assertLessEqual(reader._logical_page_cache_bytes, v2.MAX_LOGICAL_PAGE_CACHE_BYTES)
            self.assertGreater(len(reader._logical_page_cache), 0)

    def test_noncontiguous_and_unknown_layouts_are_refused(self):
        optimizer = _BlockOptimizer.__new__(_BlockOptimizer)
        optimizer.reader = type("ReaderStub", (), {"root_offset": 28})()
        optimizer.source_intervals = [(len(v2.MAGIC), 10)]
        optimizer.target_intervals = [(len(v2.MAGIC) + 11, 5)]
        with self.assertRaisesRegex(v2.Cold2Error, "Noncontiguous"):
            optimizer._validate_intervals()
        with io.BytesIO(self.optimized) as stream:
            with self.assertRaisesRegex(v2.Cold2Error, "unoptimized"):
                _current_tree_specs(v2.Reader(stream).root)

    def test_input_path_cannot_be_replaced(self):
        before = hashlib.sha256(self.original_path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(v2.Cold2Error, "must differ"):
            optimize_cold2_file(self.original_path, self.original_path)
        self.assertEqual(hashlib.sha256(self.original_path.read_bytes()).hexdigest(), before)

    def test_invalid_input_does_not_publish_output(self):
        mutated = bytearray(self.original)
        mutated[len(v2.MAGIC)] ^= 1
        invalid = self.base / "invalid.cold"
        output = self.base / "must-not-exist.cold"
        invalid.write_bytes(mutated)
        with self.assertRaises(v2.Cold2Error):
            optimize_cold2_file(invalid, output)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
