"""Local technical checks for LARGE-D: streaming contextual index."""
from __future__ import annotations

from contextlib import ExitStack
import codecs
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dumpit_tool import cold_codec as legacy_codec
from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool import cold_context_v2 as context_v2
from dumpit_tool import cold_graph_v2 as graph
from dumpit_tool import cold_search as legacy
from dumpit_tool import cold_structure_v2 as structure
from dumpit_tool.cold_decoder_text import DECODER_TEXT


def write_l5_context(files, *, frame_bytes=None, chunk_bytes=None, page_fanout=None):
    with ExitStack() as stack:
        if frame_bytes is not None:
            stack.enter_context(mock.patch.object(context_v2, "FRAME_BYTES", frame_bytes))
        if chunk_bytes is not None:
            stack.enter_context(mock.patch.object(v2, "CHUNK_BYTES", chunk_bytes))
        if page_fanout is not None:
            stack.enter_context(mock.patch.object(v2, "PAGE_FANOUT", page_fanout))
        with structure.build_structure_spool(files) as structure_spool:
            with graph.build_graph_spool(files, structure_spool) as graph_spool:
                with context_v2.build_context_spool(files, structure_spool, graph_spool) as context_spool:
                    output = io.BytesIO()
                    v2.write_cold2(
                        files, output, method="literal", level="L5",
                        structure=structure_spool, graph=graph_spool, context=context_spool,
                    )
    return output


def collect_pages(archive, operation, *args, **kwargs):
    cursor = None
    pages = []
    for _ in range(1000):
        archive.seek(0)
        page = operation(archive, *args, cursor=cursor, **kwargs)
        pages.append(page)
        cursor = page.get("next_cursor")
        if cursor is None:
            return pages
    raise AssertionError("L5 navigation did not terminate")


def source_postings(reader, path):
    context = context_v2.ContextReader(reader)
    descriptor = reader.root["context_index"]
    result = set()
    for term, _record in reader._iter_tree(descriptor["terms_index"], context_v2.TERMS_KIND):
        for posting in context.iter_postings(term, field=2, path=path):
            result.add((posting["term"], posting["path"], posting["locator"]))
    return result


def expected_source_postings(path, data):
    result = set()
    for number, (_start, _content_end, _end, content) in enumerate(legacy._line_slices(data), 1):
        for term in legacy.tokenize(content.decode("utf-8", "strict")):
            result.add((term, path, number))
    return result


class TestColdLargeD(unittest.TestCase):
    def test_frame_boundaries_preserve_bytes_tokens_and_line_offsets(self):
        data = (
            "def camelCase():\r\n"
            "\treturn \"é€😀\"\r\n"
            "# under_score$value\r"
            "lastLine\n"
        ).encode("utf-8")
        files = {"unicode.py": data}
        reference = write_l5_context(files, frame_bytes=17).getvalue()
        for frame in range(1, 18):
            with self.subTest(frame=frame):
                archive = write_l5_context(files, frame_bytes=frame)
                self.assertEqual(archive.getvalue(), reference)
        reader = v2.Reader(io.BytesIO(reference))
        self.assertEqual(reader.root["decoder_min"], "0.10.0")
        self.assertEqual(reader.root["context_index"]["schema"], context_v2.SCHEMA)
        self.assertEqual(reader.verify()["context"]["integrity"], "VERIFIED")
        self.assertEqual(b"".join(reader.iter_file("unicode.py")), data)
        self.assertEqual(source_postings(reader, "unicode.py"), expected_source_postings("unicode.py", data))
        context = context_v2.ContextReader(reader)
        actual_lines = list(context.iter_lines("unicode.py"))
        expected_lines = list(legacy._line_slices(data))
        self.assertEqual(len(actual_lines), len(expected_lines))
        for actual, (start, content_end, end, _content) in zip(actual_lines, expected_lines):
            self.assertEqual(
                (actual["byte_start"], actual["content_end"], actual["byte_end"]),
                (start, content_end, end),
            )

    def test_long_token_postings_are_exact_legacy_terms(self):
        data = b"ab" + b"CD_ef$GHx" + b"xY" * 40000 + b"\n"
        archive = write_l5_context({"long.py": data}, frame_bytes=1024)
        self.assertEqual(
            write_l5_context({"long.py": data}, frame_bytes=17).getvalue(),
            archive.getvalue(),
        )
        reader = v2.Reader(archive)
        expected = expected_source_postings("long.py", data)
        actual = source_postings(reader, "long.py")
        self.assertEqual(actual, expected)
        self.assertEqual(len({term for term, _path, _line in actual}), 9)
        self.assertEqual(
            reader.root["context_index"]["long_token_model"],
            "STREAMING_EXACT_COLD_TOKENS_1_ABOVE_64KIB",
        )
        self.assertEqual(reader.verify()["context"]["integrity"], "VERIFIED")

    def test_long_utf8_line_has_lossless_byte_continuation(self):
        content = (b"x" * 99 + b" ") * 2000 + "€😀".encode("utf-8")
        data = codecs.BOM_UTF8 + content + b"\r\n"
        archive = write_l5_context({"long.txt": data}, frame_bytes=17)
        pages = collect_pages(
            archive, legacy_codec.extract_lines_cold, "long.txt", 1, 1,
            output_bytes=4096, max_bytes=2 * 1024 * 1024,
        )
        records = [record for page in pages for record in page["lines"]]
        self.assertGreater(len(pages), 1)
        self.assertGreater(len(records), 1)
        self.assertTrue(all(record["line"] == 1 for record in records))
        self.assertTrue(all(record["truncated"] for record in records[:-1]))
        self.assertFalse(records[-1]["truncated"])
        self.assertEqual(records[-1]["ending"], "\r\n")
        self.assertEqual("".join(record["text"] for record in records), content.decode("utf-8"))
        for previous, current in zip(records, records[1:]):
            self.assertEqual(current["byte_start"], previous["content_byte_end"])
            self.assertIsNotNone(previous["next_byte_offset"])
        for record in records:
            raw = data[record["byte_start"]:record["content_byte_end"]] + record["ending"].encode("ascii")
            self.assertEqual(hashlib.sha256(raw).hexdigest(), record["sha256"])
        self.assertTrue(pages[-1]["complete"])
        with self.assertRaises(ValueError):
            collect_pages(
                archive, legacy_codec.extract_lines_cold, "long.txt", 1, 1,
                output_bytes=4096, max_bytes=2 * 1024 * 1024,
                max_output_chars=len(content.decode("utf-8")) + 1,
            )

    def test_posting_list_is_multipage_and_frequency_is_not_elided(self):
        data = b"repeated\n" * 2000
        archive = write_l5_context({"many.txt": data}, page_fanout=4)
        reader = v2.Reader(archive)
        descriptor = reader.root["context_index"]
        self.assertEqual(reader._page(
            descriptor["postings_index"], context_v2.POSTINGS_KIND,
        )["type"], "branch")
        context = context_v2.ContextReader(reader, max_postings=2000)
        normalized, term = context.term("repeated")
        self.assertEqual(normalized, "repeated")
        self.assertEqual(term["field_postings"][2], 2000)
        locators = []
        after = 0
        while True:
            records = list(itertools.islice(context.iter_postings(
                "repeated", field=2, path="many.txt", after_locator=after, max_postings=137,
            ), 137))
            if not records:
                break
            locators.extend(record["locator"] for record in records)
            after = records[-1]["locator"]
        self.assertEqual(locators, list(range(1, 2001)))
        limited = context_v2.ContextReader(v2.Reader(archive), max_postings=10)
        with self.assertRaises(ValueError):
            list(limited.iter_postings("repeated", field=2, path="many.txt", max_postings=10))
        archive.seek(0)
        self.assertEqual(reader.verify()["context"]["postings"], 2002)

    def test_coverage_empty_archive_and_non_indexed_files_are_explicit(self):
        empty = write_l5_context({})
        self.assertEqual(v2.Reader(empty).verify()["context"]["files"], 0)
        pages = collect_pages(empty, legacy_codec.grep_cold, "alpha")
        self.assertEqual(pages[0]["matches"], [])
        self.assertTrue(pages[0]["complete"])
        files = {
            "empty.txt": b"",
            "text.txt": b"alpha\n",
            "binary.bin": b"\x00alpha",
            "invalid.txt": b"\xffalpha",
        }
        archive = write_l5_context(files)
        reader = v2.Reader(archive)
        context = context_v2.ContextReader(reader)
        self.assertEqual(context.coverage("empty.txt")["line_count"], 0)
        self.assertEqual(context.coverage("text.txt")["index_status"], "indexed")
        self.assertEqual(context.coverage("binary.bin")["warnings"], ["binary_control_characters"])
        self.assertEqual(context.coverage("invalid.txt")["warnings"], ["non_utf8_source"])
        self.assertEqual(reader.verify()["context"]["files"], 4)
        archive.seek(0)
        result = legacy_codec.grep_cold(archive, "alpha")
        self.assertEqual([(item["path"], item["line"]) for item in result["matches"]], [("text.txt", 1)])
        self.assertEqual(
            {item["path"]: item["status"] for item in result["skipped"]},
            {"binary.bin": "binary", "invalid.txt": "unsupported-encoding"},
        )

    def test_literal_grep_has_no_edge_token_false_negatives(self):
        archive = write_l5_context({"x.txt": b"foobar\nfoo\nxfoox\n foo \n"})
        archive.seek(0)
        unbounded_edges = legacy_codec.grep_cold(archive, "foo")
        self.assertIsNone(unbounded_edges["candidate_term"])
        self.assertEqual(
            [(item["line"], item["column"]) for item in unbounded_edges["matches"]],
            [(1, 1), (2, 1), (3, 2), (4, 2)],
        )
        archive.seek(0)
        bounded = legacy_codec.grep_cold(archive, " foo ")
        self.assertEqual(bounded["candidate_term"], "foo")
        self.assertEqual([(item["line"], item["column"]) for item in bounded["matches"]], [(4, 1)])

    def test_small_cold1_and_cold2_literal_results_are_comparable(self):
        files = {
            "a.txt": b"alpha\r\nsecond alpha\n",
            "b.py": b"print('alpha')\n",
            "binary.bin": b"\x00alpha",
        }
        cold1 = io.BytesIO(legacy_codec.encode_cold(files))
        cold2 = write_l5_context(files)
        cold1.seek(0)
        cold2.seek(0)
        old_grep = legacy_codec.grep_cold(cold1, "alpha")
        new_grep = legacy_codec.grep_cold(cold2, "alpha")
        self.assertEqual(
            [(x["path"], x["line"], x["column"], x["text"]) for x in old_grep["matches"]],
            [(x["path"], x["line"], x["column"], x["text"]) for x in new_grep["matches"]],
        )
        self.assertEqual(
            [(x["path"], x["status"]) for x in old_grep["skipped"]],
            [(x["path"], x["status"]) for x in new_grep["skipped"]],
        )
        cold1.seek(0)
        cold2.seek(0)
        old_count = legacy_codec.grep_count_cold(cold1, "alpha")
        new_count = legacy_codec.grep_count_cold(cold2, "alpha")
        self.assertEqual(old_count["total_matches"], new_count["total_matches"])
        self.assertEqual(
            {x["path"]: x["matches"] for x in old_count["files"]},
            {x["path"]: x["matches"] for x in new_count["files"]},
        )
        cold1.seek(0)
        cold2.seek(0)
        old_lines = legacy_codec.extract_lines_cold(cold1, "a.txt", 1, 2)
        new_lines = legacy_codec.extract_lines_cold(cold2, "a.txt", 1, 2)
        self.assertEqual(
            [(x["line"], x["text"], x["ending"]) for x in old_lines["lines"]],
            [(x["line"], x["text"], x["ending"]) for x in new_lines["lines"]],
        )

    def test_budgets_cursors_and_range_continuation_are_lossless(self):
        files = {f"f{index}.txt": b"alpha\nbeta\n" for index in range(5)}
        archive = write_l5_context(files)
        pages = collect_pages(archive, legacy_codec.grep_cold, "alpha", limit=1, output_bytes=4096)
        matches = [item for page in pages for item in page["matches"]]
        self.assertEqual(len(matches), 5)
        self.assertEqual(len({item["path"] for item in matches}), 5)
        self.assertTrue(pages[-1]["complete"])
        self.assertGreater(len(pages), 1)
        first_cursor = pages[0]["next_cursor"]
        archive.seek(0)
        with self.assertRaises(ValueError):
            legacy_codec.grep_count_cold(archive, "alpha", cursor=first_cursor)
        archive.seek(0)
        with self.assertRaises(ValueError):
            legacy_codec.grep_cold(archive, "alpha", max_bytes=1)
        ranged = write_l5_context({"ranges.txt": b"one\r\ntwo\rthree\nfour\nfive"})
        pages = collect_pages(
            ranged, legacy_codec.extract_lines_cold, "ranges.txt",
            ranges=[(1, 2), (4, 5)], limit=1,
        )
        records = [item for page in pages for item in page["lines"]]
        self.assertEqual([item["line"] for item in records], [1, 2, 4, 5])
        self.assertEqual(
            [(item["text"], item["ending"]) for item in records],
            [("one", "\r\n"), ("two", "\r"), ("four", "\n"), ("five", "")],
        )

    def test_grep_context_cap_is_paginated_without_line_duplication(self):
        archive = write_l5_context({"many.txt": b"hit\n" * 300})
        pages = collect_pages(
            archive, legacy_codec.grep_context_cold, "hit", before=64, after=64, limit=1,
        )
        blocks = [item for page in pages for item in page["contexts"]]
        self.assertEqual(len(pages), 2)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(sum(item["match_count"] for item in blocks), 300)
        self.assertEqual(blocks[0]["match_lines"], list(range(1, 257)))
        self.assertEqual(blocks[1]["match_lines"], list(range(257, 301)))
        emitted = [line["line"] for block in blocks for line in block["lines"]]
        self.assertEqual(emitted, list(range(1, 301)))
        self.assertTrue(all(block["context_truncated"] for block in blocks))

    def test_context_task_uses_graph_and_enforces_total_candidate_budget(self):
        files = {
            "a.py": b"import b\ndef alpha():\n    return b.beta()\n",
            "b.py": b"def beta():\n    return 1\n",
        }
        archive = write_l5_context(files)
        archive.seek(0)
        result = legacy_codec.context_cold(
            archive, "alpha", depth=1, max_candidates=10, max_bytes=10_000_000,
        )
        self.assertEqual({item["path"] for item in result["items"]}, {"a.py", "b.py"})
        self.assertEqual(result["completeness"], "NOT_GUARANTEED")
        self.assertTrue(any(item["reasons"] == ["GRAPH_EXPANSION"] for item in result["items"]))
        many = write_l5_context({f"f{index:02}.py": b"VALUE = 1\n" for index in range(6)})
        pages = collect_pages(
            many, legacy_codec.context_cold, "VALUE", max_candidates=3, limit=2,
            max_bytes=10_000_000,
        )
        items = [item for page in pages for item in page["items"]]
        self.assertEqual(len(items), 3)
        self.assertEqual(pages[-1]["summary"]["candidates_returned_total"], 3)
        self.assertTrue(pages[-1]["summary"]["candidate_budget_exhausted"])
        self.assertFalse(pages[-1]["complete"])
        self.assertIsNone(pages[-1]["next_cursor"])
        many.seek(0)
        unbounded = legacy_codec.context_cold(
            many, "VALUE", max_candidates=3, max_bytes=10_000_000, output_bytes=None,
        )
        self.assertEqual(unbounded["returned"], 3)
        self.assertTrue(unbounded["summary"]["candidate_budget_exhausted"])
        self.assertFalse(unbounded["complete"])
        self.assertTrue(unbounded["has_more"])

    def test_unbounded_compatibility_is_explicit_and_encoding_fails_closed(self):
        archive = write_l5_context({"a.txt": b"alpha\n"})
        archive.seek(0)
        result = legacy_codec.grep_cold(archive, "alpha", output_bytes=None)
        self.assertEqual(result["storage_scope"], "EXPLICIT_UNBOUNDED_CALLER_CONVENIENCE")
        self.assertIn("operational_ceilings", result)
        for operation, arguments in (
            (legacy_codec.grep_cold, ("alpha",)),
            (legacy_codec.grep_count_cold, ("alpha",)),
            (legacy_codec.grep_context_cold, ("alpha",)),
            (legacy_codec.extract_lines_cold, ("a.txt",)),
        ):
            with self.subTest(operation=operation.__name__):
                archive.seek(0)
                with self.assertRaises(ValueError):
                    operation(archive, *arguments, encoding="cp1252")
        cold1 = io.BytesIO(legacy_codec.encode_cold({"latin.txt": b"caf\xe9\n"}))
        result = legacy_codec.grep_cold(cold1, "café", encoding="cp1252")
        self.assertEqual(len(result["matches"]), 1)
        cold1.seek(0)
        with self.assertRaises(ValueError):
            legacy_codec.grep_cold(cold1, "café", encoding="cp1252", max_postings=1)

    def test_standalone_decoder_executes_context_commands_without_project_imports(self):
        files = {
            "a.py": b"import b\ndef alpha():\n    return b.beta()\n",
            "b.py": b"def beta():\n    return 1\n",
        }
        archive_bytes = write_l5_context(files).getvalue()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "sample.cold"
            decoder = root / "decoder.txt"
            archive.write_bytes(archive_bytes)
            decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            environment = dict(os.environ)
            environment["PYTHONPATH"] = folder
            cases = [
                ("verify", [], legacy_codec.verify_cold, {}),
                ("grep", ["alpha", "--max-bytes", "10000000"], legacy_codec.grep_cold,
                 {"query": "alpha", "max_bytes": 10_000_000}),
                ("grep-count", ["alpha", "--max-bytes", "10000000"], legacy_codec.grep_count_cold,
                 {"query": "alpha", "max_bytes": 10_000_000}),
                ("grep-context", ["alpha", "--before", "1", "--after", "1", "--max-bytes", "10000000"],
                 legacy_codec.grep_context_cold,
                 {"query": "alpha", "before": 1, "after": 1, "max_bytes": 10_000_000}),
                ("extract-lines", ["a.py", "1", "2", "--max-bytes", "10000000"],
                 legacy_codec.extract_lines_cold,
                 {"path": "a.py", "start": 1, "end": 2, "max_bytes": 10_000_000}),
                ("context", ["alpha", "--depth", "1", "--max-candidates", "10", "--max-bytes", "10000000"],
                 legacy_codec.context_cold,
                 {"task": "alpha", "depth": 1, "max_candidates": 10, "max_bytes": 10_000_000}),
            ]
            for command, arguments, function, kwargs in cases:
                with self.subTest(command=command):
                    completed = subprocess.run(
                        [sys.executable, str(decoder), command, str(archive), *arguments],
                        capture_output=True, timeout=60, cwd=folder, env=environment,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    standalone = json.loads(completed.stdout)
                    stream = io.BytesIO(archive_bytes)
                    if command == "verify":
                        integrated = function(stream)
                    else:
                        if "query" in kwargs:
                            query = kwargs.pop("query")
                        elif "task" in kwargs:
                            query = kwargs.pop("task")
                        else:
                            query = kwargs.pop("path")
                        integrated = function(stream, query, **kwargs)
                    self.assertEqual(standalone, json.loads(json.dumps(integrated)))
                    if command == "verify":
                        self.assertEqual(standalone["context"]["schema"], context_v2.SCHEMA)


if __name__ == "__main__":
    unittest.main()
