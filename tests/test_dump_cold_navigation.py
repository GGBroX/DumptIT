"""DUMP-COLD-02 navigation, selective retrieval and standalone decoder tests."""

from __future__ import annotations

import ast
import base64
import codecs
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zlib

import dumpit_tool.cold_codec as cold
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from tests.cold_source_identity import canonical_lf

ROOT = Path(__file__).resolve().parents[1]


def _stream(archive: bytes) -> io.BytesIO:
    return io.BytesIO(archive)


def _run_integrated(*args: object) -> subprocess.CompletedProcess:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [sys.executable, "-m", "dumpit_tool.cold_codec", *(str(item) for item in args)],
        capture_output=True, env=environment, timeout=30,
    )


def _run_standalone(decoder: Path, *args: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(decoder), *(str(item) for item in args)],
        capture_output=True, timeout=30,
    )


class ColdNavigationTests(unittest.TestCase):
    def cold_error(self, match: str | None = None):
        if match is not None:
            return self.assertRaisesRegex(cold.ColdArchiveError, match)
        return self.assertRaises(cold.ColdArchiveError)

    def test_format_and_declared_limits_remain_unchanged(self):
        archive = cold.encode_cold({"a.txt": b"alpha\n"})
        header = cold.info_cold(_stream(archive))["header"]
        self.assertEqual(cold.FORMAT, "DUMP-COLD/1")
        self.assertEqual(cold.DECODER_VERSION, "0.4.0")
        self.assertEqual(header["decoder_min"], "0.1.0")
        self.assertEqual(set(header["limits"]), cold.DECLARED_LIMIT_KEYS)
        self.assertTrue(cold.DECLARED_LIMIT_KEYS.isdisjoint(cold.NAVIGATION_LIMITS))
        self.assertEqual(cold.extract_cold(_stream(archive), "a.txt"), b"alpha\n")

    def test_tree_is_sorted_filtered_paginated_and_payload_free(self):
        archive = cold.encode_cold({
            "root.txt": b"root",
            "src/z.py": b"z",
            "src/a.py": b"a",
            "src/nested/deep.txt": b"deep",
            "docs/readme.md": b"docs",
        })
        with mock.patch.object(cold, "_decode_segment", side_effect=AssertionError("payload read")):
            result = cold.tree_cold(_stream(archive))
            filtered = cold.tree_cold(_stream(archive), path="SRC", depth=2, offset=1, limit=2)
            empty = cold.tree_cold(_stream(archive), depth=0)
        self.assertEqual(
            [entry["path"] for entry in result["entries"]],
            ["docs", "docs/readme.md", "root.txt", "src", "src/a.py",
             "src/nested", "src/nested/deep.txt", "src/z.py"],
        )
        self.assertEqual(result["payload_scope"], "NONE")
        self.assertEqual(result["verification_scope"], "NONE")
        self.assertEqual(result["structural_scope"], "FULL")
        self.assertEqual(filtered["total"], 4)
        self.assertEqual([entry["path"] for entry in filtered["entries"]], ["src/a.py", "src/nested"])
        self.assertTrue(filtered["has_more"])
        self.assertEqual(filtered["next_offset"], 3)
        self.assertEqual(empty["total"], 0)
        beyond = cold.tree_cold(_stream(archive), offset=999)
        self.assertEqual(beyond["entries"], [])
        self.assertFalse(beyond["has_more"])
        for kwargs in ({"offset": -1}, {"limit": 0}, {"depth": -1}, {"path": "../unsafe"}):
            with self.subTest(kwargs=kwargs), self.cold_error():
                cold.tree_cold(_stream(archive), **kwargs)

    def test_tree_file_directory_collision_is_deterministic(self):
        archive = cold.encode_cold({"a": b"file", "a/b": b"child", "a.txt": b"sibling"})
        result = cold.tree_cold(_stream(archive))
        self.assertEqual([entry["path"] for entry in result["entries"]], ["a", "a", "a/b", "a.txt"])
        self.assertEqual([entry["type"] for entry in result["entries"]],
                         ["directory", "file", "file", "file"])

    def test_grep_literal_filters_refs_and_line_numbers(self):
        shared = "alpha\ncaffè\nalpha beta\n".encode("utf-8")
        archive = cold.encode_cold({
            "src/a.py": shared,
            "src/copy.py": shared,
            "src/b.txt": b"alpha txt\n",
            "docs/c.md": "αβγ alpha\n".encode("utf-8"),
        })
        result = cold.grep_cold(_stream(archive), "alpha", path="src", extensions=["py"])
        self.assertEqual(result["summary"]["matches_returned"], 4)
        self.assertEqual([match["line"] for match in result["matches"]], [1, 3, 1, 3])
        self.assertEqual({match["path"] for match in result["matches"]}, {"src/a.py", "src/copy.py"})
        self.assertEqual(result["summary"]["files_selected"], 2)
        self.assertEqual(result["payload_scope"], "SELECTIVE")
        accented = cold.grep_cold(_stream(archive), "caffè", extensions=[".PY"])
        self.assertEqual(accented["summary"]["matches_returned"], 2)
        self.assertEqual(cold.grep_cold(_stream(archive), "Alpha")["matches"], [])
        greek = cold.grep_cold(_stream(archive), "αβγ")
        self.assertEqual(greek["matches"][0]["column"], 1)

    def test_grep_binary_unknown_and_bom_encodings(self):
        archive = cold.encode_cold({
            "binary.bin": b"\x00alpha",
            "legacy.txt": b"caf\xe9 alpha\n",
            "bad16.txt": codecs.BOM_UTF16_LE + b"\x00",
            "utf16.txt": codecs.BOM_UTF16_LE + "alpha utf16\r\n".encode("utf-16-le"),
            "utf32.txt": codecs.BOM_UTF32_BE + "alpha utf32\n".encode("utf-32-be"),
            "utf8bom.txt": codecs.BOM_UTF8 + b"alpha utf8\n",
        })
        result = cold.grep_cold(_stream(archive), "alpha")
        self.assertEqual(
            {match["encoding"] for match in result["matches"]},
            {"utf-16-le", "utf-32-be", "utf-8"},
        )
        statuses = {item["path"]: item["status"] for item in result["skipped"]}
        self.assertEqual(statuses, {
            "binary.bin": "binary",
            "legacy.txt": "unsupported-encoding",
            "bad16.txt": "invalid-encoding",
        })
        legacy = cold.grep_cold(_stream(archive), "café", path="legacy.txt", encoding="cp1252")
        self.assertEqual(legacy["summary"]["matches_returned"], 1)
        self.assertEqual(legacy["matches"][0]["text"], "café alpha")

    def test_grep_snippets_and_output_limits(self):
        first = b"0123456789alphaABCDEF\nalpha two\n"
        archive = cold.encode_cold({"a.txt": first, "b.txt": b"alpha b\n"})
        snippet = cold.grep_cold(_stream(archive), "alpha", path="a.txt", max_line_chars=10)
        self.assertEqual(len(snippet["matches"][0]["text"]), 10)
        self.assertIn("alpha", snippet["matches"][0]["text"])
        self.assertTrue(snippet["matches"][0]["text_truncated"])
        self.assertGreater(snippet["matches"][0]["text_offset"], 0)

        limited = cold.grep_cold(_stream(archive), "alpha", limit=1)
        self.assertEqual(limited["summary"]["matches_returned"], 1)
        self.assertEqual(limited["summary"]["matches_encountered"], 3)
        self.assertTrue(limited["truncated"])
        self.assertEqual(limited["truncation_reasons"], ["result-limit"])

        with self.assertRaises(cold.NavigationResourceError):
            cold.grep_cold(_stream(archive), "alpha", max_output_chars=5)
        with self.assertRaises(cold.NavigationResourceError):
            cold.grep_cold(_stream(archive), "alpha", max_bytes=len(first))

    def test_grep_skipped_list_and_validation(self):
        archive = cold.encode_cold({"a.bin": b"\x00a", "b.bin": b"\x00b"})
        result = cold.grep_cold(_stream(archive), "alpha", limit=1)
        self.assertEqual(len(result["skipped"]), 1)
        self.assertTrue(result["skipped_truncated"])
        self.assertEqual(result["summary"]["files_skipped"], 2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["output"]["omitted"], 1)
        self.assertIsNotNone(result["output"]["next_cursor"])
        invalid_calls = (
            lambda: cold.grep_cold(_stream(archive), ""),
            lambda: cold.grep_cold(_stream(archive), "a\n"),
            lambda: cold.grep_cold(_stream(archive), "a", limit=0),
            lambda: cold.grep_cold(_stream(archive), "a", max_line_chars=0),
            lambda: cold.grep_cold(_stream(archive), "a", max_output_chars=0),
            lambda: cold.grep_cold(_stream(archive), "a", max_bytes=0),
            lambda: cold.grep_cold(_stream(archive), "a", extensions=["."]),
            lambda: cold.grep_cold(_stream(archive), "a", extensions=["a/b"]),
            lambda: cold.grep_cold(_stream(archive), "a", encoding="not-a-codec"),
            lambda: cold.grep_cold(_stream(archive), "a", path="../unsafe"),
        )
        for call in invalid_calls:
            with self.subTest(call=call), self.cold_error():
                call()

    def test_extract_lines_preserves_content_order_and_terminators(self):
        data = b"zero\r\none\ntwo\rthree\nfour"
        archive = cold.encode_cold({"lines.txt": data})
        result = cold.extract_lines_cold(
            _stream(archive), "lines.txt", ranges=[(3, 4), (2, 3)],
        )
        self.assertEqual(result["ranges"], [(2, 4)])
        self.assertEqual([line["line"] for line in result["lines"]], [2, 3, 4])
        self.assertEqual([line["ending"] for line in result["lines"]], ["\n", "\r", "\n"])
        self.assertEqual("".join(line["text"] + line["ending"] for line in result["lines"]),
                         "one\ntwo\rthree\n")
        self.assertEqual(result["total_lines"], 5)
        self.assertEqual(result["selected_lines"], 3)
        full = cold.extract_lines_cold(_stream(archive), "lines.txt", 1, 5)
        self.assertEqual("".join(line["text"] + line["ending"] for line in full["lines"]),
                         data.decode("utf-8"))
        self.assertEqual(cold.extract_cold(_stream(archive), "lines.txt"), data)

    def test_extract_lines_limits_and_empty_ranges(self):
        archive = cold.encode_cold({"lines.txt": b"a\nbb\nccc\ndddd", "empty": b""})
        limited = cold.extract_lines_cold(_stream(archive), "lines.txt", 1, 4, limit=2)
        self.assertEqual(limited["returned_lines"], 2)
        self.assertEqual(limited["selected_lines"], 4)
        self.assertEqual(limited["total_lines"], 4)
        self.assertTrue(limited["truncated"])
        with self.assertRaises(cold.NavigationResourceError):
            cold.extract_lines_cold(_stream(archive), "lines.txt", 1, 2, max_output_chars=2)
        with self.assertRaises(cold.NavigationResourceError):
            cold.extract_lines_cold(_stream(archive), "lines.txt", 1, 2, max_output_chars=1)
        beyond = cold.extract_lines_cold(_stream(archive), "lines.txt", 99, 100)
        self.assertEqual(beyond["lines"], [])
        self.assertEqual(beyond["total_lines"], 4)
        self.assertFalse(beyond["truncated"])
        empty = cold.extract_lines_cold(_stream(archive), "empty", 1, 1)
        self.assertEqual(empty["total_lines"], 0)
        self.assertEqual(empty["lines"], [])

    def test_extract_lines_binary_encoding_and_validation(self):
        archive = cold.encode_cold({
            "binary.bin": b"a\x00b",
            "legacy.txt": b"caf\xe9\r\n",
            "bad16.txt": codecs.BOM_UTF16_LE + b"\x00",
            "utf16.txt": codecs.BOM_UTF16_LE + "alpha\r\nbeta".encode("utf-16-le"),
        })
        binary = cold.extract_lines_cold(_stream(archive), "binary.bin", 1, 1)
        self.assertEqual(binary["status"], "binary")
        self.assertIsNone(binary["total_lines"])
        self.assertEqual(binary["verification"]["verification_scope"], "SELECTIVE")
        unknown = cold.extract_lines_cold(_stream(archive), "legacy.txt", 1, 1)
        self.assertEqual(unknown["status"], "unsupported-encoding")
        legacy = cold.extract_lines_cold(_stream(archive), "legacy.txt", 1, 1, encoding="cp1252")
        self.assertEqual(legacy["status"], "ok")
        self.assertEqual(legacy["lines"][0]["text"], "caf\xe9")
        self.assertEqual(legacy["lines"][0]["ending"], "\r\n")
        invalid = cold.extract_lines_cold(_stream(archive), "bad16.txt", 1, 1)
        self.assertEqual(invalid["status"], "invalid-encoding")
        utf16 = cold.extract_lines_cold(_stream(archive), "utf16.txt", 1, 2)
        self.assertTrue(utf16["bom"])
        self.assertEqual(utf16["encoding"], "utf-16-le")
        self.assertEqual("".join(line["text"] + line["ending"] for line in utf16["lines"]),
                         "alpha\r\nbeta")
        invalid_calls = (
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt"),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", 0, 1),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", 2, 1),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", 1, 2, ranges=[(1, 2)]),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", ranges=[]),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", 1, 1, limit=0),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", 1, 1, max_output_chars=0),
            lambda: cold.extract_lines_cold(_stream(archive), "legacy.txt", 1, 1, encoding="not-a-codec"),
        )
        for call in invalid_calls:
            with self.subTest(call=call), self.cold_error():
                call()

    def test_navigation_json_preserves_non_nfc_and_controls(self):
        text = "e\u0301\talpha\r\n"
        archive = cold.encode_cold({"unicode.txt": text.encode("utf-8")})
        extracted = cold.extract_lines_cold(_stream(archive), "unicode.txt", 1, 1)
        rendered = cold._navigation_json_output(extracted)
        self.assertIn(b"\\t", rendered)
        self.assertIn(b"\\r\\n", rendered)
        decoded = json.loads(rendered)
        self.assertEqual(decoded["lines"][0]["text"], "e\u0301\talpha")
        self.assertEqual(decoded["lines"][0]["ending"], "\r\n")
        found = cold.grep_cold(_stream(archive), "alpha")
        self.assertEqual(json.loads(cold._navigation_json_output(found))["matches"][0]["text"],
                         "e\u0301\talpha")

    def test_selective_verification_and_tree_payload_independence(self):
        archive = cold.encode_cold({"a.txt": b"alpha\n", "b.txt": b"beta\n"}, method="literal")
        header = cold.info_cold(_stream(archive))["header"]
        offset = int(header["payload_offset"])
        changed = bytearray(archive)
        changed[offset] = ord("A") if changed[offset] != ord("A") else ord("B")
        tampered = bytes(changed)
        self.assertEqual(cold.tree_cold(_stream(tampered))["total"], 2)
        self.assertEqual(cold.find_cold(_stream(tampered), "a.txt")["path"], "a.txt")
        with self.cold_error():
            cold.grep_cold(_stream(tampered), "alpha")
        with self.cold_error():
            cold.extract_lines_cold(_stream(tampered), "a.txt", 1, 1)
        with self.cold_error():
            cold.verify_cold(_stream(tampered))

    def test_new_operations_do_not_execute_instructions(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-exist"
            instructions = (
                f"import pathlib\npathlib.Path({str(marker)!r}).write_text('executed')\n"
            ).encode("utf-8")
            archive = cold.encode_cold({"a.txt": b"alpha\n"}, instructions=instructions)
            cold.tree_cold(_stream(archive))
            cold.grep_cold(_stream(archive), "alpha")
            cold.extract_lines_cold(_stream(archive), "a.txt", 1, 1)
            self.assertFalse(marker.exists())

    def test_cli_integrated_navigation_and_regressions(self):
        text = "e\u0301\talpha\r\nsecond\nthird"
        archive = cold.encode_cold({"src/a.txt": text.encode("utf-8"), "b.bin": b"\x00"})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.cold"
            path.write_bytes(archive)
            commands = (
                ("info", path),
                ("pages", path, "--limit", 2),
                ("page", path, 0),
                ("find", path, "src/a.txt"),
                ("verify", path),
                ("grep", path, "alpha"),
                ("extract-lines", path, "src/a.txt", "--range", "1:1", "--range", "3:3"),
                ("tree", path, "--path", "src", "--depth", 2, "--limit", 1),
            )
            results = {}
            for command in commands:
                with self.subTest(command=command[0]):
                    completed = _run_integrated(*command)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    results[command[0]] = json.loads(completed.stdout)
            self.assertEqual(results["info"]["header"]["format"], cold.FORMAT)
            self.assertEqual(results["verify"]["verification_scope"], "FULL")
            self.assertEqual(results["grep"]["matches"][0]["text"], "e\u0301\talpha")
            self.assertEqual([line["line"] for line in results["extract-lines"]["lines"]], [1, 3])
            self.assertEqual(results["tree"]["returned"], 1)
            extracted = _run_integrated("extract", path, "src/a.txt")
            self.assertEqual(extracted.returncode, 0, extracted.stderr)
            self.assertEqual(extracted.stdout, text.encode("utf-8"))
            failed = _run_integrated("grep", path, "")
            self.assertEqual(failed.returncode, 2)
            self.assertEqual(failed.stdout, b"")

    def test_standalone_bundle_contains_current_canonical_sources(self):
        usage = DECODER_TEXT.split("import base64", 1)[0]
        for command in (
            "info", "pages", "page", "find", "extract", "verify", "grep", "extract-lines", "tree",
            "structure", "symbols", "symbol", "dependencies", "references", "impact", "graph", "context",
        ):
            self.assertIn(command, usage)
        tree = ast.parse(DECODER_TEXT)
        assignment = next(
            node for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "_PAYLOADS" for target in node.targets)
        )
        payloads = ast.literal_eval(assignment.value)
        self.assertEqual({relative for relative, _encoded in payloads}, {
            "dumpit_tool/__init__.py", "dumpit_tool/cold_codec.py",
            "dumpit_tool/cold_payloads.py", "dumpit_tool/cold_unicode_15_1.py",
            "dumpit_tool/cold_compact.py",
            "dumpit_tool/cold_levels.py", "dumpit_tool/cold_structure.py",
            "dumpit_tool/cold_structure_stream.py",
            "dumpit_tool/cold_structure_v2.py", "dumpit_tool/cold_codec_v2.py",
            "dumpit_tool/cold_graph.py", "dumpit_tool/cold_partitions.py",
            "dumpit_tool/cold_graph_v2.py", "dumpit_tool/cold_context_v2.py",
            "dumpit_tool/cold_context.py", "dumpit_tool/cold_search.py",
        })
        for relative, encoded in payloads:
            with self.subTest(relative=relative):
                if isinstance(encoded, tuple):
                    encoded = "".join(encoded)
                payload = zlib.decompress(base64.b85decode(encoded))
                self.assertEqual(payload, canonical_lf((ROOT / relative).read_bytes()))

    def test_standalone_payload_identity_accepts_crlf_checkout(self):
        tree = ast.parse(DECODER_TEXT)
        assignment = next(
            node for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "_PAYLOADS" for target in node.targets)
        )
        payloads = ast.literal_eval(assignment.value)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative, encoded in payloads:
                with self.subTest(relative=relative):
                    if isinstance(encoded, tuple):
                        encoded = "".join(encoded)
                    payload = zlib.decompress(base64.b85decode(encoded))
                    source = canonical_lf((ROOT / relative).read_bytes())
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(source.replace(b"\n", b"\r\n"))
                    self.assertEqual(payload, canonical_lf(target.read_bytes()))
                    self.assertEqual(target.read_bytes(), source.replace(b"\n", b"\r\n"))

    def test_standalone_and_integrated_cli_are_equivalent(self):
        archive = cold.encode_cold({
            "src/a.txt": b"alpha\r\nsecond\n",
            "src/b.py": b"print('alpha')\n",
            "binary.bin": b"\x00alpha",
        })
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            path = base / "sample.cold"
            decoder = base / "DumpIt_COLD_decoder.txt"
            path.write_bytes(archive)
            decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            commands = (
                ("info", path),
                ("pages", path, "--limit", 2),
                ("page", path, 0),
                ("find", path, "src/a.txt"),
                ("verify", path),
                ("grep", path, "alpha"),
                ("extract-lines", path, "src/a.txt", 1, 2),
                ("tree", path, "--limit", 3),
                ("extract", path, "src/a.txt"),
            )
            for command in commands:
                with self.subTest(command=command[0]):
                    integrated = _run_integrated(*command)
                    standalone = _run_standalone(decoder, *command)
                    self.assertEqual(integrated.returncode, 0, integrated.stderr)
                    self.assertEqual(standalone.returncode, 0, standalone.stderr)
                    self.assertEqual(standalone.stdout, integrated.stdout)
                    self.assertEqual(standalone.stderr, integrated.stderr)


if __name__ == "__main__":
    unittest.main()
