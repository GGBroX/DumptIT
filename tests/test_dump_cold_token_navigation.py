"""DUMP-COLD-03 token-efficient navigation and deterministic output budget tests."""

from __future__ import annotations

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

import dumpit_tool.cold_codec as cold
from dumpit_tool.cold_decoder_text import DECODER_TEXT

ROOT = Path(__file__).resolve().parents[1]


def _stream(archive: bytes) -> io.BytesIO:
    return io.BytesIO(archive)


def _render(result: dict[str, object]) -> bytes:
    return cold._navigation_json_output(result)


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


class ColdTokenNavigationTests(unittest.TestCase):
    def cold_error(self, match: str | None = None):
        if match is not None:
            return self.assertRaisesRegex(cold.ColdArchiveError, match)
        return self.assertRaises(cold.ColdArchiveError)

    def collect_pages(self, invoke, keys: tuple[str, ...], *, budget: int = 8192, limit: int = 1):
        cursor = None
        pages = []
        cursors = set()
        for _position in range(100):
            result = invoke(cursor=cursor, output_bytes=budget, limit=limit)
            raw = _render(result)
            self.assertLessEqual(len(raw), budget)
            output = result["output"]
            self.assertEqual(output["unit"], "UTF8_JSON_BYTES_ALL_LF")
            self.assertEqual(
                output["cursor"] + output["returned"] + output["omitted"],
                output["total_records"],
            )
            self.assertEqual(output["complete"], output["omitted"] == 0)
            if output["omitted"]:
                self.assertGreater(output["returned"], 0)
                self.assertIsNotNone(output["next_cursor"])
            else:
                self.assertIsNone(output["next_cursor"])
            pages.append(result)
            token = output["next_cursor"]
            if token is None:
                break
            self.assertNotIn(token, cursors)
            cursors.add(token)
            cursor = token
        else:
            self.fail("Pagination did not converge")
        full = invoke(cursor=None, output_bytes=None, limit=1000)
        for key in keys:
            self.assertEqual(
                [record for page in pages for record in page[key]],
                full[key],
            )
        return pages, full

    def test_grep_count_exact_totals_refs_and_skipped(self):
        shared = b"alpha alpha\nnone\nalpha\n"
        archive = cold.encode_cold({
            "a.txt": shared,
            "ref.txt": shared,
            "zero.txt": b"nothing\n",
            "binary.bin": b"\x00alpha",
            "legacy.txt": b"caf\xe9 alpha\n",
            "utf16.txt": codecs.BOM_UTF16_LE + "alpha utf16\n".encode("utf-16-le"),
        })
        result = cold.grep_count_cold(_stream(archive), "alpha")
        self.assertEqual(result["total_matches"], 7)
        self.assertEqual(result["files_with_matches"], 3)
        self.assertEqual(result["files_selected"], 6)
        self.assertEqual(result["files_skipped"], 2)
        self.assertEqual(result["skipped_by_status"], {"binary": 1, "unsupported-encoding": 1})
        counts = {item["path"]: item["matches"] for item in result["files"] if "status" not in item}
        self.assertEqual(counts, {"a.txt": 3, "ref.txt": 3, "utf16.txt": 1})
        self.assertNotIn("zero.txt", counts)
        statuses = {item["path"]: item["status"] for item in result["files"] if "status" in item}
        self.assertEqual(statuses, {"binary.bin": "binary", "legacy.txt": "unsupported-encoding"})
        self.assertEqual(set(result["skipped_details"]), {"binary", "unsupported-encoding"})
        for item in result["files"]:
            if "status" in item:
                self.assertEqual(set(item), {"path", "status", "matches"})
        legacy = cold.grep_count_cold(_stream(archive), "alpha", path="legacy.txt", encoding="cp1252")
        self.assertEqual(legacy["total_matches"], 1)
        non_overlapping = cold.grep_count_cold(
            _stream(cold.encode_cold({"a.txt": b"aaa aa\n"})), "aa",
        )
        self.assertEqual(non_overlapping["total_matches"], 2)

    def test_grep_context_merges_intervals_and_preserves_terminators(self):
        data = b"one\r\ntwo\r\nalpha three\r\nalpha four alpha\rfive\nsix\nsix b\nalpha eight\nnine\nten"
        archive = cold.encode_cold({"lines.txt": data, "binary.bin": b"\x00alpha"})
        result = cold.grep_context_cold(_stream(archive), "alpha", before=1, after=1)
        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["files_with_matches"], 1)
        self.assertEqual(result["context_blocks"], 2)
        first, second = result["contexts"]
        self.assertEqual((first["start_line"], first["end_line"]), (2, 5))
        self.assertEqual(first["match_lines"], [3, 4])
        self.assertEqual(first["match_count"], 3)
        self.assertEqual([line["line"] for line in first["lines"]], [2, 3, 4, 5])
        self.assertEqual(
            "".join(line["text"] + line["ending"] for line in first["lines"]),
            "two\r\nalpha three\r\nalpha four alpha\rfive\n",
        )
        self.assertEqual((second["start_line"], second["end_line"]), (7, 9))
        self.assertEqual(second["match_lines"], [8])
        self.assertEqual(result["skipped"][0]["status"], "binary")
        all_lines = [line["line"] for block in result["contexts"] for line in block["lines"]]
        self.assertEqual(len(all_lines), len(set(all_lines)))

    def test_outline_is_multilanguage_lexical_and_not_semantic(self):
        archive = cold.encode_cold({
            "a.py": b"# Title\nalpha\ndef f():\n    if True:\n        return 1\n",
            "a.js": b"function f() {\n  if (ready) {\nalpha\n  }\n}\n// end\n",
            "a.html": b"<html>\n<head>\n</head>\n</html>\n",
            "plain.txt": b"alpha\nbeta\n",
            "binary.bin": b"\x00\x01",
        })
        python = cold.outline_cold(_stream(archive), "a.py")
        self.assertEqual([section["kind"] for section in python["sections"]], ["MD", "COLON"])
        self.assertEqual([(s["start_line"], s["end_line"]) for s in python["sections"]], [(1, 2), (3, 5)])
        javascript = cold.outline_cold(_stream(archive), "a.js")
        self.assertEqual(javascript["sections"][0]["kind"], "BRACE")
        self.assertEqual(javascript["section_count"], 1)
        self.assertEqual(javascript["sections"][0]["end_line"], 6)
        html = cold.outline_cold(_stream(archive), "a.html")
        self.assertEqual([s["kind"] for s in html["sections"]], ["TAG", "TAG"])
        plain = cold.outline_cold(_stream(archive), "plain.txt")
        self.assertEqual(plain["structure_status"], "NO_RECOGNIZED_STRUCTURE")
        self.assertEqual(plain["sections"], [])
        self.assertEqual(plain["line_count"], 2)
        binary = cold.outline_cold(_stream(archive), "binary.bin")
        self.assertEqual(binary["status"], "binary")
        self.assertIsNone(binary["line_count"])
        rendered = json.dumps(python)
        self.assertNotIn("FUNCTION_DEFINITION", rendered)
        self.assertNotIn("CLASS_DEFINITION", rendered)

    def test_changed_uses_metadata_only_and_aggregates_unchanged(self):
        old = cold.encode_cold({
            "same.txt": b"same", "modified.txt": b"old", "removed.txt": b"removed",
        }, method="literal")
        new = cold.encode_cold({
            "same.txt": b"same", "modified.txt": b"new", "added.txt": b"added",
        }, method="literal")
        with mock.patch.object(cold, "_decode_segment", side_effect=AssertionError("payload read")):
            result = cold.changed_cold(_stream(old), _stream(new))
            detailed = cold.changed_cold(_stream(old), _stream(new), include_unchanged=True)
        self.assertEqual((result["added"], result["removed"], result["modified"], result["unchanged"]),
                         (1, 1, 1, 1))
        self.assertEqual(result["unchanged_bytes"], 4)
        self.assertEqual([item["path"] for item in result["files"]],
                         ["added.txt", "modified.txt", "removed.txt"])
        unchanged = [item for item in detailed["files"] if item["status"] == "unchanged"]
        self.assertEqual(len(unchanged), 1)
        self.assertEqual(unchanged[0]["path"], "same.txt")
        self.assertEqual(unchanged[0]["size"], 4)
        self.assertEqual(set(unchanged[0]), {"path", "status", "size", "sha256"})
        self.assertEqual(result["payload_scope"], "NONE")

    def test_batch_allowlist_errors_and_identifiable_results(self):
        archive = cold.encode_cold({"a.txt": b"# Head\nalpha\n", "b.txt": b"alpha alpha\n"})
        operations = [
            {"op": "grep-count", "query": "alpha", "id": "counts"},
            {"op": "outline", "path": "a.txt", "id": "structure"},
            {"op": "grep", "query": "bad\n"},
            {"op": "verify"},
            {"op": "tree", "depth": 1},
        ]
        result = cold.batch_cold(_stream(archive), operations)
        self.assertEqual(result["operation_count"], 5)
        self.assertEqual(result["operation_errors"], 2)
        self.assertEqual([item["status"] for item in result["operations"]],
                         ["ok", "ok", "error", "error", "ok"])
        self.assertEqual(result["operations"][0]["id"], "counts")
        self.assertEqual(result["operations"][1]["id"], "structure")
        self.assertNotIn("verify", result["allowed_operations"])
        for item in result["results"]:
            self.assertEqual(set(item), {"op", "key", "record"})
            self.assertIsInstance(item["op"], int)
        self.assertEqual(result["result_item_model"], "OP_INDEX_KEY_RECORD")
        repeated = cold.batch_cold(_stream(archive), operations)
        self.assertEqual(_render(result), _render(repeated))

    def test_batch_resource_errors_are_deterministic(self):
        archive = cold.encode_cold({"a.txt": b"alpha\n", "b.txt": b"alpha\n"})
        operations = [{"op": "grep-count", "query": "alpha"}] * 2
        result = cold.batch_cold(_stream(archive), operations, max_bytes=1)
        self.assertEqual([item["status"] for item in result["operations"]],
                         ["resource-error", "not-run"])
        self.assertEqual(result["operation_errors"], 2)
        self.assertEqual(result["results"], [])
        self.assertEqual(result["limits"]["bytes_remaining"], 0)
        repeated = cold.batch_cold(_stream(archive), operations, max_bytes=1)
        self.assertEqual(_render(result), _render(repeated))
        exact = cold.batch_cold(_stream(archive), operations * 3, max_bytes=12)
        self.assertEqual([item["status"] for item in exact["operations"]],
                         ["ok", "resource-error", "not-run", "not-run", "not-run", "not-run"])

    def test_actual_output_budget_and_lossless_continuation(self):
        archive = cold.encode_cold({
            "a.txt": b"alpha\n", "b.txt": b"alpha alpha\n",
            "c.txt": b"none\nalpha\n", "d.txt": b"alpha alpha alpha\n",
        })
        full = cold.grep_count_cold(_stream(archive), "alpha", output_bytes=None)
        selected = None
        for budget in range(700, 1801, 25):
            try:
                page = cold.grep_count_cold(_stream(archive), "alpha", output_bytes=budget, limit=100)
            except cold.ColdArchiveError:
                continue
            if 0 < page["output"]["returned"] < len(full["files"]):
                selected = (budget, page)
                break
        self.assertIsNotNone(selected, "no budget caused record-boundary pagination")
        budget, first = selected
        self.assertLessEqual(len(_render(first)), budget)
        self.assertGreater(first["output"]["omitted"], 0)
        pages, _full = self.collect_pages(
            lambda **kwargs: cold.grep_count_cold(_stream(archive), "alpha", **kwargs),
            ("files",), budget=budget, limit=100,
        )
        self.assertGreater(len(pages), 1)
        self.assertTrue(any(page["output"]["omitted"] for page in pages))

    def test_budget_and_continuation_for_all_new_operations(self):
        old = cold.encode_cold({
            "a.txt": b"# One\nalpha\n# Two\nbeta\n",
            "b.txt": b"alpha alpha\nnone\n",
            "c.txt": b"gamma\n",
        })
        new = cold.encode_cold({
            "a.txt": b"# One\nalpha changed\n# Two\nbeta\n",
            "b.txt": b"alpha alpha\nnone\n",
            "d.txt": b"new\n",
        })
        operations = [
            {"op": "grep-count", "query": "alpha"},
            {"op": "outline", "path": "a.txt"},
        ]
        cases = (
            (lambda **kwargs: cold.grep_context_cold(_stream(old), "alpha", before=1, after=1, **kwargs),
             ("contexts", "skipped")),
            (lambda **kwargs: cold.outline_cold(_stream(old), "a.txt", **kwargs), ("sections",)),
            (lambda **kwargs: cold.batch_cold(_stream(old), operations, **kwargs), ("results",)),
            (lambda **kwargs: cold.changed_cold(_stream(old), _stream(new), include_unchanged=True, **kwargs),
             ("files",)),
        )
        for invoke, keys in cases:
            with self.subTest(keys=keys):
                pages, full = self.collect_pages(invoke, keys)
                self.assertEqual(len(pages), max(1, len(full[keys[0]]) if len(keys) == 1 else
                                                 sum(len(full[key]) for key in keys)))

    def test_budget_and_continuation_for_existing_navigation(self):
        archive = cold.encode_cold({
            "src/a.txt": b"zero\nalpha one\ntwo\nalpha three\n",
            "src/b.txt": b"alpha b\n",
            "binary.bin": b"\x00alpha",
        })
        cases = (
            (lambda **kwargs: cold.grep_cold(_stream(archive), "alpha", **kwargs),
             ("matches", "skipped")),
            (lambda **kwargs: cold.extract_lines_cold(_stream(archive), "src/a.txt", 1, 4, **kwargs),
             ("lines",)),
            (lambda **kwargs: cold.tree_cold(_stream(archive), **kwargs), ("entries",)),
        )
        for invoke, keys in cases:
            with self.subTest(keys=keys):
                self.collect_pages(invoke, keys)
        with self.cold_error("absolute content limit"):
            cold.grep_cold(_stream(archive), "alpha", max_output_chars=1)
        with self.cold_error("absolute content limit"):
            cold.extract_lines_cold(_stream(archive), "src/a.txt", 1, 4, max_output_chars=1)

    def test_cursor_is_deterministic_and_bound_to_request(self):
        archive = cold.encode_cold({"a.txt": b"alpha\n", "b.txt": b"alpha\n"})
        other = cold.encode_cold({"a.txt": b"alpha\n", "b.txt": b"alpha\n", "c.txt": b"alpha\n"})
        first = cold.grep_count_cold(_stream(archive), "alpha", limit=1)
        token = first["output"]["next_cursor"]
        self.assertIsNotNone(token)
        repeated = cold.grep_count_cold(_stream(archive), "alpha", limit=1, cursor=token)
        repeated_again = cold.grep_count_cold(_stream(archive), "alpha", limit=1, cursor=token)
        self.assertEqual(_render(repeated), _render(repeated_again))
        with self.cold_error("cursor does not match"):
            cold.grep_count_cold(_stream(archive), "beta", cursor=token)
        with self.cold_error("cursor does not match"):
            cold.grep_count_cold(_stream(other), "alpha", cursor=token)
        same_content_other_manifest = cold.encode_cold(
            {"a.txt": b"alpha\n", "b.txt": b"alpha\n"}, method="literal",
        )
        with self.cold_error("cursor does not match"):
            cold.grep_count_cold(_stream(same_content_other_manifest), "alpha", cursor=token)
        with self.cold_error("cursor"):
            cold.grep_count_cold(_stream(archive), "alpha", cursor="invalid")
        with self.cold_error("cursor requires an output byte budget"):
            cold.grep_count_cold(_stream(archive), "alpha", cursor=token, output_bytes=None)
        request_id = token.split(":")[1]
        with self.cold_error("past the result"):
            cold.grep_count_cold(
                _stream(archive), "alpha", cursor=f"v1:{request_id}:999",
            )

    def test_tiny_budget_and_resource_limits_fail_closed(self):
        archive = cold.encode_cold({"a.txt": b"alpha\n", "b.txt": b"alpha\n"})
        with self.cold_error("Output budget"):
            cold.grep_count_cold(_stream(archive), "alpha", output_bytes=1)
        with self.assertRaises(cold.NavigationResourceError):
            cold.grep_count_cold(_stream(archive), "alpha", max_bytes=1)
        with self.assertRaises(cold.NavigationResourceError):
            cold.grep_context_cold(_stream(archive), "alpha", max_bytes=1)
        with self.cold_error("preceding context"):
            cold.grep_context_cold(_stream(archive), "alpha", before=65)
        with self.cold_error("operation count"):
            cold.batch_cold(_stream(archive), [{"op": "info"}] * 17)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.cold"
            path.write_bytes(archive)
            completed = _run_integrated("grep-count", path, "alpha", "--output-bytes", 1)
            self.assertEqual(completed.returncode, 2)
            self.assertEqual(completed.stdout, b"")
            self.assertIn(b"Output budget", completed.stderr)

    def test_pages_and_page_budget_and_lossless_continuation(self):
        archive = cold.encode_cold({
            f"dir/file-{index:03d}.txt": f"alpha {index}\n".encode("utf-8")
            for index in range(140)
        })
        with _stream(archive) as stream:
            info = cold.info_cold(stream)
        page_count = info["header"]["page_count"]
        self.assertGreater(page_count, 1)
        self.collect_pages(
            lambda **kwargs: cold.pages_cold(_stream(archive), **kwargs),
            ("pages",), budget=8192, limit=1,
        )
        self.collect_pages(
            lambda **kwargs: cold.page_cold(_stream(archive), 0, **kwargs),
            ("records",), budget=65536, limit=1000,
        )

    def test_batch_preflights_single_file_operations_against_remaining_bytes(self):
        archive = cold.encode_cold({"a.txt": b"alpha\n", "b.txt": b"beta\n"})
        cases = (
            [{"op": "outline", "path": "a.txt"}, {"op": "outline", "path": "b.txt"}],
            [{"op": "outline", "path": "a.txt"},
             {"op": "extract-lines", "path": "b.txt", "start": 1, "end": 1}],
        )
        for operations in cases:
            with self.subTest(operation=operations[1]["op"]):
                result = cold.batch_cold(_stream(archive), operations, max_bytes=7)
                self.assertEqual(
                    [item["status"] for item in result["operations"]],
                    ["ok", "resource-error"],
                )
                self.assertEqual(result["limits"]["bytes_remaining"], 0)
                self.assertIn("remaining limit", result["operations"][1]["error"]["detail"])

    def test_integral_verify_and_extract_are_not_budgeted(self):
        archive = cold.encode_cold({"a.bin": b"\x00\x01\x02", "b.txt": b"alpha\n"})
        verified = cold.verify_cold(_stream(archive))
        self.assertEqual(verified["verification_scope"], "FULL")
        self.assertEqual(verified["files_verified"], 2)
        self.assertEqual(cold.extract_cold(_stream(archive), "a.bin"), b"\x00\x01\x02")
        self.assertEqual(cold.FORMAT, "DUMP-COLD/1")
        self.assertEqual(cold.NAVIGATION_VERSION, "0.3.0")

    def test_new_operations_do_not_execute_archive_or_operation_content(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-exist"
            instructions = f"pathlib.Path({str(marker)!r}).write_text('executed')\n".encode()
            archive = cold.encode_cold({"a.txt": b"alpha\n"}, instructions=instructions)
            cold.grep_count_cold(_stream(archive), "alpha")
            cold.grep_context_cold(_stream(archive), "alpha")
            cold.outline_cold(_stream(archive), "a.txt")
            cold.batch_cold(_stream(archive), [
                {"op": "grep-count", "query": "alpha"},
                {"op": "info", "path": str(marker)},
            ])
            cold.changed_cold(_stream(archive), _stream(archive))
            self.assertFalse(marker.exists())

    def test_cli_integrated_and_standalone_are_equivalent(self):
        old = cold.encode_cold({"a.txt": b"# Head\nalpha\n", "b.txt": b"alpha alpha\n"})
        new = cold.encode_cold({"a.txt": b"# Head\nalpha changed\n", "c.txt": b"new\n"})
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            old_path = base / "old.cold"
            new_path = base / "new.cold"
            decoder = base / "DumpIt_COLD_decoder.txt"
            old_path.write_bytes(old)
            new_path.write_bytes(new)
            decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            batch = json.dumps([
                {"op": "grep-count", "query": "alpha"},
                {"op": "outline", "path": "a.txt"},
            ], separators=(",", ":"))
            commands = (
                ("pages", old_path, "--limit", 1, "--output-bytes", 8192),
                ("page", old_path, 0, "--limit", 1, "--output-bytes", 8192),
                ("grep-count", old_path, "alpha", "--limit", 1, "--output-bytes", 4096),
                ("grep-context", old_path, "alpha", "--before", 1, "--after", 1),
                ("outline", old_path, "a.txt"),
                ("batch", old_path, batch),
                ("changed", old_path, new_path, "--include-unchanged"),
                ("verify", old_path),
            )
            for command in commands:
                with self.subTest(command=command[0]):
                    integrated = _run_integrated(*command)
                    standalone = _run_standalone(decoder, *command)
                    self.assertEqual(integrated.returncode, 0, integrated.stderr)
                    self.assertEqual(standalone.returncode, 0, standalone.stderr)
                    self.assertEqual(integrated.stdout, standalone.stdout)
                    self.assertEqual(integrated.stderr, standalone.stderr)
            first = _run_integrated(*commands[2])
            token = json.loads(first.stdout)["output"]["next_cursor"]
            self.assertIsNotNone(token)
            continued = ("grep-count", old_path, "alpha", "--limit", 1,
                         "--output-bytes", 4096, "--cursor", token)
            integrated = _run_integrated(*continued)
            standalone = _run_standalone(decoder, *continued)
            self.assertEqual(integrated.returncode, 0, integrated.stderr)
            self.assertEqual(integrated.stdout, standalone.stdout)

    def test_standalone_usage_contains_all_new_operations(self):
        usage = DECODER_TEXT.split("import base64", 1)[0]
        for command in ("grep-count", "grep-context", "outline", "batch", "changed",
                        "structure", "symbols", "symbol", "dependencies", "references",
                        "impact", "graph", "--output-bytes", "--cursor"):
            self.assertIn(command, usage)


if __name__ == "__main__":
    unittest.main()
