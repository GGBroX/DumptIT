"""Local technical checks for LARGE-B: paginated COLD/2 L4 structure."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool import cold_structure as legacy_structure
from dumpit_tool import cold_structure_v2 as structure
from dumpit_tool.cold_decoder_text import DECODER_TEXT


def write_l4(files, *, method="literal"):
    with structure.build_structure_spool(files) as spool:
        output = io.BytesIO()
        v2.write_cold2(files, output, method=method, level="L4", structure=spool)
    return output


def first_leaf(reader, ref, kind):
    while True:
        page = reader._page(ref, kind)
        if page["type"] == "leaf":
            return ref
        ref = page["children"][0]


class TestColdLargeB(unittest.TestCase):
    def test_paginated_l4_and_lazy_symbol_queries(self):
        files = {
            f"pkg/f{file_index:03d}.py": "".join(
                f"def function_{file_index}_{index}():\n    return {index}\n"
                for index in range(5)
            ).encode()
            for file_index in range(40)
        }
        with mock.patch.object(v2, "PAGE_FANOUT", 4), mock.patch.object(v2, "MAX_PAGE_BYTES", 4096):
            archive = write_l4(files)
            reader = v2.Reader(archive)
            descriptor = reader.root["structure_index"]
            self.assertEqual(descriptor["schema"], "DUMP-COLD-L4-STRUCTURE/2")
            self.assertEqual(
                reader._page(descriptor["symbol_index"], structure.SYMBOLS_KIND)["type"],
                "branch",
            )
            first = v2.structure_cold2(archive, "pkg/f000.py", limit=2)
            second = v2.structure_cold2(archive, "pkg/f000.py", offset=2, limit=2)
            self.assertEqual(first["total"], 6)
            self.assertEqual(first["next_offset"], 2)
            self.assertEqual(second["next_offset"], 4)
            self.assertEqual(
                [item["ordinal"] for item in first["elements"] + second["elements"]],
                [0, 1, 2, 3],
            )
            page = v2.symbols_cold2(archive, "function_", limit=3)
            self.assertEqual(page["returned"], 3)
            self.assertEqual(page["next_offset"], 3)
            self.assertIsNone(page["total"])
            with mock.patch.object(reader, "_chunk", side_effect=AssertionError("payload read")):
                self.assertEqual(structure.structure_file(reader, "pkg/f000.py")["symbol_count"], 6)
                self.assertEqual(len(list(structure.iter_symbols(reader, path="pkg/f000.py"))), 6)
            self.assertEqual(reader.verify()["structure"]["association"], "VERIFIED_AGAINST_SOURCES")

    def test_large_binary_source_preserved_with_real_coverage_cause(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "large.py"
            digest = hashlib.sha256()
            with source.open("wb") as handle:
                block = b"\x00" * (1024 * 1024)
                for _ in range(65):
                    handle.write(block)
                    digest.update(block)
            archive = write_l4({"large.py": source}, method="zlib")
            reader = v2.Reader(archive)
            coverage = structure.structure_file(reader, "large.py")
            self.assertEqual(coverage["index_status"], "not_indexed")
            self.assertEqual(coverage["warnings"], ["binary_control_characters"])
            self.assertNotIn("parser_source_bytes_exceeded", coverage["warnings"])
            self.assertNotIn("file_too_large", coverage["warnings"])
            self.assertEqual(reader.file("large.py")["sha256"], digest.hexdigest())
            self.assertEqual(
                b"".join(reader.iter_range("large.py", 64 * 1024 * 1024 - 8, 16)),
                b"\x00" * 16,
            )

    def test_valid_python_source_over_64_mib_is_fully_indexed(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "large-valid.py"
            with source.open("wb") as handle:
                handle.write(b"def first():\n    return 1\n")
                for _ in range(16384):
                    handle.write(b"#" + b"x" * 4094 + b"\n")
                middle_line = 16387
                handle.write(b"def middle():\n    return 2\n")
                for _ in range(1024):
                    handle.write(b"#" + b"y" * 4094 + b"\n")
                last_line = 17413
                handle.write(b"def last():\n    return 3\n")
            self.assertGreater(source.stat().st_size, 64 * 1024 * 1024)
            archive = write_l4({"large-valid.py": source}, method="zlib")
            reader = v2.Reader(archive)
            coverage = structure.structure_file(reader, "large-valid.py")
            self.assertEqual(coverage["index_status"], "indexed")
            self.assertEqual(coverage["warnings"], [])
            functions = [
                item for item in structure.iter_symbols(reader, path="large-valid.py")
                if item["kind"] == "function"
            ]
            self.assertEqual([item["name"] for item in functions], ["first", "middle", "last"])
            self.assertEqual(
                [item["line_start"] for item in functions], [1, middle_line, last_line],
            )
            with source.open("rb") as handle:
                for item in functions:
                    length = item["byte_end"] - item["byte_start"]
                    extracted = b"".join(reader.iter_range(
                        item["path"], item["byte_start"], length,
                    ))
                    handle.seek(item["byte_start"])
                    self.assertEqual(extracted, handle.read(length))
                    self.assertTrue(extracted.startswith(b"def " + item["name"].encode() + b"():"))
            self.assertEqual(reader.verify()["structure"]["association"], "VERIFIED_AGAINST_SOURCES")

    def test_identity_and_locators_independent_of_physical_chunks(self):
        data = b"class A:\r\n    def f(self):\r\n        return 'x'\r\n"
        with mock.patch.object(v2, "CHUNK_BYTES", 8):
            small_chunks = write_l4({"pkg/a.py": data})
        with mock.patch.object(v2, "CHUNK_BYTES", 1024):
            large_chunks = write_l4({"pkg/a.py": data})
        left = v2.Reader(small_chunks)
        right = v2.Reader(large_chunks)
        fields = ("id", "ordinal", "line_start", "line_end", "byte_start", "byte_end", "depth")
        left_symbols = [{key: item[key] for key in fields} for item in structure.iter_symbols(left)]
        right_symbols = [{key: item[key] for key in fields} for item in structure.iter_symbols(right)]
        self.assertEqual(left_symbols, right_symbols)
        method = next(item for item in structure.iter_symbols(left) if item["name"] == "f")
        extracted = b"".join(left.iter_range(
            method["path"], method["byte_start"], method["byte_end"] - method["byte_start"],
        ))
        self.assertEqual(extracted, b"    def f(self):\r\n        return 'x'\r\n")
        native = v2.symbol_cold2(small_chunks, "f", include_code=True)
        self.assertTrue(native["matches"][0]["position_verified"])
        self.assertEqual(native["matches"][0]["index_association"], "VERIFIED_AGAINST_SOURCE_PAYLOAD_RANGE")
        self.assertEqual([item["ending"] for item in native["code"]], ["\r\n", "\r\n"])
        with self.assertRaises(v2.Cold2Error):
            v2.symbol_cold2(small_chunks, "f", max_bytes=1)

    def test_source_mutation_between_index_and_write_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "a.py"
            source.write_bytes(b"def first():\n    return 1\n")
            with structure.build_structure_spool({"a.py": source}) as spool:
                source.write_bytes(b"def changed():\n    return 2\n")
                with self.assertRaisesRegex(ValueError, "changed between indexing and writing"):
                    v2.write_cold2(
                        {"a.py": source}, io.BytesIO(), level="L4", structure=spool,
                    )

    def test_symbol_count_over_20000_is_complete_in_python_and_javascript(self):
        count = 20000
        cases = {
            "many.py": "".join(
                f"def f{index}():\n    return {index}\n" for index in range(count)
            ).encode(),
            "many.js": "".join(
                f"function f{index}(x) {{\n  return x + {index};\n}}\n"
                for index in range(count)
            ).encode(),
        }
        for path, data in cases.items():
            with self.subTest(path=path):
                archive = write_l4({path: data})
                reader = v2.Reader(archive)
                coverage = structure.structure_file(reader, path)
                self.assertEqual(coverage["symbol_count"], count + 1)
                self.assertNotIn("symbol_limit_exceeded", coverage["warnings"])
                symbols = list(structure.iter_symbols(reader, path=path))
                self.assertEqual(len(symbols), count + 1)
                self.assertEqual(symbols[0]["kind"], "module")
                self.assertEqual(symbols[1]["name"], "f0")
                self.assertEqual(symbols[-1]["name"], f"f{count - 1}")
                self.assertEqual(b"".join(reader.iter_file(path)), data)

    def test_brace_lookahead_advances_and_terminates(self):
        data = b"void f()\n\n{\n  g();\n}\n"
        archive = write_l4({"range.c": data})
        reader = v2.Reader(archive)
        function = next(
            item for item in structure.iter_symbols(reader, path="range.c")
            if item["name"] == "f"
        )
        self.assertEqual((function["line_start"], function["line_end"]), (1, 5))
        self.assertEqual((function["byte_start"], function["byte_end"]), (0, len(data)))
        program = """import json
from dumpit_tool import cold_structure_v2 as structure
with structure.build_structure_spool({'hang.c': b'int foo()\\nbar'}) as spool:
    raw = spool._connection.execute(
        \"SELECT record FROM coverage WHERE path = 'hang.c'\"
    ).fetchone()[0]
    print(json.dumps(json.loads(raw)))
"""
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        try:
            completed = subprocess.run(
                [sys.executable, "-c", program], capture_output=True,
                timeout=10, env=environment,
            )
        except subprocess.TimeoutExpired:
            self.fail("Brace lookahead did not terminate at EOF")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        coverage = json.loads(completed.stdout)
        self.assertEqual(coverage["symbol_count"], 2)
        self.assertEqual(coverage["index_status"], "partial")

    def test_large_python_class_preserves_legacy_identity_and_ordinals(self):
        count = 2000
        data = ("class Large:\n" + "".join(
            f"    def method_{index}(self):\n        return {index}\n"
            for index in range(count)
        )).encode()
        archive = write_l4({"large.py": data})
        reader = v2.Reader(archive)
        actual = list(structure.iter_symbols(reader, path="large.py"))
        expected = json.loads(legacy_structure.build_structure_index(
            {"large.py": data},
        ))["files"][0]["symbols"]
        streaming_fields = {"ordinal", "depth", "byte_start", "byte_end"}
        projected = [
            {key: value for key, value in item.items() if key not in streaming_fields}
            for item in actual
        ]
        self.assertEqual(projected, expected)
        self.assertEqual(len(actual), count + 2)
        self.assertEqual([item["ordinal"] for item in actual], list(range(count + 2)))
        self.assertEqual(len({item["id"] for item in actual}), count + 2)
        class_id = actual[1]["id"]
        self.assertTrue(all(item["container_id"] == class_id for item in actual[2:]))
        self.assertEqual(actual[2]["qualified_name"], "large.py.Large.method_0")
        self.assertEqual(actual[-1]["qualified_name"], f"large.py.Large.method_{count - 1}")
        for item in (actual[2], actual[-1]):
            length = item["byte_end"] - item["byte_start"]
            extracted = b"".join(reader.iter_range("large.py", item["byte_start"], length))
            self.assertEqual(extracted, data[item["byte_start"]:item["byte_end"]])

    def test_lines_over_4096_characters_are_analyzed_in_brace_languages(self):
        cases = {
            "long.js": (b"function javascriptLong() {\n  return 1;\n}\n", "javascriptLong"),
            "long.ts": (b"function typescriptLong(): number {\n  return 1;\n}\n", "typescriptLong"),
            "long.java": (b"class JavaLong {\n  int value;\n}\n", "JavaLong"),
            "long.cs": (b"class CSharpLong {\n  int value;\n}\n", "CSharpLong"),
            "long.c": (b"int cLong(void) {\n  return 1;\n}\n", "cLong"),
            "long.cpp": (b"int cppLong() {\n  return 1;\n}\n", "cppLong"),
            "long.go": (b"func goLong() {\n}\n", "goLong"),
            "long.rs": (b"fn rustLong() {\n}\n", "rustLong"),
        }
        for path, (body, expected) in cases.items():
            with self.subTest(path=path):
                data = b" " * 5000 + body
                archive = write_l4({path: data})
                reader = v2.Reader(archive)
                coverage = structure.structure_file(reader, path)
                self.assertNotIn("long_lines_skipped", coverage["warnings"])
                matches = [
                    item for item in structure.iter_symbols(reader, path=path)
                    if item["name"] == expected
                ]
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["line_start"], 1)
                self.assertEqual(matches[0]["line_end"], len(data.splitlines()))
                self.assertEqual(matches[0]["byte_start"], 0)
                self.assertEqual(matches[0]["byte_end"], len(data))

    def test_python_block_streaming_preserves_future_flags_and_raw_locators(self):
        data = (
            b"\xef\xbb\xbffrom __future__ import annotations\r\n"
            b"from __future__ import barry_as_FLUFL\r\n"
            b"@decorator\r\n@other\r\nclass Example:\r\n"
            b"    def method(self):\r\n        return 1 <> 2\r\n"
            b"import os, os\r\n"
        )
        archive = write_l4({"edge.py": data})
        reader = v2.Reader(archive)
        coverage = structure.structure_file(reader, "edge.py")
        self.assertEqual(coverage["index_status"], "indexed")
        self.assertEqual(coverage["warnings"], [])
        symbols = list(structure.iter_symbols(reader, path="edge.py"))
        self.assertIn("Example", [item["name"] for item in symbols])
        self.assertIn("method", [item["name"] for item in symbols])
        imports = [item for item in symbols if item["name"] == "os"]
        self.assertEqual([item["declaration_ordinal"] for item in imports], [1, 2])
        self.assertEqual(len({item["id"] for item in imports}), 2)
        for item in symbols:
            length = item["byte_end"] - item["byte_start"]
            extracted = b"".join(reader.iter_range("edge.py", item["byte_start"], length))
            self.assertEqual(extracted, data[item["byte_start"]:item["byte_end"]])
        self.assertEqual(reader.file("edge.py")["sha256"], hashlib.sha256(data).hexdigest())

    def test_python_syntax_error_is_partial_and_emits_no_partial_symbols(self):
        data = b"def valid():\n    return 1\n\ndef broken(:\n    pass\n"
        archive = write_l4({"broken.py": data})
        reader = v2.Reader(archive)
        coverage = structure.structure_file(reader, "broken.py")
        self.assertEqual(coverage["index_status"], "partial")
        self.assertEqual(coverage["warnings"], ["python_parse_failed"])
        self.assertEqual(coverage["symbol_count"], 0)
        self.assertEqual(list(structure.iter_symbols(reader, path="broken.py")), [])
        self.assertEqual(b"".join(reader.iter_file("broken.py")), data)

    def test_misplaced_future_import_is_an_explicit_syntax_error(self):
        data = b"VALUE = 1\nfrom __future__ import annotations\n"
        archive = write_l4({"future.py": data})
        reader = v2.Reader(archive)
        coverage = structure.structure_file(reader, "future.py")
        self.assertEqual(coverage["index_status"], "partial")
        self.assertEqual(coverage["warnings"], ["python_parse_failed"])
        self.assertEqual(coverage["symbol_count"], 0)
        self.assertEqual(list(structure.iter_symbols(reader, path="future.py")), [])
        self.assertEqual(b"".join(reader.iter_file("future.py")), data)

    def test_metadata_corruption_detected(self):
        archive = write_l4({"a.py": b"def f():\n    return 1\n"})
        reader = v2.Reader(archive)
        descriptor = reader.root["structure_index"]
        ref = first_leaf(reader, descriptor["symbol_index"], structure.SYMBOLS_KIND)
        raw = bytearray(archive.getvalue())
        raw[ref["offset"]] ^= 1
        with self.assertRaises(v2.Cold2Error):
            v2.Reader(io.BytesIO(raw)).verify()

    def test_gui_and_standalone_l4_commands(self):
        import exporter_gui as gui

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "project"
            root.mkdir()
            (root / "a.py").write_bytes(b"class A:\n    def f(self):\n        return 1\n")
            (root / "b.txt").write_bytes(b"plain\n")
            archive = Path(folder) / "export.cold"
            count, skipped = gui.export_to_file(
                root, archive, exclude_dirs=set(), patterns=["*.py", "*.txt"], skip_binary=False,
                header_full_path=False, export_format="llm", compression="cold", cold_level="L4",
            )
            self.assertEqual((count, skipped), (2, 0))
            with archive.open("rb") as handle:
                self.assertEqual(handle.read(len(v2.MAGIC)), v2.MAGIC)
                handle.seek(0)
                self.assertEqual(v2.Reader(handle).root["level"], "L4")
            decoder = Path(folder) / "decoder.txt"
            decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            commands = (
                ("structure", "a.py", "--limit", 2),
                ("symbols", "f", "--kind", "method", "--limit", 2),
                ("symbol", "a.py.A.f", "--code"),
                ("verify",),
            )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
            for command in commands:
                with self.subTest(command=command[0]):
                    standalone = subprocess.run(
                        [sys.executable, str(decoder), command[0], str(archive), *(str(item) for item in command[1:])],
                        capture_output=True, timeout=30,
                    )
                    integrated = subprocess.run(
                        [sys.executable, "-m", "dumpit_tool.cold_codec", command[0], str(archive), *(str(item) for item in command[1:])],
                        capture_output=True, timeout=30, env=environment,
                    )
                    self.assertEqual(standalone.returncode, 0, standalone.stderr)
                    self.assertEqual(integrated.returncode, 0, integrated.stderr)
                    self.assertEqual(standalone.stdout, integrated.stdout)
                    self.assertEqual(standalone.stderr, integrated.stderr)
                    report = json.loads(standalone.stdout)
                    if command[0] == "verify":
                        self.assertEqual(report["structure"]["schema"], structure.SCHEMA)
                    if command[0] == "symbol":
                        self.assertIn("def f", report["code"][0]["text"])


if __name__ == "__main__":
    unittest.main()
