"""Focused TWO profile tests: budget, exactness, navigation, GUI and decoder."""
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
import zipfile

import exporter_gui as gui
from dumpit_tool.cold_one import ArchiveError, Reader, matches, pack_sources


class ColdTwoIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        rng = random.Random(20261224)
        self.payloads = {
            f"data/random_{idx:03d}.bin": rng.randbytes(4096)
            for idx in range(18)
        }
        self.payloads.update({
            "code/main.py": b"Alpha foo_bar\nABC def\nitem 42\nabc and FOX\n",
            "code/long.py": b"X" * 140 + b"Needle" + b"x" * (65536 - 150) + b"MyQuery" + b"\n",
            "text/manual.md": "## Heading\nArticolo 12\nResponsabilit\u00e0\n\u0130stanbul\n".encode(),
            "text/lines.txt": b"".join(f"Line {n:04d} document text\n".encode() for n in range(1, 520)),
        })
        self.one = self.root / "one.cold"
        self.two = self.root / "two.cold"
        with self.one.open("w+b") as dest:
            self.one_report = pack_sources(self.payloads, dest)
        with self.two.open("w+b") as dest:
            self.two_report = pack_sources(self.payloads, dest, profile="TWO")

    def tearDown(self):
        self.temp.cleanup()

    def test_budget_indexed_roundtrip_and_determinism(self):
        self.assertLessEqual(self.two.stat().st_size, 2 * self.one.stat().st_size)
        self.assertTrue(self.two_report["terms_indexed"])
        self.assertTrue(self.two_report["bloom_indexed"])
        self.assertTrue(self.two_report["anchors_indexed"])
        mirror = self.root / "mirror.cold"
        with mirror.open("w+b") as dest:
            pack_sources(self.payloads, dest, profile="TWO")
        self.assertEqual(self.two.read_bytes(), mirror.read_bytes())
        with Reader(self.two) as reader:
            self.assertTrue(reader.verify_all()["verified"])
            for path, data in self.payloads.items():
                self.assertEqual(b"".join(reader.iter_file(path)), data)
                self.assertEqual(reader.files[path]["sha256"], hashlib.sha256(data).hexdigest())
            self.assertIn("code/main.py", reader.index_candidates(b"foo_bar"))
            self.assertIn("code/long.py", reader.index_candidates(b"needle"))

    def test_literal_search_identical_to_one(self):
        queries = ("ABC", "foo_bar", "item", "Needle", "MyQuery", "nomatchtrigram",
                   "abc and", "..", "42", "\u0130stanbul", "Articolo", "lin", "", "x" * 140)
        with Reader(self.one) as one, Reader(self.two) as two:
            for query in queries:
                if not query:
                    continue
                with self.subTest(query=query):
                    result_one = matches(one, query, limit=500)
                    result_two = matches(two, query, limit=500)
                    self.assertEqual(result_two, result_one)
            self.assertIsNone(two.index_candidates(b"ab"))
            self.assertIsNone(two.index_candidates(b"foo bar"))
            self.assertIsNone(two.index_candidates("\u0130".encode()))

    def test_line_anchors_and_fallback_for_long_tokens(self):
        with Reader(self.two) as reader:
            full = list(reader.iter_lines("text/lines.txt"))
            selected = list(reader.iter_lines("text/lines.txt", start_line=257))
            self.assertEqual(selected, [row for row in full if row[0] >= 257])
            self.assertEqual(selected[0][0], 257)
            self.assertEqual(reader.index_candidates(b"needle") & {"code/long.py"},
                             {"code/long.py"})
            self.assertIn(self.two_report["fallback_files"], (0, 1))
            self.assertEqual(self.two_report["fallback_files"], 1)

    def test_micro_corpus_falls_back_without_oversize(self):
        tiny = self.root / "tiny.cold"
        with tiny.open("w+b") as output:
            report = pack_sources({"a": b""}, output, profile="TWO")
        self.assertLessEqual(tiny.stat().st_size, 2 * report["one_bytes"])
        with Reader(tiny) as reader:
            self.assertEqual(b"".join(reader.iter_file("a")), b"")
            self.assertEqual(matches(reader, "xyz")["hits"], [])

    def test_gui_timestamps_export_and_readback(self):
        self.assertEqual(gui.normalize_cold_level("TWO — Compact archive, indexed lexical navigation"), "TWO")
        resolved = gui.resolve_export_output_path(
            self.root, str(self.root / "project.txt"), True,
            export_format="llm", compression="cold", cold_level="TWO")
        self.assertTrue(resolved.name.endswith("_TWO.txt.cold"))
        self.assertTrue(gui.timestamped_output_regex(resolved).match(resolved.name))
        source = self.root / "source"
        source.mkdir()
        (source / "first.py").write_bytes(b"first_source alpha beta\n")
        for i in range(12):
            (source / f"p_{i}.py").write_bytes(f"def value_{i}():\n    return '{i}'\n".encode())
        output = self.root / "gui_TWO.cold"
        count, _ = gui.export_to_file(
            root=source, out_path=output, exclude_dirs=set(), patterns=["*.py"],
            skip_binary=False, header_full_path=False, compression="cold", cold_level="TWO")
        self.assertEqual(count, 13)
        self.assertFalse(gui.cold_decoder_sidecar_path(output).exists())
        with Reader(output) as reader:
            self.assertEqual(b"".join(reader.iter_file("first.py")), b"first_source alpha beta\n")
        self.assertEqual(gui._read_cold_files(output)["first.py"], b"first_source alpha beta\n")
        decoder = self.root / "decoder.py"
        gui.export_cold_decoder_bundle(decoder, cold_level="TWO")
        self.assertIn("COLD-TWO-INDEX/0", decoder.read_text(encoding="utf8"))
        result = subprocess.run([sys.executable, str(decoder), "info", str(self.two)],
                                capture_output=True, check=True, text=True)
        self.assertEqual(json.loads(result.stdout)["profile"], "TWO")

    def test_corrupted_index_detected(self):
        corrupted = self.root / "corrupt.cold"
        with zipfile.ZipFile(self.two) as source, zipfile.ZipFile(corrupted, "w") as dest:
            for item in source.infolist():
                data = source.read(item.filename)
                if item.filename == "index/bloom.z":
                    data = data[:-1] + bytes([data[-1] ^ 1])
                dest.writestr(item, data)
        with Reader(corrupted) as reader:
            with self.assertRaises((ArchiveError, ValueError)):
                matches(reader, "foo_bar")

    def test_decoder_export_without_python_source_files(self):
        # Frozen PyInstaller executables contain bytecode, not cold_one.py.
        from unittest.mock import patch
        from dumpit_tool import cold_one
        from dumpit_tool.cold_one_decoder_text import DECODER_SOURCE_SHA256
        for profile in ("ONE", "TWO"):
            with self.subTest(profile=profile):
                output = self.root / f"decoder_{profile}.txt"
                with patch.object(cold_one, "__file__", r"C:\missing\_MEI\dumpit_tool\cold_one.py"):
                    gui.export_cold_decoder_bundle(output, cold_level=profile)
                data = output.read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), DECODER_SOURCE_SHA256)
                info = subprocess.run([sys.executable, str(output), "info", str(self.two)],
                                      capture_output=True, check=True, text=True)
                self.assertEqual(json.loads(info.stdout)["profile"], "TWO")
        # Ensure embedded decoder and current standalone implementation stay in sync.
        self.assertEqual(hashlib.sha256(Path(cold_one.__file__).read_bytes()).hexdigest(),
                         DECODER_SOURCE_SHA256)

    def test_original_one_readable_by_updated_decoder(self):
        decoder = self.root / "decoder.py"
        gui.export_cold_decoder_bundle(decoder, cold_level="TWO")
        result = subprocess.run([sys.executable, str(decoder), "info", str(self.one)],
                                capture_output=True, check=True, text=True)
        self.assertEqual(json.loads(result.stdout)["profile"], "ONE")


if __name__ == "__main__":
    unittest.main()
