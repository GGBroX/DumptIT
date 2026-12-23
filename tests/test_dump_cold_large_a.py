"""Local technical checks for LARGE-A: COLD/2 L3 streaming container and decoder."""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dumpit_tool import cold_codec as legacy
from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool.cold_decoder_text import DECODER_TEXT


class TestColdLargeA(unittest.TestCase):
    def test_root_directory_and_multipage_source_catalog(self):
        files = {f"src/{i:05d}.txt": (str(i) + "\n").encode() for i in range(160)}
        destination = io.BytesIO()
        report = v2.write_cold2(files, destination, method="literal")
        self.assertEqual(report["files"], 160)
        reader = v2.Reader(destination)
        self.assertEqual([path for path, _ in reader.files()], sorted(files))
        self.assertEqual(reader.verify()["files"], 160)
        for path in ("src/00000.txt", "src/00031.txt", "src/00159.txt"):
            self.assertEqual(b"".join(reader.iter_file(path)), files[path])
        pages = list(v2._list_pages(reader))
        self.assertGreater(len(pages), 1)

    def test_no_file_or_segment_count_limit_with_selective_extraction(self):
        with mock.patch.object(v2, "CHUNK_BYTES", 64):
            original = bytes(range(256)) * 49
            stream = io.BytesIO()
            report = v2.write_cold2({"large.bin": original, "zero": b""}, stream)
            self.assertGreater(report["segments"], 128)
            reader = v2.Reader(stream)
            self.assertEqual(reader.verify()["files"], 2)
            self.assertEqual(b"".join(reader.iter_range("large.bin", 39, 700)), original[39:739])
            self.assertEqual(b"".join(reader.iter_file("zero")), b"")

    def test_corruption_detected(self):
        stream = io.BytesIO()
        v2.write_cold2({"x": b"alpha" * 50}, stream, method="literal")
        r = v2.Reader(stream)
        segment = next(r._segments(r.file("x")))
        raw = bytearray(stream.getvalue())
        raw[segment["offset"]] ^= 0x01
        with self.assertRaises(v2.Cold2Error):
            v2.Reader(io.BytesIO(raw)).verify()
        root_tampered = bytearray(stream.getvalue())
        root_tampered[r.root_offset] ^= 0x01
        with self.assertRaises(v2.Cold2Error):
            v2.Reader(io.BytesIO(root_tampered))
        footer_tampered = bytearray(stream.getvalue())
        footer_tampered[-1] ^= 0x01
        with self.assertRaises(v2.Cold2Error):
            v2.Reader(io.BytesIO(footer_tampered))

    def test_v1_api_and_v2_api_coexist(self):
        old = io.BytesIO(legacy.encode_cold({"x.txt": b"legacy"}))
        self.assertEqual(legacy.extract_cold(old, "x.txt"), b"legacy")
        new = io.BytesIO()
        v2.write_cold2({"x.txt": b"streaming"}, new)
        self.assertEqual(legacy.extract_cold(new, "x.txt"), b"streaming")
        self.assertEqual(legacy.info_cold(new)["format"], "DUMP-COLD/2")
        self.assertEqual(legacy.verify_cold(new)["files"], 1)

    def test_unicode_identity_collision_fail_closed(self):
        files = {"a.txt": b"a", "A.TXT": b"b"}
        with self.assertRaises(legacy.ColdArchiveError):
            v2.write_cold2(files, io.BytesIO())

    def test_70_mib_source_as_path_and_byte_exact_reconstruction(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "large.txt"
            digest = hashlib.sha256()
            with source.open("wb") as handle:
                for i in range(70):
                    block = (str(i % 10).encode() * (1024 * 1024))
                    handle.write(block)
                    digest.update(block)
            archive = Path(folder) / "large.cold"
            with archive.open("wb") as output:
                report = v2.write_cold2({"large.txt": source}, output)
            self.assertEqual(report["source_bytes"], 70 * 1024 * 1024)
            with archive.open("rb") as handle:
                reader = v2.Reader(handle)
                self.assertEqual(reader.file("large.txt")["sha256"], digest.hexdigest())
                self.assertEqual(reader.verify()["source_bytes"], 70 * 1024 * 1024)
                self.assertEqual(b"".join(reader.iter_range("large.txt", 8 * 1024 * 1024 - 10, 20)),
                                 b"7" * 10 + b"8" * 10)

    def test_gui_export_l3_routes_to_streaming_and_v2(self):
        import exporter_gui as gui
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "project"
            root.mkdir()
            (root / "a.txt").write_bytes(b"first\nsecond\n")
            target = Path(folder) / "export_L3.txt.cold"
            count, skipped = gui.export_to_file(
                root, target, exclude_dirs=set(), patterns=["*.txt"], skip_binary=False,
                header_full_path=False, export_format="llm", compression="cold", cold_level="L3",
            )
            self.assertEqual((count, skipped), (1, 0))
            with target.open("rb") as handle:
                self.assertEqual(handle.read(len(v2.MAGIC)), v2.MAGIC)
                handle.seek(0)
                self.assertEqual(legacy.extract_cold(handle, "a.txt"), b"first\nsecond\n")
            self.assertEqual(gui._read_cold_files(target)["a.txt"], b"first\nsecond\n")

    def test_cli_selective_and_extraction_to_file(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            decoder = root / "decoder.txt"
            decoder.write_text(DECODER_TEXT, encoding="utf-8")
            archive = root / "sample.cold"
            with archive.open("wb") as handle:
                v2.write_cold2({"src/a.txt": b"alpha\nbeta\nalpha\n"}, handle)
            checks = [
                ("pages", ["--limit", "1"]),
                ("tree", ["--limit", "1"]),
                ("grep", ["alpha"]),
                ("extract-range", ["src/a.txt", "2", "5"]),
            ]
            for operation, extra in checks:
                result = subprocess.run([sys.executable, str(decoder), operation, str(archive), *extra],
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, (operation, result.stderr.decode()))
            target = root / "out.txt"
            result = subprocess.run([sys.executable, str(decoder), "extract-to", str(archive),
                                     "src/a.txt", str(target)], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(target.read_bytes(), b"alpha\nbeta\nalpha\n")

    def test_decoder_is_standalone_and_reads_both_formats(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            decoder = root / "decoder.txt"
            decoder.write_text(DECODER_TEXT, encoding="utf-8")
            old = root / "old.cold"
            old.write_bytes(legacy.encode_cold({"f.txt": b"old"}))
            new = root / "new.cold"
            with new.open("wb") as stream:
                v2.write_cold2({"f.txt": b"new"}, stream)
            for source, expected in ((old, b"old"), (new, b"new")):
                result = subprocess.run([sys.executable, str(decoder), "extract", str(source), "f.txt"],
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(result.stdout, expected)
            result = subprocess.run([sys.executable, str(decoder), "verify", str(new)],
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode())


if __name__ == "__main__":
    unittest.main()
