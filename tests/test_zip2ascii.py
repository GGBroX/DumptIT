"""Zip2Ascii conversion, safety and asynchronous runtime tests."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import types
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    import tkinter as _tkinter
except ImportError:
    # Logic tests only: never instantiate widgets with this import-time stub.
    _tkinter = types.ModuleType("tkinter")
    _tkinter.Tk = object
    for _name in ("ttk", "filedialog", "messagebox", "simpledialog"):
        _module = types.ModuleType(f"tkinter.{_name}")
        setattr(_tkinter, _name, _module)
        sys.modules[f"tkinter.{_name}"] = _module
    sys.modules["tkinter"] = _tkinter

import exporter_gui as gui
from dumpit_tool import export_runtime as xrt
from dumpit_tool.cold_ascii import is_ascii_cold


class Zip2AsciiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_zip(self, name: str, files: dict[str, bytes]) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for member, data in files.items():
                archive.writestr(member, data)
        return path

    def assert_preserved(self, output: Path) -> None:
        self.assertEqual(output.read_bytes(), b"previous output")
        self.assertEqual(list(self.root.glob("*.tmp")), [])
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def test_zip_roundtrip_ascii_and_embedded_decoder(self) -> None:
        files = {
            "folder/a.py": b"def f():\r\n    return 1\r\n",
            "binary.bin": b"\x00\xff\xfe\x80",
            "empty.txt": b"",
            "dir/\u00e8 file.txt": "Unicode NFC\n".encode("utf-8"),
        }
        source = self.write_zip("source.zip", files)
        output = self.root / "result.cold.txt"
        self.assertEqual(gui.convert_archive_to_ascii(source, output), (4, 0))
        self.assertTrue(is_ascii_cold(output))
        self.assertTrue(output.read_bytes().isascii())
        self.assertEqual(gui._read_cold_files(output), files)
        run = subprocess.run(
            [sys.executable, str(output), "verify"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(json.loads(run.stdout)["verified"])

    def test_tar_variants_roundtrip(self) -> None:
        files = {"dir/a.txt": b"alpha\n", "b.bin": b"\x00\xff"}
        for suffix, mode in (("tar", "w"), ("tar.gz", "w:gz"),
                             ("tar.bz2", "w:bz2"), ("tar.xz", "w:xz")):
            with self.subTest(mode=mode):
                source = self.root / f"source-{suffix}.{suffix}"
                with tarfile.open(source, mode) as archive:
                    directory = tarfile.TarInfo("dir")
                    directory.type = tarfile.DIRTYPE
                    directory.mtime = 0
                    archive.addfile(directory)
                    for name, data in files.items():
                        member = tarfile.TarInfo(name)
                        member.size = len(data)
                        member.mtime = 0
                        archive.addfile(member, io.BytesIO(data))
                output = self.root / f"result-{mode}.txt"
                self.assertEqual(gui.convert_archive_to_ascii(source, output), (2, 0))
                self.assertEqual(gui._read_cold_files(output), files)

    def test_unsafe_paths_preserve_previous_output(self) -> None:
        bad_paths = (
            "../escape.txt", "/absolute.txt", "C:/evil.txt", "a\\b.txt",
            "a//b.txt", "./a.txt", "CON", "bad.", "bad:name.txt",
            "e\u0301.txt",
        )
        for index, member in enumerate(bad_paths):
            with self.subTest(member=member):
                source = self.write_zip(f"unsafe-{index}.zip", {member: b"data"})
                output = self.root / f"unsafe-{index}.txt"
                output.write_bytes(b"previous output")
                with self.assertRaises(ValueError):
                    gui.convert_archive_to_ascii(source, output)
                self.assert_preserved(output)

    def test_path_collisions_and_file_directory_conflicts_fail_closed(self) -> None:
        cases = (
            {"a.txt": b"one", "A.TXT": b"two"},
            {"a": b"file", "a/b.txt": b"child"},
            {"a/b.txt": b"child", "a": b"file"},
        )
        for index, files in enumerate(cases):
            with self.subTest(files=files):
                source = self.write_zip(f"collision-{index}.zip", files)
                output = self.root / f"collision-{index}.txt"
                output.write_bytes(b"previous output")
                with self.assertRaises(ValueError):
                    gui.convert_archive_to_ascii(source, output)
                self.assert_preserved(output)

    def test_zip_and_tar_links_are_rejected(self) -> None:
        zip_path = self.root / "link.zip"
        member = zipfile.ZipInfo("link")
        member.create_system = 3
        member.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(zip_path, "w") as archive:
            archive.writestr(member, "target.txt")
        tar_path = self.root / "link.tar"
        with tarfile.open(tar_path, "w") as archive:
            link = tarfile.TarInfo("link")
            link.type = tarfile.SYMTYPE
            link.linkname = "target.txt"
            archive.addfile(link)
        for index, source in enumerate((zip_path, tar_path)):
            with self.subTest(source=source.name):
                output = self.root / f"link-{index}.txt"
                output.write_bytes(b"previous output")
                with self.assertRaises(ValueError):
                    gui.convert_archive_to_ascii(source, output)
                self.assert_preserved(output)

    def test_unsupported_corrupt_and_same_file_inputs_fail_closed(self) -> None:
        for index, data in enumerate((b"Rar!\x1a\x07\x00", b"PK\x03\x04broken")):
            with self.subTest(index=index):
                source = self.root / f"unsupported-{index}.rar"
                source.write_bytes(data)
                output = self.root / f"unsupported-{index}.txt"
                with self.assertRaises(ValueError):
                    gui.convert_archive_to_ascii(source, output)
                self.assertFalse(output.exists())
        source = self.write_zip("same.zip", {"a.txt": b"a"})
        before = source.read_bytes()
        with self.assertRaises(ValueError):
            gui.convert_archive_to_ascii(source, source)
        self.assertEqual(source.read_bytes(), before)

    def test_crc_corruption_preserves_previous_output(self) -> None:
        source = self.root / "crc.zip"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("a.txt", b"unique payload")
        data = bytearray(source.read_bytes())
        position = data.index(b"unique payload")
        data[position] ^= 1
        source.write_bytes(data)
        output = self.root / "crc.txt"
        output.write_bytes(b"previous output")
        with self.assertRaises(ValueError):
            gui.convert_archive_to_ascii(source, output)
        self.assert_preserved(output)

    def test_encrypted_zip_preserves_previous_output(self) -> None:
        source = self.write_zip("encrypted.zip", {"a.txt": b"secret"})
        data = bytearray(source.read_bytes())
        local = data.index(b"PK\x03\x04")
        central = data.index(b"PK\x01\x02")
        local_flags = struct.unpack_from("<H", data, local + 6)[0]
        central_flags = struct.unpack_from("<H", data, central + 8)[0]
        struct.pack_into("<H", data, local + 6, local_flags | 1)
        struct.pack_into("<H", data, central + 8, central_flags | 1)
        source.write_bytes(data)
        output = self.root / "encrypted.txt"
        output.write_bytes(b"previous output")
        with self.assertRaisesRegex(ValueError, "Encrypted ZIP"):
            gui.convert_archive_to_ascii(source, output)
        self.assert_preserved(output)

    def test_absolute_limits_are_enforced_before_publication(self) -> None:
        cases = (
            ("MAX_ZIP2ASCII_FILE_BYTES", 4, {"a.txt": b"12345"}),
            ("MAX_ZIP2ASCII_TOTAL_BYTES", 4, {"a.txt": b"123", "b.txt": b"456"}),
            ("MAX_ZIP2ASCII_MEMBERS", 1, {"a.txt": b"1", "b.txt": b"2"}),
        )
        for index, (constant, value, files) in enumerate(cases):
            with self.subTest(constant=constant):
                source = self.write_zip(f"limit-{index}.zip", files)
                output = self.root / f"limit-{index}.txt"
                output.write_bytes(b"previous output")
                with mock.patch.object(gui, constant, value):
                    with self.assertRaises(ValueError):
                        gui.convert_archive_to_ascii(source, output)
                self.assert_preserved(output)

    def test_cancellation_and_writer_failure_preserve_previous_output(self) -> None:
        source = self.write_zip("atomic.zip", {"a.txt": b"new"})
        cancelled_output = self.root / "cancelled.txt"
        cancelled_output.write_bytes(b"previous output")
        token = threading.Event()
        token.set()
        with self.assertRaises(xrt.ExportCancelled):
            gui.convert_archive_to_ascii(
                source, cancelled_output,
                observer=xrt.ExportObserver(cancel_token=token),
            )
        self.assert_preserved(cancelled_output)

        during_output = self.root / "during-cancel.txt"
        during_output.write_bytes(b"previous output")
        during_token = threading.Event()

        def cancel_after_first_member(event):
            if event.phase == "archive_read" and event.event_type == "PHASE_PROGRESS":
                during_token.set()

        during_source = self.write_zip(
            "during-cancel.zip", {"a.txt": b"first", "b.txt": b"second"},
        )
        with self.assertRaises(xrt.ExportCancelled):
            gui.convert_archive_to_ascii(
                during_source, during_output,
                observer=xrt.ExportObserver(
                    cancel_token=during_token, callback=cancel_after_first_member,
                ),
            )
        self.assert_preserved(during_output)

        failed_output = self.root / "failed.txt"
        failed_output.write_bytes(b"previous output")
        with mock.patch("dumpit_tool.cold_one.pack_sources", side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                gui.convert_archive_to_ascii(source, failed_output)
        self.assert_preserved(failed_output)

    def test_async_job_uses_existing_export_runtime(self) -> None:
        files = {"a.txt": b"alpha\n", "b.txt": b"beta\n"}
        source = self.write_zip("job.zip", files)
        output = self.root / "job.txt"
        job = gui.build_zip2ascii_job(source, output)
        self.assertEqual(job.archive_path, source.resolve())
        self.assertTrue(job.cold_ascii)
        self.assertFalse(job.skip_binary)
        runtime = xrt.ExportJobRuntime(job, gui._execute_export_job)
        runtime.start()
        runtime.join()
        self.assertEqual(runtime.state, xrt.COMPLETED, str(runtime.error))
        self.assertEqual(runtime.result.included, 2)
        self.assertIn("total_ns", runtime.result.metrics)
        self.assertTrue(is_ascii_cold(output))
        self.assertEqual(gui._read_cold_files(output), files)
        self.assertEqual(runtime.drain_events()[-1].event_type, "JOB_COMPLETED")


if __name__ == "__main__":
    unittest.main()
