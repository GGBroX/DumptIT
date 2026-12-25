"""COLD Import and Diff tests, standard library only."""

from __future__ import annotations

import errno
import lzma
import os
from pathlib import Path
import sys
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

import exporter_gui as e
from dumpit_tool import cold_one
from dumpit_tool import export_runtime as xrt
from dumpit_tool.cold_one import ArchiveError, pack_sources
from dumpit_tool.cold_payloads import FilePayload


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


def _write_archive(path: Path, files: dict[str, bytes]) -> None:
    with path.open("w+b") as output:
        pack_sources(files, output)


def _corrupt(path: Path) -> None:
    """Flip one byte inside the first compressed source block."""
    with zipfile.ZipFile(path) as archive:
        item = archive.getinfo("blocks/00000000.xz")
    data = bytearray(path.read_bytes())
    data[item.header_offset + 30 + len(item.filename) + item.compress_size // 2] ^= 1
    path.write_bytes(data)


def _export(root: Path, out: Path, compression: str) -> None:
    e.export_to_file(
        root=root,
        out_path=out,
        exclude_dirs=set(),
        patterns=["*.txt"],
        skip_binary=False,
        header_full_path=False,
        profile_name="ColdIntegration",
        exclude_files=e.build_output_exclude_files(out, False),
        export_format=e.EXPORT_FORMAT_STANDARD,
        compression=compression,
    )


class ColdIntegrationTests(unittest.TestCase):
    def test_import_preserves_binary_empty_and_duplicate_files(self):
        files = {
            "text.txt": b"first\r\nsecond\n",
            "binary.bin": b"\xff\xfe\x00\x80\r\n",
            "empty": b"",
            "alias.bin": b"\xff\xfe\x00\x80\r\n",
        }
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            archive = base / "archive.cold"
            _write_archive(archive, files)
            target = base / "target"
            app = object.__new__(e.DumpItApp)
            app._get_import_paths = lambda: (archive, target)
            app.import_overwrite = _Var(False)
            with mock.patch.object(e.messagebox, "askyesno", create=True, return_value=True):
                plan = e.DumpItApp._build_import_plan_from_ui(app)
            self.assertTrue(target.is_dir())
            self.assertFalse(plan.skipped)
            self.assertEqual(plan.write_count, len(files))
            by_path = {entry.rel_path: entry for entry in plan.entries}
            self.assertIsNone(by_path["binary.bin"].text)
            self.assertEqual(by_path["binary.bin"].raw_bytes, files["binary.bin"])
            self.assertEqual(by_path["text.txt"].text, files["text.txt"].decode("utf-8"))
            result = e.execute_dump_import_plan(
                plan,
                overwrite_existing=False,
                backup_overwritten=False,
            )
            self.assertEqual(result.created, len(files))
            for name, expected in files.items():
                self.assertEqual((target / name).read_bytes(), expected)

    def test_corrupt_cold_import_writes_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            archive = base / "corrupt.cold"
            _write_archive(archive, {"existing.txt": b"new", "other.txt": b"other"})
            _corrupt(archive)
            target = base / "target"
            target.mkdir()
            (target / "existing.txt").write_bytes(b"original")
            with self.assertRaises((ArchiveError, lzma.LZMAError, zipfile.BadZipFile)):
                e.build_dump_import_plan(
                    dump_path=archive,
                    target_root=target,
                    overwrite_existing=True,
                )
            self.assertEqual((target / "existing.txt").read_bytes(), b"original")
            self.assertFalse((target / "other.txt").exists())
            self.assertEqual(list(target.iterdir()), [target / "existing.txt"])

    def test_corrupt_cold_ui_import_does_not_create_target_folder(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            archive = base / "corrupt.cold"
            _write_archive(archive, {"new.txt": b"new"})
            _corrupt(archive)
            target = base / "absent" / "target"
            app = object.__new__(e.DumpItApp)
            app._get_import_paths = lambda: (archive, target)
            app.import_overwrite = _Var(True)
            with mock.patch.object(e.messagebox, "askyesno", create=True, return_value=True):
                with self.assertRaises((ArchiveError, lzma.LZMAError, zipfile.BadZipFile)):
                    e.DumpItApp._build_import_plan_from_ui(app)
            self.assertFalse(target.exists())
            self.assertFalse(target.parent.exists())

    def test_diff_supports_cold_cross_format_and_unified_patch(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "project"
            root.mkdir()
            (root / "a.txt").write_bytes(b"one\n")
            (root / "b.txt").write_bytes(b"two\n")
            plain = base / "plain.txt"
            first = base / "first.cold"
            second = base / "second.cold"
            _export(root, plain, e.EXPORT_COMPRESSION_NONE)
            _export(root, first, e.EXPORT_COMPRESSION_COLD)
            cross_format = e.load_dump_diff(plain, first)
            self.assertEqual(cross_format.changed_count, 0)
            self.assertEqual(cross_format.unchanged, ["a.txt", "b.txt"])

            (root / "a.txt").write_bytes(b"changed\n")
            _export(root, second, e.EXPORT_COMPRESSION_COLD)
            diff = e.load_dump_diff(first, second)
            self.assertEqual(diff.modified, ["a.txt"])
            self.assertEqual(diff.unchanged, ["b.txt"])
            patch = e.build_unified_patch(diff)
            self.assertIn("-one", patch)
            self.assertIn("+changed", patch)

    def test_unicode_cold_export_import_and_diff(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "project"
            root.mkdir()
            delta_name = "delta-\u2ffc-\U0002ebf0.txt"
            files = {
                delta_name: "first \u2ffc \U0002ebf0\n".encode("utf-8"),
                "caf\u00e9.txt": b"cafe\r\n",
                "Hangul-\uac01.txt": b"hangul\n",
            }
            for name, data in files.items():
                (root / name).write_bytes(data)
            first = base / "first.cold"
            _export(root, first, e.EXPORT_COMPRESSION_COLD)
            self.assertEqual(e._read_cold_files(first), files)

            target = base / "imported"
            plan = e.build_dump_import_plan(
                dump_path=first,
                target_root=target,
                overwrite_existing=False,
            )
            result = e.execute_dump_import_plan(
                plan,
                overwrite_existing=False,
                backup_overwritten=False,
            )
            self.assertEqual(result.created, len(files))
            for name, expected in files.items():
                self.assertEqual((target / name).read_bytes(), expected)

            (root / delta_name).write_bytes(b"second\n")
            second = base / "second.cold"
            _export(root, second, e.EXPORT_COMPRESSION_COLD)
            diff = e.load_dump_diff(first, second)
            self.assertEqual(diff.modified, [delta_name])
            self.assertCountEqual(diff.unchanged, ["Hangul-\uac01.txt", "caf\u00e9.txt"])
            patch = e.build_unified_patch(diff)
            self.assertIn("-first", patch)
            self.assertIn("+second", patch)

    def test_diff_rejects_non_utf8_cold_payloads(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            old = base / "old.cold"
            new = base / "new.cold"
            _write_archive(old, {"binary.bin": b"\xff\x00"})
            _write_archive(new, {"binary.bin": b"\xfe\x00"})
            with self.assertRaisesRegex(ValueError, "strict UTF-8"):
                e.load_dump_diff(old, new)

    def test_existing_plain_zip_and_readable_import_diff_regressions(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "project"
            root.mkdir()
            expected = b"plain text\nwith euro \xe2\x82\xac\n"
            (root / "a.txt").write_bytes(expected)
            plain = base / "plain.txt"
            _export(root, plain, e.EXPORT_COMPRESSION_NONE)
            for mode, suffix in (
                (e.EXPORT_COMPRESSION_NONE, ".txt"),
                (e.EXPORT_COMPRESSION_ZIP, ".zip"),
                (e.EXPORT_COMPRESSION_DUMP, ".txt"),
            ):
                with self.subTest(mode=mode):
                    archive = base / f"{mode}{suffix}"
                    _export(root, archive, mode)
                    diff = e.load_dump_diff(plain, archive)
                    self.assertEqual(diff.changed_count, 0)
                    self.assertEqual(diff.unchanged, ["a.txt"])
                    target = base / f"target-{mode}"
                    plan = e.build_dump_import_plan(
                        dump_path=archive,
                        target_root=target,
                        overwrite_existing=False,
                    )
                    result = e.execute_dump_import_plan(
                        plan,
                        overwrite_existing=False,
                        backup_overwritten=False,
                    )
                    self.assertEqual(result.created, 1)
                    self.assertEqual((target / "a.txt").read_bytes(), expected)

            raw_expected = b"raw\r\nbytes\r\n"
            (root / "a.txt").write_bytes(raw_expected)
            readable = base / "readable-crlf.txt"
            _export(root, readable, e.EXPORT_COMPRESSION_DUMP)
            target = base / "target-readable-crlf"
            plan = e.build_dump_import_plan(
                dump_path=readable,
                target_root=target,
                overwrite_existing=False,
            )
            e.execute_dump_import_plan(
                plan,
                overwrite_existing=False,
                backup_overwritten=False,
            )
            self.assertEqual((target / "a.txt").read_bytes(), raw_expected)

    def test_spooled_import_and_lazy_diff_preserve_bytes(self):
        sources = {
            "pkg/a.py": b"from pkg.b import helper\n",
            "pkg/b.py": b"def helper():\n    return 17\n",
            "docs/readme.txt": b"Run the helper.\r\nSecond line.\r\n",
        }
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            first = base / "first.cold"
            second = base / "second.cold"
            _write_archive(first, sources)
            _write_archive(second, {**sources, "pkg/b.py": b"def helper():\n    return 18\n"})
            with mock.patch.object(e, "COLD_STREAM_RESIDENT_BYTES", 1):
                plan = e.build_dump_import_plan(
                    dump_path=first, target_root=base / "imported", overwrite_existing=False,
                )
            self.addCleanup(plan.close)
            self.assertTrue(any(entry.spooled_path is not None for entry in plan.entries))
            result = e.execute_dump_import_plan(
                plan, overwrite_existing=False, backup_overwritten=False,
            )
            self.assertEqual(result.created, len(sources))
            for path, data in sources.items():
                self.assertEqual((base / "imported" / path).read_bytes(), data)

            diff = e.load_dump_diff(first, second)
            self.assertEqual(diff.modified, ["pkg/b.py"])
            self.assertEqual(diff.unchanged, ["docs/readme.txt", "pkg/a.py"])
            self.assertIsInstance(diff.old.files, e.SpooledDumpFiles)
            folders = [Path(snapshot.temporary.name) for snapshot in (diff.old, diff.new)]
            diff.close()
            diff.close()
            self.assertFalse(any(folder.exists() for folder in folders))

    def test_diff_failure_closes_the_already_opened_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            first = Path(temporary) / "first.cold"
            _write_archive(first, {"a.txt": b"a\n"})
            real_load = e._load_dump_snapshot
            opened = []

            def load_then_fail(path):
                if path != first:
                    raise ValueError("simulated second archive failure")
                opened.append(real_load(path))
                return opened[-1]

            with mock.patch.object(e, "_load_dump_snapshot", new=load_then_fail):
                with self.assertRaisesRegex(ValueError, "simulated second archive failure"):
                    e.load_dump_diff(first, first.with_name("second.cold"))
            self.assertEqual(len(opened), 1)
            self.assertIsNone(opened[0].temporary)

    def test_mutation_cancel_and_full_disk_preserve_the_previous_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source.py"
            source.write_bytes(b"value = 1\n")
            output = base / "out.cold"
            output.write_bytes(b"previous")
            payload = FilePayload(source)
            source.write_bytes(b"value = 2, changed\n")
            token = threading.Event()
            token.set()
            full = OSError(errno.ENOSPC, "No space left on device")
            for condition, failure, options in (
                ("mutation", ArchiveError, {}),
                ("cancel", xrt.ExportCancelled, {"observer": xrt.ExportObserver(cancel_token=token)}),
                ("full disk", OSError, {}),
            ):
                files = {"source.py": payload if condition == "mutation" else b"value = 1\n"}
                with self.subTest(condition=condition):
                    with mock.patch.object(cold_one, "zip_write", side_effect=full) if (
                            condition == "full disk") else mock.MagicMock():
                        with self.assertRaises(failure):
                            e._write_cold_dump_atomic(output, files, **options)
                    self.assertEqual(output.read_bytes(), b"previous")
                    self.assertEqual(list(base.glob(".out.cold.*.tmp")), [])

    def test_text_envelope_reader_rejects_cold_explicitly(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "archive.cold"
            _write_archive(archive, {"a.txt": b"a\n"})
            with self.assertRaisesRegex(ValueError, "structured Import/Diff reader"):
                e.read_dump_text(archive)


class ReconstructTargetTests(unittest.TestCase):
    def _app(self, names, active, project_dir):
        app = object.__new__(e.DumpItApp)
        app._get_profile_names = lambda: names
        app._active_profile = active
        app.project_dir = _Var(project_dir)
        return app

    def test_active_profile_proposes_its_current_project_folder(self):
        app = self._app(["First", "Second"], "second", "/tmp/second-project")
        self.assertEqual(
            app._reconstruct_target_for_active_profile(),
            os.path.normpath("/tmp/second-project"),
        )

    def test_missing_or_invalid_profile_leaves_target_empty(self):
        for names, active in (([], "Default"), (["First"], "Missing"), (["First"], "")):
            with self.subTest(names=names, active=active):
                app = self._app(names, active, "/tmp/must-not-be-used")
                self.assertEqual(app._reconstruct_target_for_active_profile(), "")


if __name__ == "__main__":
    unittest.main()
