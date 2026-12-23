"""DUMP-COLD-01-B export and profile integration tests, standard library only."""

from __future__ import annotations

import configparser
from datetime import datetime
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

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
from dumpit_tool import cold_codec as cold


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


def _export(root: Path, out: Path, *, zip_level="6"):
    return e.export_to_file(
        root=root,
        out_path=out,
        exclude_dirs=set(),
        patterns=["*.py", "*.bin"],
        skip_binary=False,
        header_full_path=False,
        profile_name="ColdTest",
        exclude_files=e.build_output_exclude_files(out, False),
        compression=e.EXPORT_COMPRESSION_COLD,
        zip_level=zip_level,
    )


def _install_profile_vars(app, root: Path, output: Path, compression: str) -> None:
    values = {
        "project_dir": str(root),
        "output_file": str(output),
        "import_dump_file": "",
        "import_target_dir": str(root),
        "import_overwrite": True,
        "import_backup": True,
        "include_patterns": "*.py",
        "exclude_dirs": "",
        "add_timestamp": False,
        "timestamp_keep_old": "10",
        "skip_binary": False,
        "header_full_path": False,
        "export_format": "llm",
        "export_compression": compression,
        "zip_level": "6",
        "watch_poll_ms": "1500",
        "watch_quiet_ms": "1200",
        "watch_export_on_start": True,
        "patch_file": "",
        "patch_target_dir": str(root),
        "patch_strip_level": "1",
        "patch_reverse": False,
        "patch_backup": True,
        "patch_auto_detect": True,
        "patch_engine": "dumpit",
    }
    for name, value in values.items():
        setattr(app, name, _Var(value))
    app._loading_ui = False
    app._ensure_output_default = lambda: None
    app._normalize_patch_engine = lambda value: value


class ColdExportTests(unittest.TestCase):
    def test_choice_suffix_timestamp_and_saved_profile(self):
        self.assertEqual(
            e.EXPORT_COMPRESSION_VALUES,
            ("none", "zip", "cold"),
        )
        self.assertEqual(e.normalize_export_compression("COL", strict=False), "none")
        self.assertEqual(e.normalize_export_compression("COLD", strict=True), "cold")
        self.assertEqual(e.normalize_export_compression("xz", strict=True), "zip")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            raw = root / "result.txt"
            out = e.resolve_export_output_path(root, str(raw), False, "llm", "cold")
            self.assertEqual(out.name, "result_LLM_L5.txt.cold")
            self.assertEqual(
                e.resolve_export_output_path(root, str(out), False, "llm", "cold"),
                out,
            )
            self.assertEqual(
                e.resolve_export_output_path(root, str(out), False, "llm", "zip").name,
                "result_LLM.txt.zip",
            )
            self.assertEqual(
                e.resolve_export_output_path(root, str(out), False, "llm", "none").name,
                "result_LLM.txt",
            )
            self.assertEqual(
                e.resolve_export_output_path(root, str(out), True, "llm", "cold").name.split("_")[-1],
                "L5.txt.cold",
            )
            stamped = e.add_timestamp_to_output_path(
                out, datetime(2026, 12, 20, 12, 16, 25)
            )
            self.assertEqual(stamped.name, "result_LLM_L5_2026-12-20_121625.txt.cold")

            app = object.__new__(e.DumpItApp)
            app._cp = configparser.ConfigParser()
            app._cp["profile:Cold"] = {
                "project_dir": str(root),
                "output_file": str(raw),
                "export_format": "llm",
                "export_compression": "cold",
                "zip_level": "4",
            }
            settings = e.DumpItApp._read_profile_settings(app, "Cold")
            self.assertEqual(settings[1], out)
            self.assertEqual(
                e.DumpItApp._read_profile_compression(app, "Cold"),
                ("cold", 4),
            )
            _install_profile_vars(app, root, raw, "none")
            e.DumpItApp._apply_profile_to_ui(app, "Cold")
            self.assertEqual(app.export_compression.get(), "cold")
            self.assertEqual(app.zip_level.get(), "4")
            app.zip_level.set("7")
            e.DumpItApp._write_ui_to_profile(app, "Cold")
            self.assertEqual(app._cp["profile:Cold"]["export_compression"], "cold")
            self.assertEqual(app._cp["profile:Cold"]["zip_level"], "7")

    def test_export_preserves_exact_bytes_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "project"
            root.mkdir()
            files = {
                "a.py": b"\xef\xbb\xbfdef f():\r\n    return 1\r\n",
                "binary.bin": b"\xff\xfe\x00\r\n\x80",
                "copy.py": b"\xef\xbb\xbfdef f():\r\n    return 1\r\n",
            }
            for name, data in files.items():
                (root / name).write_bytes(data)
            first = base / "first.cold"
            second = base / "second.cold"
            self.assertEqual(_export(root, first, zip_level="not-used"), (3, 0))
            self.assertEqual(_export(root, second), (3, 0))
            self.assertTrue(first.read_bytes().startswith(cold.MAGIC))
            self.assertEqual(first.read_bytes(), cold.encode_cold(files, method="zlib"))
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with first.open("rb") as stream:
                report = cold.verify_cold(stream)
            self.assertEqual(report["verification_scope"], "FULL")
            for name, expected in files.items():
                with first.open("rb") as stream:
                    self.assertEqual(cold.extract_cold(stream, name), expected)

    def test_failed_cold_write_is_atomic(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "project"
            root.mkdir()
            (root / "a.py").write_bytes(b"pass\n")
            out = base / "existing.cold"
            out.write_bytes(b"untouched original")
            with mock.patch.object(e, "write_cold", side_effect=OSError("simulated COLD failure")):
                with self.assertRaisesRegex(OSError, "simulated COLD failure"):
                    _export(root, out)
            self.assertEqual(out.read_bytes(), b"untouched original")
            self.assertEqual(list(base.glob(".existing.cold.*.tmp")), [])

    def test_extension_mismatch_fails_before_publishing(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "project"
            root.mkdir()
            (root / "a.py").write_bytes(b"pass\n")
            out = base / "wrong.txt"
            with self.assertRaisesRegex(ValueError, "extension"):
                _export(root, out)
            self.assertFalse(out.exists())

    def test_output_exclusion_includes_cold_variants(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            names = (
                "DumpIt.txt",
                "DumpIt.txt.zip",
                "DumpIt.txt.xz",
                "DumpIt.txt.cold",
                "DumpIt_LLM.txt",
                "DumpIt_LLM.txt.zip",
                "DumpIt_LLM.txt.xz",
                "DumpIt_LLM.txt.cold",
                "DumpIt_LLM_2026-12-20_121625.txt.cold",
            )
            for name in names:
                (root / name).write_bytes(b"old")
            current = root / "DumpIt_LLM_2026-12-21_121625.txt.cold"
            excluded = e.build_output_exclude_files(current, True)
            for name in names:
                self.assertIn(e.canon_path(root / name), excluded)

    def test_watch_output_resolution_uses_cold_compression(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            app = object.__new__(e.DumpItApp)
            app.project_dir = _Var(str(root))
            app.output_file = _Var(str(root / "watch.txt"))
            app.include_patterns = _Var("*.py")
            app.exclude_dirs = _Var("")
            app.add_timestamp = _Var(False)
            app.timestamp_keep_old = _Var("10")
            app.skip_binary = _Var(False)
            app.header_full_path = _Var(False)
            app.export_format = _Var("llm")
            app.export_compression = _Var("cold")
            app._parse_timestamp_keep_old = lambda: 10
            settings = e.DumpItApp._get_current_ui_export_settings(app)
            self.assertEqual(settings[1].name, "watch_LLM_L5.txt.cold")


if __name__ == "__main__":
    unittest.main()
