from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

try:
    import tkinter as _tkinter
except ImportError:
    _tkinter = types.ModuleType("tkinter")
    _tkinter.Tk = object
    for _name in ("ttk", "filedialog", "messagebox", "simpledialog"):
        _module = types.ModuleType(f"tkinter.{_name}")
        setattr(_tkinter, _name, _module)
        sys.modules[f"tkinter.{_name}"] = _module
    sys.modules["tkinter"] = _tkinter

import exporter_gui as gui
from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool import export_runtime as xrt
from dumpit_tool.cold_block_optimizer import optimize_cold2_file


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


def _read_archive(path):
    with path.open("rb") as stream:
        reader = v2.Reader(stream)
        root = reader.root
        verification = reader.verify()
        sources = {
            relative: b"".join(reader.iter_file(relative))
            for relative, _descriptor in reader.files()
        }
    return root, verification, sources


class ColdExportOptimizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold-export-optimizer-")
        cls.base = Path(cls.temporary.name)
        cls.sources = _sources()
        cls.baseline = cls.base / "baseline.cold"
        cls.reference = cls.base / "reference.cold"
        gui._write_cold_dump_atomic(cls.baseline, cls.sources, cold_level="L5")
        cls.baseline_bytes = cls.baseline.stat().st_size
        cls.reference_report = optimize_cold2_file(cls.baseline, cls.reference)
        cls.optimized_bytes = cls.reference.stat().st_size
        if not cls.optimized_bytes < cls.baseline_bytes:
            raise ValueError("Test sources did not produce a smaller optimized archive")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="case-", dir=self.base))

    def test_small_l5_export_keeps_existing_format_and_skips_optimizer(self):
        output = self.case / "small.cold"
        with mock.patch(
            "dumpit_tool.cold_block_optimizer.optimize_cold2_file",
        ) as optimizer:
            gui._write_cold_dump_atomic(output, self.sources, cold_level="L5")
        optimizer.assert_not_called()
        root, verification, sources = _read_archive(output)
        self.assertEqual(root["decoder_min"], "0.10.0")
        self.assertNotIn("metadata_blocks", root)
        self.assertEqual(verification["integrity"], "VERIFIED")
        self.assertEqual(sources, self.sources)

    def test_lowered_threshold_runs_real_optimization_and_export_sidecar(self):
        output = self.case / "integrated.cold"
        threshold = self.baseline_bytes - 1
        self.assertLessEqual(self.optimized_bytes, threshold)
        with mock.patch.object(gui, "COLD_L5_MAX_ARCHIVE_BYTES", threshold):
            gui._write_cold_dump_atomic(output, self.sources, cold_level="L5")
        root, verification, sources = _read_archive(output)
        self.assertEqual(root["decoder_min"], "0.11.0")
        self.assertEqual(root["metadata_blocks"]["version"], 1)
        self.assertEqual(verification["integrity"], "VERIFIED")
        self.assertEqual(sources, self.sources)
        self.assertEqual(output.stat().st_size, self.optimized_bytes)
        sidecar = gui.cold_decoder_sidecar_path(output)
        completed = subprocess.run(
            [sys.executable, str(sidecar), "verify", str(output)],
            capture_output=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)["integrity"], "VERIFIED")

    def test_result_above_threshold_preserves_previous_archive_and_sidecar(self):
        output = self.case / "previous.cold"
        output.write_bytes(b"previous archive")
        sidecar = gui.cold_decoder_sidecar_path(output)
        sidecar.write_bytes(b"previous decoder")
        with mock.patch.object(gui, "COLD_L5_MAX_ARCHIVE_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "after lossless optimization"):
                gui._write_cold_dump_atomic(output, self.sources, cold_level="L5")
        self.assertEqual(output.read_bytes(), b"previous archive")
        self.assertEqual(sidecar.read_bytes(), b"previous decoder")
        self.assertEqual(
            [path for path in self.case.iterdir() if path.name.startswith(".") and path.name.endswith(".tmp")],
            [],
        )

    def test_optimizer_forwards_cancellation_before_publishing(self):
        output = self.case / "cancelled.cold"
        token = threading.Event()
        token.set()
        observer = xrt.ExportObserver(cancel_token=token)
        with self.assertRaises(xrt.ExportCancelled):
            optimize_cold2_file(self.baseline, output, observer=observer)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
