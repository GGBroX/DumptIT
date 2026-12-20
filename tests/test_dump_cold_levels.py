"""Local functional coverage for UI-selectable COLD L3, L4 and L5 archives."""
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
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
from dumpit_tool.cold_codec import decode_cold, extract_cold, level_index_cold
from dumpit_tool.cold_levels import INDEX_PATH, GRAPH_PATH, DEFAULT_LEVEL
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_structure import SCHEMA
from dumpit_tool.cold_partitions import SCHEMA as GRAPH_SCHEMA


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class ColdLevelTests(unittest.TestCase):
    def test_l3_l4_l5_l6_roundtrip_navigation_and_decoder(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root = base / "source"
            (root / "pkg").mkdir(parents=True)
            (root / "pkg/__init__.py").write_bytes(b"")
            (root / "pkg/a.py").write_bytes(
                b"from . import b\nfrom pkg.b import helper\n\ndef delete_profile():\n    return helper()\n"
            )
            (root / "pkg/b.py").write_bytes(b"def helper():\n    return 1\n")
            raw = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*.py")}
            bundled = base / "DumpIt_COLD_L6_decoder.txt"
            bundled.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            for level in ("L3", "L4", "L5", "L6"):
                with self.subTest(level=level):
                    out = base / (level + ".cold")
                    count, skipped = gui.export_to_file(
                        root, out, set(), ["*.py"], False, False,
                        compression="cold", cold_level=level,
                    )
                    self.assertEqual((count, skipped), (3, 0))
                    self.assertEqual(gui._read_cold_files(out), raw)
                    with out.open("rb") as stream:
                        info = level_index_cold(stream)
                    with out.open("rb") as stream:
                        files = decode_cold(stream)
                    self.assertEqual(INDEX_PATH in files, level in ("L4", "L5", "L6"))
                    self.assertEqual(GRAPH_PATH in files, level in ("L5", "L6"))
                    if level == "L3":
                        self.assertIsNone(info["schema"])
                    else:
                        self.assertEqual(info["schema"], SCHEMA)
                        self.assertEqual(info["level"], "L4")
                        cmd = subprocess.run(
                            [sys.executable, str(bundled), "symbols", str(out), "delete_profile"],
                            capture_output=True, text=True,
                        )
                        self.assertEqual(cmd.returncode, 0, cmd.stderr)
                        self.assertEqual(json.loads(cmd.stdout)["total"], 1)
                    if level in ("L5", "L6"):
                        with out.open("rb") as stream:
                            graph = json.loads(extract_cold(stream, GRAPH_PATH))
                        self.assertEqual(graph["schema"], GRAPH_SCHEMA)
                        self.assertEqual(graph["level"], "L5")
                        cmd = subprocess.run(
                            [sys.executable, str(bundled), "dependencies", str(out), "delete_profile"],
                            capture_output=True, text=True,
                        )
                        self.assertEqual(cmd.returncode, 0, cmd.stderr)
                        result = json.loads(cmd.stdout)
                        calls = [edge for edge in result["relations"] if edge["relation"] == "calls"]
                        self.assertTrue(any(
                            edge["resolution"] == "resolved"
                            and edge["target_node"]["qualified_name"] == "b.py.helper"
                            for edge in calls
                        ))
                        if level == "L6":
                            cmd = subprocess.run(
                                [sys.executable, str(bundled), "context", str(out), "delete_profile",
                                 "--output-bytes", "65536"],
                                capture_output=True, text=True,
                            )
                            self.assertEqual(cmd.returncode, 0, cmd.stderr)
                            context = json.loads(cmd.stdout)
                            self.assertEqual(context["schema"], "DUMP-COLD-L6-TASK-CONTEXT/1")
                            self.assertTrue(any(
                                item["type"] == "excerpt" and item["path"] == "pkg/a.py"
                                for item in context["items"]
                            ))

    def test_selector_exposes_l3_l4_l5_l6_with_l5_default(self):
        self.assertEqual(gui.DEFAULT_COLD_LEVEL, "L5")
        self.assertEqual(DEFAULT_LEVEL, "L5")
        self.assertEqual(len(gui.COLD_LEVEL_OPTIONS), 4)
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[0].startswith("L3 — Selective Navigation & Token Budget:"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[1].startswith("L4 — Structural Indexing:"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[2].startswith("L5 — Dependency Graph:"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[3].startswith("L6 Task Context:"))
        for index, level in enumerate(("L3", "L4", "L5", "L6")):
            self.assertEqual(gui.normalize_cold_level(gui.COLD_LEVEL_OPTIONS[index]), level)
        self.assertEqual(gui.normalize_cold_level("L6"), "L6")

    def test_decoder_export_preserves_level_in_filename(self):
        captured = {}

        class Dialog:
            @staticmethod
            def asksaveasfilename(**kwargs):
                captured.update(kwargs)
                return ""

        app = types.SimpleNamespace(cold_level=_Var("L5"), _log=lambda _message: None)
        with mock.patch.object(gui, "filedialog", Dialog):
            gui.DumpItApp._export_cold_decoder(app)
        self.assertEqual(captured["initialfile"], "DumpIt_COLD_L5_decoder.txt")
        app.cold_level.set("L6")
        with mock.patch.object(gui, "filedialog", Dialog):
            gui.DumpItApp._export_cold_decoder(app)
        self.assertEqual(captured["initialfile"], "DumpIt_COLD_L6_decoder.txt")

    def test_reserved_metadata_paths_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            for reserved in (INDEX_PATH, GRAPH_PATH):
                with self.subTest(reserved=reserved):
                    out = Path(folder) / "out.cold"
                    with self.assertRaisesRegex(ValueError, "Reserved"):
                        gui._write_cold_dump_atomic(out, {reserved: b"data"}, cold_level="L5")
                    self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
