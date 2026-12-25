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
from dumpit_tool import cold_codec as cold
from dumpit_tool import cold_codec_v2 as cold_codec_v2
from dumpit_tool.cold_codec import decode_cold, extract_cold, level_index_cold
from dumpit_tool.cold_levels import INDEX_PATH, GRAPH_PATH, DEFAULT_LEVEL
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_structure import SCHEMA
from dumpit_tool.cold_structure_v2 import SCHEMA as STRUCTURE_V2_SCHEMA
from dumpit_tool.cold_partitions import SCHEMA as GRAPH_SCHEMA
from dumpit_tool.cold_graph_v2 import SCHEMA as GRAPH_V2_SCHEMA
from dumpit_tool.cold_context_v2 import SCHEMA as CONTEXT_V2_SCHEMA


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class ColdLevelTests(unittest.TestCase):
    def test_l3_l4_l5_roundtrip_navigation_and_decoder(self):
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
            bundled = base / "DumpIt_COLD_L5_decoder.txt"
            bundled.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            for level in ("L3", "L4", "L5"):
                with self.subTest(level=level):
                    out = base / (level + ".cold")
                    count, skipped = gui.export_to_file(
                        root, out, set(), ["*.py"], False, False,
                        compression="cold", cold_level=level,
                    )
                    self.assertEqual((count, skipped), (3, 0))
                    self.assertEqual(gui._read_cold_files(out), raw)
                    with out.open("rb") as stream:
                        cold2 = cold._is_cold2(stream)
                        info = level_index_cold(stream)
                    with out.open("rb") as stream:
                        files = decode_cold(stream)
                    legacy_l4_payload = level in ("L4", "L5") and not cold2
                    self.assertEqual(INDEX_PATH in files, legacy_l4_payload)
                    self.assertEqual(GRAPH_PATH in files, level == "L5" and not cold2)
                    if level == "L3":
                        self.assertIsNone(info["schema"])
                    else:
                        self.assertEqual(
                            info["schema"], STRUCTURE_V2_SCHEMA if cold2 else SCHEMA,
                        )
                        self.assertEqual(info["level"], "L4")
                        cmd = subprocess.run(
                            [sys.executable, str(bundled), "symbols", str(out), "delete_profile"],
                            capture_output=True, text=True,
                        )
                        self.assertEqual(cmd.returncode, 0, cmd.stderr)
                        report = json.loads(cmd.stdout)
                        if cold2:
                            self.assertIsNone(report["total"])
                            self.assertFalse(report["total_enumerated"])
                            self.assertEqual(report["returned"], 1)
                        else:
                            self.assertEqual(report["total"], 1)
                    if level == "L5":
                        if cold2:
                            with out.open("rb") as stream:
                                root = cold_codec_v2.Reader(stream).root
                            self.assertEqual(root["graph_index"]["schema"], GRAPH_V2_SCHEMA)
                            self.assertEqual(root["context_index"]["schema"], CONTEXT_V2_SCHEMA)
                        else:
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
                        relations = result["edges"] if cold2 else result["relations"]
                        calls = [edge for edge in relations if edge["relation"] == "calls"]
                        self.assertTrue(any(
                            edge["resolution"] == "resolved"
                            and edge["target_node"]["qualified_name"] == "b.py.helper"
                            for edge in calls
                        ))
                        if level == "L5":
                            cmd = subprocess.run(
                                [sys.executable, str(bundled), "context", str(out), "delete_profile",
                                 "--output-bytes", "65536"],
                                capture_output=True, text=True,
                            )
                            self.assertEqual(cmd.returncode, 0, cmd.stderr)
                            context = json.loads(cmd.stdout)
                            if cold2:
                                self.assertEqual(context["operation"], "context")
                                self.assertEqual(context["completeness"], "NOT_GUARANTEED")
                            else:
                                self.assertEqual(context["schema"], "DUMP-COLD-L5-CONTEXT-RESULT/1")
                            self.assertTrue(any(
                                item.get("path") == "pkg/a.py"
                                and (bool(item.get("lines")) if cold2 else item.get("type") == "excerpt")
                                for item in context["items"]
                            ))

    def test_selector_exposes_l3_l4_l5_with_l5_default(self):
        self.assertEqual(gui.DEFAULT_COLD_LEVEL, "L5")
        self.assertEqual(DEFAULT_LEVEL, "L5")
        self.assertEqual(len(gui.COLD_LEVEL_OPTIONS), 5)
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[0].startswith("ONE — Compact archive"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[1].startswith("TWO — Compact archive"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[2].startswith("L3 — Selective Navigation & Token Budget"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[3].startswith("L4 — Structural Indexing"))
        self.assertTrue(gui.COLD_LEVEL_OPTIONS[4].startswith("L5 — Indexed Code Intelligence & Context Retrieval"))
        for index, level in enumerate(("ONE", "TWO", "L3", "L4", "L5")):
            self.assertEqual(gui.normalize_cold_level(gui.COLD_LEVEL_OPTIONS[index]), level)
        self.assertEqual(gui.normalize_cold_level("L6"), "L5")
        self.assertEqual(gui.normalize_cold_level("L6 — Task-Oriented Context Retrieval"), "L5")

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
        self.assertEqual(captured["initialfile"], "DumpIt_COLD_L5_decoder.txt")

    def test_reserved_metadata_paths_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            from dumpit_tool.cold_levels import CONTEXT_INDEX_PATH, CONTEXT_PREFIX
            for reserved in (INDEX_PATH, GRAPH_PATH, CONTEXT_INDEX_PATH, CONTEXT_PREFIX + "part.bin"):
                with self.subTest(reserved=reserved):
                    out = Path(folder) / "out.cold"
                    with self.assertRaisesRegex(ValueError, "Reserved"):
                        gui._write_cold_dump_atomic(out, {reserved: b"data"}, cold_level="L5")
                    self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
