"""Product integration and reliability tests for DUMP-COLD-LARGE-01-E."""
from __future__ import annotations

import configparser
import io
import json
import os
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
from dumpit_tool import cold_codec as cold
from dumpit_tool import cold_codec_v2 as cold2
from dumpit_tool import export_runtime as xrt
from dumpit_tool.cold_payloads import FilePayload


SOURCES = {
    "pkg/a.py": b"from pkg.b import helper\n\ndef run():\n    return helper()\n",
    "pkg/b.py": b"def helper():\n    return 17\n",
    "docs/readme.txt": b"Run the helper example.\r\nSecond line.\r\n",
}


class ColdProductIntegrationETests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def _archive(self, level: str, name: str | None = None) -> Path:
        target = self.base / (name or f"source-{level}.cold")
        gui._write_cold_dump_atomic(target, SOURCES, cold_level=level)
        return target

    def test_gui_levels_are_cold2_with_expected_indexes_and_source_identity(self):
        expected = {
            "L3": ("0.5.0", None, None, None),
            "L4": ("0.6.0", "DUMP-COLD-L4-STRUCTURE/2", None, None),
            "L5": (
                "0.10.0", "DUMP-COLD-L4-STRUCTURE/2",
                "DUMP-COLD-L5-PARTITIONED-DEPENDENCY-GRAPH/5",
                "DUMP-COLD-L5-CONTEXT-INDEX/3",
            ),
        }
        for level, (decoder_min, structure, graph, context) in expected.items():
            with self.subTest(level=level):
                archive = self._archive(level)
                with archive.open("rb") as stream:
                    self.assertEqual(stream.read(len(cold2.MAGIC)), cold2.MAGIC)
                    stream.seek(0)
                    root = cold2.Reader(stream).root
                    self.assertEqual(root["level"], level)
                    self.assertEqual(root["decoder_min"], decoder_min)
                    self.assertEqual(root.get("structure_index", {}).get("schema"), structure)
                    self.assertEqual(root.get("graph_index", {}).get("schema"), graph)
                    self.assertEqual(root.get("context_index", {}).get("schema"), context)
                    stream.seek(0)
                    self.assertEqual(cold.verify_cold(stream)["integrity"], "VERIFIED")
                    stream.seek(0)
                    self.assertEqual(cold.decode_cold(stream), SOURCES)
                sidecar = gui.cold_decoder_sidecar_path(archive)
                self.assertTrue(sidecar.is_file())
                decoded_info = subprocess.run(
                    [sys.executable, str(sidecar), "info", str(archive)],
                    capture_output=True, timeout=30,
                )
                self.assertEqual(decoded_info.returncode, 0, decoded_info.stderr)
                self.assertEqual(json.loads(decoded_info.stdout)["header"]["level"], level)

    def test_stream_reader_matches_resident_decode_for_cold1_and_cold2(self):
        legacy = self.base / "legacy.cold"
        with legacy.open("wb") as stream:
            cold.write_cold(SOURCES, stream)
        legacy_aliases = self.base / "legacy-aliases.cold"
        alias_sources = dict(SOURCES)
        alias_sources["docs/copy.txt"] = SOURCES["docs/readme.txt"]
        with legacy_aliases.open("wb") as stream:
            cold.write_cold(alias_sources, stream)
        with legacy_aliases.open("rb") as stream:
            index = cold._Decoder(stream).validate_structure()
            self.assertIn(3, index.logical_kinds)
        archives = [
            legacy, legacy_aliases,
            self._archive("L3"), self._archive("L4"), self._archive("L5"),
        ]
        for archive in archives:
            with self.subTest(archive=archive.name), archive.open("rb") as stream:
                expected = cold.decode_cold(stream)
                stream.seek(0)
                reader = cold.StreamReader(stream)
                catalog = {path: (size, sha) for path, size, sha in reader.files()}
                self.assertEqual(set(catalog), set(expected))
                for path, data in expected.items():
                    self.assertEqual(catalog[path][0], len(data))
                    self.assertEqual(b"".join(reader.iter_file(path)), data)

    def test_forced_import_spool_and_lazy_diff_preserve_bytes(self):
        first = self._archive("L5", "first.cold")
        changed = dict(SOURCES)
        changed["pkg/b.py"] = b"def helper():\n    return 18\n"
        second = self.base / "second.cold"
        gui._write_cold_dump_atomic(second, changed, cold_level="L5")
        with mock.patch.object(gui, "COLD_STREAM_RESIDENT_BYTES", 1):
            plan = gui.build_dump_import_plan(
                dump_path=first, target_root=self.base / "imported", overwrite_existing=False,
            )
            self.addCleanup(plan.close)
            self.assertTrue(any(entry.spooled_path is not None for entry in plan.entries))
            result = gui.execute_dump_import_plan(
                plan, overwrite_existing=False, backup_overwritten=False,
            )
            self.assertEqual(result.created, len(SOURCES))
            for path, data in SOURCES.items():
                self.assertEqual((self.base / "imported" / path).read_bytes(), data)

        diff = gui.load_dump_diff(first, second)
        self.addCleanup(diff.close)
        self.assertEqual(diff.modified, ["pkg/b.py"])
        self.assertEqual(diff.unchanged, ["docs/readme.txt", "pkg/a.py"])
        self.assertIsInstance(diff.old.files, gui.SpooledDumpFiles)
        patch = gui.build_unified_patch(diff)
        self.assertIn("-    return 17", patch)
        self.assertIn("+    return 18", patch)
        temporary_paths = [Path(snapshot.temporary.name) for snapshot in (diff.old, diff.new)]
        diff.close()
        diff.close()
        for path in temporary_paths:
            self.assertFalse(path.exists())

    def test_diff_failure_closes_the_already_opened_snapshot(self):
        first = self._archive("L3", "diff-first.cold")
        second = self.base / "diff-second.cold"
        real_load = gui._load_dump_snapshot
        opened = []

        def load_then_fail(path):
            if path == first:
                snapshot = real_load(path)
                opened.append(snapshot)
                return snapshot
            raise ValueError("simulated second archive failure")

        with mock.patch.object(gui, "_load_dump_snapshot", new=load_then_fail):
            with self.assertRaisesRegex(ValueError, "simulated second archive failure"):
                gui.load_dump_diff(first, second)
        self.assertEqual(len(opened), 1)
        self.assertIsNone(opened[0].temporary)

    def test_mutation_cancel_and_enospc_preserve_previous_publication(self):
        for level in ("L3", "L5"):
            with self.subTest(level=level, condition="mutation"):
                source = self.base / f"mutable-{level}.py"
                source.write_bytes(SOURCES["pkg/a.py"])
                output = self.base / f"mutable-{level}.cold"
                output.write_bytes(b"previous")
                payload = FilePayload(source)
                source.write_bytes(b"def changed():\n    return 99\n")
                with self.assertRaises(ValueError):
                    gui._write_cold_dump_atomic(
                        output, {"mutable.py": payload}, cold_level=level,
                    )
                self.assertEqual(output.read_bytes(), b"previous")

            with self.subTest(level=level, condition="cancel"):
                source = self.base / f"cancel-{level}.py"
                source.write_bytes(SOURCES["pkg/a.py"])
                output = self.base / f"cancel-{level}.cold"
                output.write_bytes(b"previous")
                token = threading.Event()

                def cancel_at_serialization(event):
                    if event.phase == "archive_serialization" and event.event_type == "PHASE_STARTED":
                        token.set()

                observer = xrt.ExportObserver(
                    callback=cancel_at_serialization, cancel_token=token,
                )
                with self.assertRaises(xrt.ExportCancelled):
                    gui.export_to_file(
                        self.base, output, set(), [source.name], False, False,
                        compression="cold", cold_level=level, observer=observer,
                    )
                self.assertEqual(output.read_bytes(), b"previous")

            with self.subTest(level=level, condition="ENOSPC"):
                output = self.base / f"enospc-{level}.cold"
                output.write_bytes(b"previous")
                with mock.patch.object(
                    cold2, "_compress", side_effect=OSError(28, "No space left on device"),
                ):
                    with self.assertRaises(OSError):
                        gui._write_cold_dump_atomic(output, SOURCES, cold_level=level)
                self.assertEqual(output.read_bytes(), b"previous")
                self.assertEqual(list(self.base.glob(f".{output.name}.*.tmp")), [])

    def test_batch_jobs_and_profiles_keep_selected_level(self):
        root = self.base / "project"
        root.mkdir()
        for path, data in SOURCES.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for level in ("L3", "L4", "L5"):
            with self.subTest(level=level):
                output = self.base / f"job-{level}.cold"
                job = xrt.ExportJob(
                    job_id=level, project_root=root, output_path=output,
                    profile_name="Profile", include_patterns=("*",),
                    exclude_dirs=frozenset(), exclude_files=frozenset({gui.canon_path(output)}),
                    skip_binary=False, header_full_path=False,
                    export_format=gui.EXPORT_FORMAT_STANDARD,
                    compression=gui.EXPORT_COMPRESSION_COLD, zip_level=6,
                    cold_level=level, add_timestamp=False, keep_old=0,
                    keep_original_extension=False,
                )
                result = gui._execute_export_job(job, xrt.ExportObserver())
                self.assertEqual(result.included, len(SOURCES))
                with output.open("rb") as stream:
                    self.assertEqual(cold2.Reader(stream).root["level"], level)

        app = object.__new__(gui.DumpItApp)
        output = self.base / "profile.cold"
        app._read_profile_settings = lambda name: (
            root, output, ["*"], set(), False, False, False, 0,
            gui.EXPORT_FORMAT_STANDARD,
        )
        app._read_profile_compression = lambda name: (gui.EXPORT_COMPRESSION_COLD, 6)
        app._profile_section = lambda name: "Profile"
        app._sec_ci = lambda name: name
        app._cp = configparser.ConfigParser()
        app._cp["Profile"] = {"cold_keep_extension": "false", "cold_level": "L5"}
        job = app._capture_batch_export_job("Profile")
        self.assertEqual(job.cold_level, "L5")
        self.assertEqual(job.compression, gui.EXPORT_COMPRESSION_COLD)

    def test_automatic_sidecar_is_excluded_and_decoder_failure_is_fail_closed(self):
        root = self.base / "sidecar-project"
        root.mkdir()
        for path, data in SOURCES.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        output = root / "export_L5.cold"
        job = xrt.ExportJob(
            job_id="sidecar", project_root=root, output_path=output,
            profile_name="Profile", include_patterns=("*",),
            exclude_dirs=frozenset(), exclude_files=frozenset({gui.canon_path(output)}),
            skip_binary=False, header_full_path=False,
            export_format=gui.EXPORT_FORMAT_STANDARD,
            compression=gui.EXPORT_COMPRESSION_COLD, zip_level=6,
            cold_level="L5", add_timestamp=False, keep_old=0,
            keep_original_extension=False,
        )
        for _ in range(2):
            result = gui._execute_export_job(job, xrt.ExportObserver())
            self.assertEqual(result.included, len(SOURCES))
            self.assertEqual(gui._read_cold_files(output), SOURCES)
        sidecar = gui.cold_decoder_sidecar_path(output)
        previous_archive = output.read_bytes()
        previous_decoder = sidecar.read_bytes()
        with mock.patch.object(
            gui, "export_cold_decoder_bundle", side_effect=OSError(28, "No space left on device"),
        ):
            with self.assertRaises(OSError):
                gui._write_cold_dump_atomic(output, SOURCES, cold_level="L5")
        self.assertEqual(output.read_bytes(), previous_archive)
        self.assertEqual(sidecar.read_bytes(), previous_decoder)
        self.assertEqual(list(root.glob(f".{output.name}.*.tmp")), [])

    def test_cancel_after_sidecar_commit_preserves_readable_previous_archive(self):
        output = self._archive("L3", "previous-L3.cold")
        previous_archive = output.read_bytes()
        token = threading.Event()
        real_export = gui.export_cold_decoder_bundle

        def export_then_cancel(path, *, cold_level=None):
            real_export(path, cold_level=cold_level)
            token.set()

        observer = xrt.ExportObserver(cancel_token=token)
        with mock.patch.object(gui, "export_cold_decoder_bundle", new=export_then_cancel):
            with self.assertRaises(xrt.ExportCancelled):
                gui._write_cold_dump_atomic(output, SOURCES, cold_level="L5", observer=observer)
        self.assertEqual(output.read_bytes(), previous_archive)
        sidecar = gui.cold_decoder_sidecar_path(output)
        verified = subprocess.run(
            [sys.executable, str(sidecar), "verify", str(output)],
            capture_output=True, timeout=30,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_universal_decoder_export_reads_each_level_without_project_import(self):
        decoder = self.base / "decoder.txt"
        gui.export_cold_decoder_bundle(decoder, cold_level="L5")
        for level in ("L3", "L4", "L5"):
            archive = self._archive(level)
            with self.subTest(level=level):
                for operation in ("info", "verify"):
                    result = subprocess.run(
                        [sys.executable, str(decoder), operation, str(archive)],
                        capture_output=True, timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report.get("format", "DUMP-COLD/2"), "DUMP-COLD/2")
                extracted = subprocess.run(
                    [sys.executable, str(decoder), "extract", str(archive), "pkg/b.py"],
                    capture_output=True, timeout=30,
                )
                self.assertEqual(extracted.returncode, 0, extracted.stderr)
                self.assertEqual(extracted.stdout, SOURCES["pkg/b.py"])


if __name__ == "__main__":
    unittest.main()
