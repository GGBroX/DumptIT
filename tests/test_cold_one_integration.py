"""Focused COLD-ONE integration tests against DumpIt's productive export route."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import threading
import unittest

import exporter_gui as gui
from dumpit_tool.cold_one import Reader, pack_sources
from dumpit_tool.export_runtime import ExportCancelled, ExportObserver


class ColdOneIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "project"
        self.root.mkdir()
        (self.root / "nested").mkdir()
        (self.root / "a.py").write_bytes(b'def main():\r\n    return "alpha"\r\n')
        (self.root / "nested" / "manual.md").write_bytes('## Titolo\nArticolo 12\n'.encode('utf-8'))
        (self.root / "binary.bin").write_bytes(b'\x00\xff\xfe')
        (self.root / "exclude.log").write_bytes(b'do not index\n')
        self.output = Path(self.temp.name) / "out_ONE.txt.cold"

    def tearDown(self):
        self.temp.cleanup()

    def run_export(self, observer=None, skip_binary=False):
        return gui.export_to_file(
            root=self.root,
            out_path=self.output,
            exclude_dirs=set(),
            patterns=["*.py", "*.md", "*.bin"],
            skip_binary=skip_binary,
            header_full_path=False,
            compression="cold",
            cold_level="ONE",
            observer=observer,
        )

    def test_roundtrip_filter_paths_and_decoder(self):
        count, skipped = self.run_export()
        self.assertEqual(count, 3)
        self.assertFalse(gui.cold_decoder_sidecar_path(self.output).exists())
        with Reader(self.output) as r:
            self.assertTrue(r.verify_all()["verified"])
            self.assertEqual(sorted(r.files), ["a.py", "binary.bin", "nested/manual.md"])
            for path in r.files:
                expected = (self.root / path).read_bytes()
                self.assertEqual(b"".join(r.iter_file(path)), expected)
                self.assertEqual(r.files[path]["sha256"], hashlib.sha256(expected).hexdigest())
        decoder = self.output.with_name("decoder.txt")
        gui.export_cold_decoder_bundle(decoder, cold_level="ONE")
        self.assertIn('COLD-ONE/0', decoder.read_text(encoding='utf8'))
        result = subprocess.run(
            [sys.executable, str(decoder), 'info', str(self.output)],
            check=True, capture_output=True, text=True,
        )
        self.assertEqual(json.loads(result.stdout)['file_count'], 3)
        self.assertEqual(gui._read_cold_files(self.output)["a.py"], (self.root / "a.py").read_bytes())

    def test_import_diff_readback(self):
        self.run_export(skip_binary=True)
        snapshot = gui._load_dump_snapshot(self.output)
        try:
            self.assertEqual(len(snapshot.files), 2)
            self.assertEqual(snapshot.identities['a.py'][0], (self.root / 'a.py').stat().st_size)
        finally:
            snapshot.close()
        plan = gui.build_dump_import_plan(
            dump_path=self.output, target_root=Path(self.temp.name) / "imported",
            overwrite_existing=False,
        )
        self.assertEqual(len(plan.entries), 2)
        # Import uses spooled payloads; do not mutate a real project here.
        if plan.temporary is not None:
            plan.temporary.cleanup()

    def test_determinism_against_pack_sources(self):
        self.run_export()
        mirror = Path(self.temp.name) / 'mirror.cold'
        data = {rel: (self.root / rel).read_bytes() for rel in ('a.py', 'binary.bin', 'nested/manual.md')}
        with mirror.open('w+b') as out:
            pack_sources(data, out)
        self.assertEqual(self.output.read_bytes(), mirror.read_bytes())

    def test_cancel_before_publication(self):
        for i in range(70):
            (self.root / f'c{i:03d}.py').write_text('pass\n', encoding='utf8')
        token = threading.Event()
        def callback(event):
            if event.phase == 'cold_one_blocks' and event.completed_units and event.completed_units >= 32:
                token.set()
        observer = ExportObserver(callback=callback, cancel_token=token)
        with self.assertRaises(ExportCancelled):
            self.run_export(observer=observer)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.output.parent.glob('.*.tmp')), [])

    def test_filename_and_profile_compatibility(self):
        self.assertEqual(gui.normalize_cold_level('ONE — Compact archive, on-demand navigation'), 'ONE')
        stamped = gui.resolve_export_output_path(
            self.root, str(self.root / 'project.txt'), True,
            export_format='llm', compression='cold', cold_level='ONE',
        )
        self.assertTrue(stamped.name.endswith('_ONE.txt.cold'))
        self.assertTrue(gui.timestamped_output_regex(stamped).match(stamped.name))
        self.assertEqual(gui.normalize_cold_level('L5'), 'L5')


if __name__ == '__main__':
    unittest.main()
