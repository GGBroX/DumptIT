"""Historical COLD/1 L5 product compatibility and standalone tests."""
from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import exporter_gui as gui
from dumpit_tool import cold_codec as cold
from dumpit_tool.cold_levels import INDEX_PATH, GRAPH_PATH, CONTEXT_INDEX_PATH
from dumpit_tool.cold_structure import build_structure_index
from dumpit_tool.cold_graph import build_dependency_graph
from tests.cold_legacy_fixtures import write_legacy_l5_fixture


SOURCES = {
    'pkg/worker.py': b'from pkg.helpers import execute\ndef worker_lifecycle():\n    return execute()\n',
    'pkg/helpers.py': b'def execute():\n    return 17\n',
    'docs/README.md': b'Worker lifecycle configuration and runtime\n',
}


class ProductL5AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.archive_path = self.base / 'source_L5.txt.cold'
        write_legacy_l5_fixture(self.archive_path, SOURCES)
        self.data = self.archive_path.read_bytes()

    def test_export_contains_required_index_and_original_sources(self):
        with io.BytesIO(self.data) as stream:
            self.assertEqual(cold.info_cold(stream)['header']['decoder_min'], '0.4.0')
            verified = cold.verify_cold(stream)
            self.assertEqual(verified['verification_scope'], 'FULL')
            files = cold.decode_cold(stream)
        self.assertIn(CONTEXT_INDEX_PATH, files)
        self.assertIn(GRAPH_PATH, files)
        self.assertIn(INDEX_PATH, files)
        for path, content in SOURCES.items():
            self.assertEqual(files[path], content)
        self.assertNotIn(b'legacy engine until phase C', self.data)

    def test_modern_graph_only_archive_is_not_misrouted_to_legacy(self):
        structure = build_structure_index(SOURCES)
        graph = build_dependency_graph(SOURCES, structure)
        missing = cold.encode_cold({**SOURCES, INDEX_PATH: structure, GRAPH_PATH: graph},
                                   decoder_min='0.4.0')
        with self.assertRaisesRegex(cold.ColdArchiveError, 'mandatory context index'):
            cold.verify_cold(io.BytesIO(missing))
        with self.assertRaisesRegex(cold.ColdArchiveError, 'mandatory context index'):
            cold.context_cold(io.BytesIO(missing), 'worker')
        historical = cold.encode_cold({**SOURCES, INDEX_PATH: structure,
                                       GRAPH_PATH: graph}, decoder_min='0.3.0')
        self.assertEqual(cold.verify_cold(io.BytesIO(historical))['verification_scope'], 'FULL')
        self.assertEqual(cold.context_cold(io.BytesIO(historical), 'worker')['operation'], 'context')

    def test_full_verify_rejects_stale_l4_source_inventory(self):
        files = cold.decode_cold(io.BytesIO(self.data))
        files['pkg/helpers.py'] = b'def execute():\n    return 99\n'
        altered = cold.encode_cold(files, decoder_min='0.4.0')
        with self.assertRaisesRegex(ValueError, 'does not match the archive source inventory'):
            cold.verify_cold(io.BytesIO(altered))

    def test_exact_source_path_avoids_corpus_wide_postings_and_source_reads(self):
        result = cold.context_cold(io.BytesIO(self.data), 'pkg/worker.py', depth=0,
                                   output_bytes=65536)
        self.assertEqual(result['selection']['direct_candidates_total'], 1)
        self.assertEqual(result['resources']['index_postings_seen'], 0)
        self.assertEqual(result['resources']['source_files_extracted'], 1)
        self.assertEqual(result['resources']['source_bytes_extracted'], len(SOURCES['pkg/worker.py']))
        self.assertTrue(any(x.get('path') == 'pkg/worker.py' and x['type'] == 'excerpt'
                            for x in result['items']))

    def test_indexed_result_cli_and_standalone_are_equivalent(self):
        from dumpit_tool.cold_decoder_text import DECODER_TEXT
        standalone = self.base / 'DumpIt_COLD_L5_decoder.txt'
        gui.export_cold_decoder_bundle(standalone)
        self.assertEqual(standalone.read_text('utf8'), DECODER_TEXT)
        arguments = ['context', str(self.archive_path), 'worker', '--depth', '1',
                     '--output-bytes', '65536', '--max-source-bytes', '65536']
        integrated = subprocess.run([sys.executable, '-m', 'dumpit_tool.cold_codec', *arguments],
                                    capture_output=True, timeout=30)
        external = subprocess.run([sys.executable, str(standalone), *arguments],
                                  capture_output=True, timeout=30)
        self.assertEqual(integrated.returncode, 0, integrated.stderr)
        self.assertEqual(external.returncode, 0, external.stderr)
        self.assertEqual(integrated.stdout, external.stdout)
        result = json.loads(external.stdout)
        self.assertEqual(result['schema'], 'DUMP-COLD-L5-CONTEXT-RESULT/1')
        self.assertEqual(result['implementation'], 'PRECOMPUTED_INDEX_SELECTIVE_RETRIEVAL')
        self.assertTrue(any(x.get('path') == 'pkg/worker.py' and x['type'] == 'excerpt'
                            for x in result['items']))
        verify = subprocess.run([sys.executable, str(standalone), 'verify', str(self.archive_path)],
                                capture_output=True, timeout=30)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads(verify.stdout)['verification_scope'], 'FULL')


if __name__ == '__main__':
    unittest.main()
