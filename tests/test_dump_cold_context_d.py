"""Local L5-D checks: exact-byte paged continuation and indexed coverage."""
from __future__ import annotations

import io
import subprocess
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dumpit_tool.cold_codec import context_cold, encode_cold, ColdArchiveError, graph_cold
from dumpit_tool.cold_structure import build_structure_index
from dumpit_tool.cold_graph import build_dependency_graph
from dumpit_tool.cold_search import build_context_index
from dumpit_tool.cold_levels import INDEX_PATH, GRAPH_PATH
from dumpit_tool.cold_codec import _navigation_json_output


class L5ContextContinuationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {
            f"jobs/worker_{n:03d}.py": (
                f"def worker_lifecycle_{n}():\n    return 'worker lifecycle {n}'\n"
            ).encode('utf-8') for n in range(33)
        }
        cls.sources['data.bin'] = b'\x00\xff'
        structure = build_structure_index(cls.sources)
        graph = build_dependency_graph(cls.sources, structure)
        cls.tmp = tempfile.TemporaryDirectory()
        payloads, _ = build_context_index(cls.sources, structure, graph, Path(cls.tmp.name))
        cls.payloads = {**cls.sources, INDEX_PATH: structure, GRAPH_PATH: graph, **payloads}
        cls.archive = encode_cold(cls.payloads, method='zlib', decoder_min='0.4.0')
        cls.archive_path = Path(cls.tmp.name) / 'l5d.cold'
        cls.archive_path.write_bytes(cls.archive)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def query(self, task='worker', **kwargs):
        return context_cold(io.BytesIO(self.archive), task, depth=0, **kwargs)

    def test_candidate_windows_are_reachable_and_byte_bounded(self):
        pages = []
        cursor = None
        seen = []
        for _ in range(1000):
            page = self.query(cursor=cursor, limit=20, output_bytes=64000)
            self.assertLessEqual(len(_navigation_json_output(page)), 64000)
            self.assertEqual(page['coverage']['semantic_completeness'], 'NOT_GUARANTEED')
            self.assertEqual(page['selection']['direct_candidates_total'], 33)
            self.assertEqual(page['resources']['source_bytes_extracted'], page['selection']['source_bytes_extracted'])
            self.assertIn('index_chunks_read', page['resources'])
            self.assertIn('index_bytes_read', page['resources'])
            self.assertLessEqual(page['resources']['source_files_extracted'], 32)
            pages.append(page)
            seen.extend(item['path'] for item in page['items'] if item['type'] == 'excerpt'
                        and item.get('priority_tier') == 'DIRECT_TASK_MATCH')
            if page['complete']:
                self.assertIsNone(page['next_cursor'])
                break
            cursor = page['next_cursor']
            self.assertTrue(cursor.startswith('l5c2:'))
        else:
            self.fail('L5 context candidate pagination did not terminate')
        self.assertEqual(set(seen), set(self.sources) - {'data.bin'})
        self.assertEqual(len(seen), len(set(seen)))
        self.assertGreaterEqual(len(pages), 3)
        self.assertTrue(any(page['selection']['direct_candidates_pending'] > 0 for page in pages))
        self.assertEqual(pages[-1]['coverage']['query_exploration_coverage'], 'WINDOW_PROCESSED')
        self.assertEqual(pages[-1]['output']['complete'], True)

    def test_cursor_binding_canonicality_and_request_options(self):
        first = self.query(limit=1)
        cursor = first['next_cursor']
        self.assertIsNotNone(cursor)
        self.assertEqual(self.query(cursor=cursor, limit=1), self.query(cursor=cursor, limit=1))
        with self.assertRaises(ColdArchiveError):
            self.query('controller', cursor=cursor)
        with self.assertRaises(ColdArchiveError):
            self.query(cursor=cursor, direction='inbound')
        with self.assertRaises(ColdArchiveError):
            self.query(cursor=cursor, max_bytes=1024)
        with self.assertRaises(ColdArchiveError):
            self.query(cursor=cursor, max_postings=10000)
        with self.assertRaises(ColdArchiveError):
            self.query(cursor=cursor[:-1] + ('A' if cursor[-1] != 'A' else 'B'))
        with self.assertRaises(ColdArchiveError):
            self.query(cursor=cursor, offset=1)
        with self.assertRaises(ColdArchiveError):
            graph_cold(io.BytesIO(self.archive), 'jobs/worker_000.py', cursor=cursor)

    def test_source_read_budget_is_reported_without_false_completeness(self):
        first = self.query(max_bytes=1, output_bytes=64000)
        self.assertEqual(first['resources']['source_bytes_extracted'], 0)
        self.assertGreater(first['resources']['source_files_budget_skipped'], 0)
        self.assertTrue(first['coverage']['source_read_budget_exhausted'])
        self.assertIn('source_read_budget', first['selection']['omission_counts'])
        self.assertIsNotNone(first['next_cursor'])
        self.assertFalse(first['complete'])

    def test_reject_budget_too_small_for_context_envelope(self):
        with self.assertRaises(ColdArchiveError):
            self.query(output_bytes=1024)

    def test_standalone_cursor_output_matches_integrated(self):
        from dumpit_tool.cold_decoder_text import DECODER_TEXT
        standalone = Path(self.tmp.name) / 'DumpIt_COLD_L5_D_decoder.txt'
        standalone.write_text(DECODER_TEXT, encoding='utf-8', newline='\n')
        first = self.query(output_bytes=64000, limit=1)
        cursor = first['next_cursor']
        arguments = ['context', str(self.archive_path), 'worker', '--depth', '0',
                     '--limit', '10', '--max-source-bytes', '65536',
                     '--max-postings', '100000', '--output-bytes', '64000']
        # Obtain a cursor bound to identical options in the two implementations.
        first = self.query(output_bytes=64000, limit=1,
                           max_bytes=65536, max_postings=100000)
        # Page size itself does not change cursor identity.
        arguments += ['--cursor', first['next_cursor']]
        expected = self.query(output_bytes=64000, limit=10,
                              max_bytes=65536, max_postings=100000,
                              cursor=first['next_cursor'])
        process = subprocess.run([sys.executable, str(standalone), *arguments],
                                 capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, _navigation_json_output(expected))

    def test_index_work_limit_is_explicit_not_a_partial_match(self):
        with self.assertRaisesRegex(ValueError, "postings work budget exceeded"):
            self.query(max_postings=1)
        page = self.query(max_postings=100000)
        self.assertGreater(page['resources']['index_postings_seen'], 1)
        self.assertEqual(page['resources']['postings_work_budget'], 100000)


if __name__ == '__main__':
    unittest.main()
