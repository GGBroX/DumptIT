"""Focused checks for the unique COLD export and its embedded decoder."""
import hashlib
import inspect
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

import exporter_gui as gui
from dumpit_tool import cold_one
from dumpit_tool.cold_one import Reader, ArchiveError, pack_sources, matches


class FullScan:
    def __init__(self, reader):
        self.reader = reader
        self.files = reader.files
    def iter_file(self, *a, **kw):
        return self.reader.iter_file(*a, **kw)
    def index_candidates(self, query):
        return None


class UnifiedColdTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.sources = {
            'docs/manual.al': (b'codeunit 50100 "X"\n' + b'foo_bar\n'*256),
            'code/eng.py': b'def work():\n    return "launchTime"\n',
            'long.txt': b'X'*1000 + b'Needle' + b'X'*1000 + b'\n',
            'empty': b'',
        }
        self.archive = self.root / 'sources.cold'
        with self.archive.open('w+b') as out:
            self.report = pack_sources(self.sources, out)

    def test_self_executable_roundtrip_and_budget(self):
        self.assertLessEqual(self.archive.stat().st_size, 2*self.report['one_bytes'])
        with zipfile.ZipFile(self.archive) as zf:
            self.assertIn('__main__.py', zf.namelist())
            self.assertNotIn('index/terms.xz', zf.namelist())
            meta = json.loads(zf.read('manifest.json'))
            self.assertEqual(meta['format'], 'COLD/1')
            self.assertEqual(hashlib.sha256(zf.read('__main__.py')).hexdigest(), meta['decoder_sha256'])
        with Reader(self.archive) as reader:
            self.assertTrue(reader.verify_all()['verified'])
            for path, data in self.sources.items():
                self.assertEqual(b''.join(reader.iter_file(path)), data)
            for term in ('launchTime', 'foo_bar', 'Needle', 'nonexistent', 'x'*100):
                with self.subTest(term=term):
                    self.assertEqual(matches(reader, term, limit=1000),
                                     matches(FullScan(reader), term, limit=1000))
        for command in (('info',), ('verify',), ('find', 'launchTime'),
                        ('lines', 'code/eng.py', '--start', '1', '--end', '2')):
            with self.subTest(command=command):
                run = subprocess.run([sys.executable, str(self.archive), *command],
                                     capture_output=True, check=True, text=True)
                self.assertTrue(json.loads(run.stdout))

    def test_decoder_tamper_detected(self):
        broken = self.root / 'decoder_corrupt.cold'
        with zipfile.ZipFile(self.archive) as src, zipfile.ZipFile(broken,'w') as dst:
            for item in src.infolist():
                data=src.read(item.filename)
                if item.filename=='__main__.py':data+=b'\n# tampered\n'
                dst.writestr(item,data)
        with self.assertRaises(ArchiveError):
            Reader(broken)

    def test_index_corruption_detected_by_verify(self):
        with self.archive.open('w+b') as out, mock.patch.object(cold_one,'BLOOM_MIN_BLOCKS',1):
            self.assertTrue(pack_sources(self.sources,out)['bloom_indexed'])
        broken=self.root/'index_corrupt.cold'
        with zipfile.ZipFile(self.archive) as src,zipfile.ZipFile(broken,'w') as dst:
            for item in src.infolist():
                data=src.read(item.filename)
                if item.filename=='index/bloom.z':data=data[:-1]+bytes([data[-1]^1])
                dst.writestr(item,data)
        with Reader(broken) as reader:
            with self.assertRaises((ArchiveError,ValueError)):
                reader.verify_all()

    def test_gui_has_no_decoder_button_or_level_and_single_output(self):
        source=inspect.getsource(gui.DumpItApp._build_export_tab)
        self.assertNotIn('Export decoder', source)
        self.assertNotIn('COLD level', source)
        resolved=gui.resolve_export_output_path(self.root,str(self.root/'file.txt'),False,
                                               'llm','cold')
        self.assertTrue(resolved.name.endswith('_LLM.txt.cold'))
        self.assertNotIn('_L5',resolved.name)
        self.assertNotIn('_TWO',resolved.name)
        source_root=self.root/'sources';source_root.mkdir()
        (source_root/'alpha.al').write_bytes(b'table 50100 Example\n')
        output=self.root/'gui_export.cold'
        included, skipped = gui.export_to_file(
            root=source_root,out_path=output,exclude_dirs=set(),patterns=['*.al'],
            skip_binary=False,header_full_path=False,compression='cold')
        self.assertEqual((included,skipped),(1,0))
        self.assertEqual(gui._read_cold_files(output)['alpha.al'], b'table 50100 Example\n')
        with gui._open_verified_cold_stream(output)[0] as stream:
            self.assertTrue(stream.verify_all()['verified'])

    def test_old_formats_rejected(self):
        old=self.root/'old.cold'
        with zipfile.ZipFile(old,'w') as zf:
            zf.writestr('manifest.json',json.dumps({'format':'COLD-ONE/0','files':[],'blocks':[]}))
        with self.assertRaises(ArchiveError):Reader(old)
        with self.assertRaises(ArchiveError):gui._read_cold_files(old)


if __name__=='__main__':
    unittest.main()
