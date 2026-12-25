"""DUMP-COLD-01-C decode, Import and Diff tests, standard library only."""

from __future__ import annotations

import hashlib
import io
import os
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


def _stream(archive: bytes) -> io.BytesIO:
    return io.BytesIO(archive)


def _wrapped(data: bytes) -> bytes:
    output = io.BytesIO()
    cold._write_b85_wrapped(output, data)
    return output.getvalue()


def _literal_segment(record_id: int, data: bytes) -> dict[str, object]:
    encoded = cold._encoded_length(len(data))
    return {
        "type": "segment",
        "id": record_id,
        "offset": 0,
        "stored_bytes": encoded + (encoded + 1023) // 1024,
        "encoded_bytes": encoded,
        "compressed_bytes": len(data),
        "method": "literal",
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _file_record(record_id: int, path: str, segments: list[int], data: bytes) -> dict[str, object]:
    return {
        "type": "file",
        "id": record_id,
        "path": path,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "segments": segments,
    }


def _shared_archive() -> tuple[bytes, dict[str, bytes]]:
    common = b"shared-prefix\x00"
    a_tail = b"A-tail\r\n"
    b_tail = b"B-tail\n"
    orphan = b"orphan-payload\xff"
    a = common + a_tail
    b = common + b_tail
    records = [
        _file_record(1, "a.bin", [2, 3], a),
        _literal_segment(2, common),
        _literal_segment(3, a_tail),
        _file_record(4, "b.bin", [2, 5], b),
        _literal_segment(5, b_tail),
        {
            "type": "ref",
            "id": 6,
            "path": "alias.bin",
            "target": 1,
            "size": len(a),
            "sha256": hashlib.sha256(a).hexdigest(),
        },
        _literal_segment(7, orphan),
    ]
    instructions = cold._DEFAULT_INSTRUCTIONS
    limits = dict(cold.DECODER_LIMITS)
    _header, header, directory, pages, _payload_offset = cold._layout_archive(
        records, instructions, limits
    )
    payload = b"".join((_wrapped(common), _wrapped(a_tail), _wrapped(b_tail), _wrapped(orphan)))
    archive = header + instructions + directory + b"".join(pages) + payload + cold.END_MARKER
    return archive, {"a.bin": a, "b.bin": b, "alias.bin": a}


def _tamper_first_payload_byte(archive: bytes) -> bytes:
    decoder = cold._Decoder(_stream(archive))
    header = decoder.parse_header()
    offset = int(header["payload_offset"])
    changed = bytearray(archive)
    changed[offset] = ord("A") if changed[offset] != ord("A") else ord("B")
    return bytes(changed)


def _write_archive(path: Path, files: dict[str, bytes]) -> None:
    path.write_bytes(cold.encode_cold(files, method="zlib"))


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


class ColdDecodeAllTests(unittest.TestCase):
    def test_empty_archive_and_empty_files(self):
        self.assertEqual(cold.decode_cold(_stream(cold.encode_cold({}))), {})
        archive = cold.encode_cold({"empty": b"", "alias": b""})
        self.assertEqual(cold.decode_cold(_stream(archive)), {"empty": b"", "alias": b""})

    def test_shared_ref_and_orphan_segments_are_verified_once(self):
        archive, expected = _shared_archive()
        verified = cold.verify_cold(_stream(archive))
        self.assertEqual(verified["unique_segments_verified"], 4)
        self.assertEqual(verified["segment_decode_operations"], 5)
        with mock.patch.object(cold, "_decode_segment", wraps=cold._decode_segment) as decoder:
            decoded = cold.decode_cold(_stream(archive))
        self.assertEqual(decoded, expected)
        self.assertIs(decoded["alias.bin"], decoded["a.bin"])
        self.assertEqual(decoder.call_count, 4)

    def test_orphan_corruption_is_rejected(self):
        archive, _expected = _shared_archive()
        decoder = cold._Decoder(_stream(archive))
        index = decoder.validate_structure()
        orphan = index.segment_ids.index(7)
        offset = index.segment_offsets[orphan]
        changed = bytearray(archive)
        changed[offset] = ord("A") if changed[offset] != ord("A") else ord("B")
        with self.assertRaises(cold.ColdArchiveError):
            cold.decode_cold(_stream(bytes(changed)))


class ColdIntegrationTests(unittest.TestCase):
    def test_import_preserves_binary_empty_and_ref_files(self):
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
            archive.write_bytes(_tamper_first_payload_byte(archive.read_bytes()))
            target = base / "target"
            target.mkdir()
            (target / "existing.txt").write_bytes(b"original")
            with self.assertRaises(ValueError):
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
            archive.write_bytes(_tamper_first_payload_byte(archive.read_bytes()))
            target = base / "absent" / "target"
            app = object.__new__(e.DumpItApp)
            app._get_import_paths = lambda: (archive, target)
            app.import_overwrite = _Var(True)
            with mock.patch.object(e.messagebox, "askyesno", create=True, return_value=True):
                with self.assertRaises(ValueError):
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
            self.assertEqual(cold.decode_cold(_stream(first.read_bytes())), files)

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
