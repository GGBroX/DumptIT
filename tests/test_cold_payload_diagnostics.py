"""Diagnostics for source identity changes during COLD payload capture."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import dumpit_tool.cold_payloads as cold_payloads
from dumpit_tool.cold_payloads import FilePayload


def _stat_with_changes(stat, **changes) -> SimpleNamespace:
    values = {
        "st_size": stat.st_size,
        "st_mtime_ns": stat.st_mtime_ns,
        "st_ctime_ns": stat.st_ctime_ns,
        "st_ino": getattr(stat, "st_ino", 0),
        "st_dev": getattr(stat, "st_dev", 0),
    }
    values.update(changes)
    return SimpleNamespace(**values)


def _stat_with_mtime(stat, mtime_ns: int) -> SimpleNamespace:
    return _stat_with_changes(stat, st_mtime_ns=mtime_ns)


class ColdPayloadDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.source = Path(self.temporary.name) / "source.py"
        self.raw = b"def value():\n    return 1\n"
        self.source.write_bytes(self.raw)

    def test_stable_file_preserves_payload_identity(self):
        payload = FilePayload(self.source)
        self.assertEqual(payload.size, len(self.raw))
        self.assertEqual(payload.sha256, hashlib.sha256(self.raw).hexdigest())

    def test_metadata_change_reports_fields_and_matching_current_content(self):
        real_stat = Path.stat
        original = self.source.stat()
        calls = 0

        def stat_with_one_metadata_change(path, *args, **kwargs):
            nonlocal calls
            if path == self.source:
                calls += 1
                if calls == 1:
                    return _stat_with_mtime(original, original.st_mtime_ns + 1)
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(Path, "stat", new=stat_with_one_metadata_change):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        self.assertIn("identity original->current: mtime_ns=", message)
        self.assertIn("diagnostic CURRENT_CONTENT_MATCHES_CAPTURED", message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(self.source.read_bytes(), self.raw)
        self.assertEqual(calls, 2)

    def test_content_change_reports_captured_and_current_hashes(self):
        real_stat = Path.stat
        changed = b"def value():\n    return 2, with a different size\n"
        changed_once = False

        def stat_with_content_change(path, *args, **kwargs):
            nonlocal changed_once
            if path == self.source and not changed_once:
                self.source.write_bytes(changed)
                changed_once = True
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(Path, "stat", new=stat_with_content_change):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        self.assertIn("diagnostic CONTENT_DIFFERS", message)
        self.assertIn(hashlib.sha256(self.raw).hexdigest(), message)
        self.assertIn(hashlib.sha256(changed).hexdigest(), message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(self.source.read_bytes(), changed)

    def test_unstable_diagnostic_reread_remains_fail_closed(self):
        real_stat = Path.stat
        original = self.source.stat()
        calls = 0

        def stat_with_unstable_metadata(path, *args, **kwargs):
            nonlocal calls
            current = real_stat(path, *args, **kwargs)
            if path == self.source:
                calls += 1
                return _stat_with_mtime(current, original.st_mtime_ns + calls)
            return current

        with mock.patch.object(Path, "stat", new=stat_with_unstable_metadata):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        self.assertIn("diagnostic CONTENT_COMPARISON_UNAVAILABLE", message)
        self.assertIn("identity changed again during re-read", message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(self.source.read_bytes(), self.raw)
        self.assertEqual(calls, 2)

    def test_diagnostic_read_error_preserves_original_rejection(self):
        real_stat = Path.stat
        real_open = Path.open
        original = self.source.stat()
        stat_calls = 0
        open_calls = 0

        def stat_with_one_metadata_change(path, *args, **kwargs):
            nonlocal stat_calls
            if path == self.source:
                stat_calls += 1
                if stat_calls == 1:
                    return _stat_with_mtime(original, original.st_mtime_ns + 1)
            return real_stat(path, *args, **kwargs)

        def open_with_diagnostic_failure(path, *args, **kwargs):
            nonlocal open_calls
            if path == self.source:
                open_calls += 1
                if open_calls == 2:
                    raise OSError("simulated diagnostic read failure")
            return real_open(path, *args, **kwargs)

        with (
            mock.patch.object(Path, "stat", new=stat_with_one_metadata_change),
            mock.patch.object(Path, "open", new=open_with_diagnostic_failure),
        ):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        self.assertIn("Source changed while capturing its snapshot", message)
        self.assertIn("diagnostic CONTENT_COMPARISON_UNAVAILABLE", message)
        self.assertIn("simulated diagnostic read failure", message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(self.source.read_bytes(), self.raw)


class ColdPayloadWindowsCtimeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.source = Path(self.temporary.name) / "source.py"
        self.raw = b"def value():\n    return 1\n"
        self.source.write_bytes(self.raw)

    def test_windows_cross_api_ctime_divergence_is_ignored(self):
        real_stat = Path.stat
        calls = 0

        def stat_with_cross_ctime(path, *args, **kwargs):
            nonlocal calls
            current = real_stat(path, *args, **kwargs)
            if path == self.source:
                calls += 1
                return _stat_with_changes(current, st_ctime_ns=current.st_ctime_ns + 1)
            return current

        with (
            mock.patch.object(cold_payloads, "_IGNORE_CROSS_API_CTIME_NS", True, create=True),
            mock.patch.object(Path, "stat", new=stat_with_cross_ctime),
        ):
            payload = FilePayload(self.source)

        self.assertEqual(payload.size, len(self.raw))
        self.assertEqual(payload.sha256, hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(calls, 1)

    def test_non_windows_cross_api_ctime_divergence_remains_rejected(self):
        real_stat = Path.stat
        calls = 0

        def stat_with_cross_ctime(path, *args, **kwargs):
            nonlocal calls
            current = real_stat(path, *args, **kwargs)
            if path == self.source:
                calls += 1
                return _stat_with_changes(current, st_ctime_ns=current.st_ctime_ns + 1)
            return current

        with (
            mock.patch.object(cold_payloads, "_IGNORE_CROSS_API_CTIME_NS", False, create=True),
            mock.patch.object(Path, "stat", new=stat_with_cross_ctime),
        ):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        self.assertIn("identity original->current: ctime_ns=", message)
        self.assertIn("diagnostic CONTENT_COMPARISON_UNAVAILABLE", message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(calls, 2)

    def test_windows_fstat_ctime_change_remains_rejected(self):
        real_fstat = os.fstat
        calls = 0

        def fstat_with_final_ctime(fd):
            nonlocal calls
            calls += 1
            current = real_fstat(fd)
            if calls == 2:
                return _stat_with_changes(current, st_ctime_ns=current.st_ctime_ns + 1)
            return current

        with (
            mock.patch.object(cold_payloads, "_IGNORE_CROSS_API_CTIME_NS", True, create=True),
            mock.patch.object(cold_payloads.os, "fstat", new=fstat_with_final_ctime),
        ):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        self.assertIn("identity original->final: ctime_ns=", message)
        self.assertIn("diagnostic CURRENT_CONTENT_MATCHES_CAPTURED", message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(calls, 4)

    def test_windows_cross_api_other_identity_fields_remain_rejected(self):
        cases = (
            ("st_size", "size"),
            ("st_mtime_ns", "mtime_ns"),
            ("st_ino", "ino"),
            ("st_dev", "dev"),
        )
        for field, label in cases:
            with self.subTest(field=field):
                real_stat = Path.stat
                calls = 0

                def stat_with_one_cross_change(path, *args, **kwargs):
                    nonlocal calls
                    current = real_stat(path, *args, **kwargs)
                    if path == self.source:
                        calls += 1
                        if calls == 1:
                            return _stat_with_changes(current, **{field: getattr(current, field) + 1})
                    return current

                with (
                    mock.patch.object(cold_payloads, "_IGNORE_CROSS_API_CTIME_NS", True, create=True),
                    mock.patch.object(Path, "stat", new=stat_with_one_cross_change),
                ):
                    with self.assertRaises(ValueError) as caught:
                        FilePayload(self.source)

                message = str(caught.exception)
                self.assertIn(f"identity original->current: {label}=", message)
                self.assertIn("diagnostic CURRENT_CONTENT_MATCHES_CAPTURED", message)
                self.assertIn("export remains rejected", message)
                self.assertEqual(calls, 2)

    def test_windows_diagnostic_reread_ignores_only_cross_ctime(self):
        real_stat = Path.stat
        calls = 0

        def stat_with_initial_mtime_and_cross_ctime(path, *args, **kwargs):
            nonlocal calls
            current = real_stat(path, *args, **kwargs)
            if path == self.source:
                calls += 1
                if calls == 1:
                    return _stat_with_changes(
                        current,
                        st_mtime_ns=current.st_mtime_ns + 1,
                        st_ctime_ns=current.st_ctime_ns + 1,
                    )
                return _stat_with_changes(current, st_ctime_ns=current.st_ctime_ns + 1)
            return current

        with (
            mock.patch.object(cold_payloads, "_IGNORE_CROSS_API_CTIME_NS", True, create=True),
            mock.patch.object(Path, "stat", new=stat_with_initial_mtime_and_cross_ctime),
        ):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source)

        message = str(caught.exception)
        current_line = next(line for line in message.splitlines() if line.startswith("identity original->current:"))
        self.assertIn("mtime_ns=", current_line)
        self.assertNotIn("ctime_ns=", current_line)
        self.assertIn("diagnostic CURRENT_CONTENT_MATCHES_CAPTURED", message)
        self.assertNotIn("diagnostic CONTENT_COMPARISON_UNAVAILABLE", message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(calls, 2)

    def test_actual_content_change_during_read_remains_fail_closed(self):
        self.raw = b"A" * cold_payloads.COPY_CHUNK_BYTES + b"B" * 4096
        changed = b"Z" * 4096 + self.raw[4096:]
        self.source.write_bytes(self.raw)
        original_stat = self.source.stat()

        class ModifyAfterFirstChunk:
            def __init__(self):
                self.calls = 0
                self.changed = False

            def checkpoint(observer):
                observer.calls += 1
                if observer.calls == 2 and not observer.changed:
                    with self.source.open("r+b") as stream:
                        stream.write(changed[:4096])
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.utime(
                        self.source,
                        ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns + 1_000_000),
                    )
                    observer.changed = True

        observer = ModifyAfterFirstChunk()
        with mock.patch.object(cold_payloads, "_IGNORE_CROSS_API_CTIME_NS", True, create=True):
            with self.assertRaises(ValueError) as caught:
                FilePayload(self.source, observer=observer)

        message = str(caught.exception)
        self.assertTrue(observer.changed)
        self.assertIn("diagnostic CONTENT_DIFFERS", message)
        self.assertIn(hashlib.sha256(self.raw).hexdigest(), message)
        self.assertIn(hashlib.sha256(changed).hexdigest(), message)
        self.assertIn("export remains rejected", message)
        self.assertEqual(self.source.read_bytes(), changed)


if __name__ == "__main__":
    unittest.main()
