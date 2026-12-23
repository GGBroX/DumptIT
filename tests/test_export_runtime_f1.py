from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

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
from dumpit_tool import export_runtime as xrt


def make_job(root: Path, output: Path, job_id: str = "job") -> xrt.ExportJob:
    return xrt.ExportJob(
        job_id=job_id,
        project_root=root,
        output_path=output,
        profile_name="Test",
        include_patterns=("*.py",),
        exclude_dirs=frozenset(),
        exclude_files=frozenset({gui.canon_path(output)}),
        skip_binary=True,
        header_full_path=False,
        export_format=gui.EXPORT_FORMAT_STANDARD,
        compression=gui.EXPORT_COMPRESSION_COLD,
        zip_level=6,
        cold_level="L5",
        add_timestamp=False,
        keep_old=0,
        keep_original_extension=False,
    )


class ExportRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.output = self.root / "out.cold"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_success_is_non_daemon_and_emits_terminal_event(self) -> None:
        seen = {}

        def worker(job, observer):
            seen["daemon"] = threading.current_thread().daemon
            observer.checkpoint()
            return xrt.ExportResult(1, 0, job.output_path)

        runtime = xrt.ExportJobRuntime(make_job(self.root, self.output), worker)
        runtime.start()
        runtime.join()
        self.assertEqual(runtime.state, xrt.COMPLETED)
        self.assertFalse(seen["daemon"])
        self.assertEqual(runtime.result.included, 1)
        self.assertGreaterEqual(runtime.result.metrics["total_ns"], 0)
        events = runtime.drain_events()
        self.assertEqual(events[0].event_type, "JOB_STARTED")
        self.assertEqual(events[-1].event_type, "JOB_COMPLETED")
        self.assertTrue(runtime.done)
        self.assertFalse(runtime.cancel())

    def test_cancellation_before_worker_checkpoint(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def worker(job, observer):
            entered.set()
            release.wait(5)
            observer.checkpoint()
            return xrt.ExportResult(1, 0, job.output_path)

        runtime = xrt.ExportJobRuntime(make_job(self.root, self.output), worker)
        runtime.start()
        self.assertTrue(entered.wait(5))
        self.assertTrue(runtime.cancel())
        release.set()
        runtime.join()
        self.assertEqual(runtime.state, xrt.CANCELLED)
        self.assertIsInstance(runtime.error, xrt.ExportCancelled)
        self.assertEqual(runtime.drain_events()[-1].event_type, "JOB_CANCELLED")

    def test_commit_wins_over_cancellation(self) -> None:
        committed = threading.Event()
        release = threading.Event()

        def worker(job, observer):
            observer.checkpoint()
            committed.set()
            release.wait(5)
            return xrt.ExportResult(1, 0, job.output_path)

        runtime = xrt.ExportJobRuntime(make_job(self.root, self.output), worker)
        runtime.start()
        self.assertTrue(committed.wait(5))
        runtime.cancel()
        release.set()
        runtime.join()
        self.assertEqual(runtime.state, xrt.COMPLETED)
        self.assertEqual(runtime.drain_events()[-1].event_type, "JOB_COMPLETED")

    def test_real_l5_job_runs_through_production_worker(self) -> None:
        (self.root / "a.py").write_text("import b\nvalue = 1\n", encoding="utf-8")
        (self.root / "b.py").write_text("name = 'beta'\n", encoding="utf-8")
        runtime = xrt.ExportJobRuntime(
            make_job(self.root, self.output), gui._execute_export_job,
        )
        runtime.start()
        runtime.join()
        self.assertEqual(runtime.state, xrt.COMPLETED, str(runtime.error))
        self.assertEqual(runtime.result.included, 2)
        self.assertEqual(
            gui._read_cold_files(self.output),
            {"a.py": b"import b\nvalue = 1\n", "b.py": b"name = 'beta'\n"},
        )
        self.assertIn("l5_context_index_ns", runtime.result.metrics)

    def test_post_commit_cleanup_error_does_not_revoke_publication(self) -> None:
        (self.root / "a.py").write_text("value = 1\n", encoding="utf-8")
        job = replace(
            make_job(self.root, self.output), add_timestamp=True, cold_level="L3",
        )
        runtime = xrt.ExportJobRuntime(job, gui._execute_export_job)
        with mock.patch.object(
            gui, "cleanup_old_timestamped_outputs", side_effect=OSError("simulated"),
        ):
            runtime.start()
            runtime.join()
        self.assertEqual(runtime.state, xrt.COMPLETED, str(runtime.error))
        self.assertEqual(runtime.result.failed_delete, 1)
        self.assertEqual(runtime.result.metrics["post_commit_cleanup_errors"], 1)
        self.assertEqual(gui._read_cold_files(self.output), {"a.py": b"value = 1\n"})

    def test_immediate_cancel_race_never_fails(self) -> None:
        for index in range(100):
            def worker(job, observer):
                observer.checkpoint()
                return xrt.ExportResult(0, 0, job.output_path)

            runtime = xrt.ExportJobRuntime(
                make_job(self.root, self.output, str(index)), worker,
            )
            runtime.start()
            runtime.cancel()
            runtime.join()
            self.assertIn(runtime.state, {xrt.COMPLETED, xrt.CANCELLED})


class AtomicPublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.output = self.root / "out.txt"
        self.output.write_bytes(b"previous\n")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assert_no_temporary_files(self) -> None:
        self.assertEqual(list(self.root.glob("..tmp")) + list(self.root.glob("*.tmp")), [])
        self.assertEqual([p for p in self.root.iterdir() if p.name.endswith(".tmp")], [])

    def test_cancel_before_commit_preserves_previous_output(self) -> None:
        token = threading.Event()
        token.set()
        observer = xrt.ExportObserver(cancel_token=token)
        with self.assertRaises(xrt.ExportCancelled):
            gui._write_text_dump_atomic(self.output, "new\n", observer=observer)
        self.assertEqual(self.output.read_bytes(), b"previous\n")
        self.assert_no_temporary_files()

    def test_cancellation_during_replace_does_not_revoke_commit(self) -> None:
        token = threading.Event()
        observer = xrt.ExportObserver(cancel_token=token)
        real_replace = os.replace

        def replace_then_cancel(source, target):
            real_replace(source, target)
            token.set()

        with mock.patch.object(gui.os, "replace", new=replace_then_cancel):
            gui._write_text_dump_atomic(self.output, "new\n", observer=observer)
        self.assertEqual(self.output.read_bytes(), b"new\n")
        self.assert_no_temporary_files()

    def test_observer_does_not_change_cold_bytes_at_any_level(self) -> None:
        files = {
            "a.py": b"import b\nvalue = 1\n",
            "b.py": b"name = 'beta'\n",
        }
        for level in (None, "L3", "L4", "L5"):
            with self.subTest(level=level):
                plain = self.root / f"plain-{level}.cold"
                observed = self.root / f"observed-{level}.cold"
                gui._write_cold_dump_atomic(plain, files, cold_level=level)
                metrics = xrt.ExportMetrics()
                observer = xrt.ExportObserver(metrics=metrics)
                gui._write_cold_dump_atomic(
                    observed, files, cold_level=level, observer=observer,
                )
                self.assertEqual(plain.read_bytes(), observed.read_bytes())
                self.assertEqual(gui._read_cold_files(plain), files)
                self.assertEqual(gui._read_cold_files(observed), files)
                snapshot = metrics.snapshot()
                self.assertIn("archive_serialization_ns", snapshot)
                self.assertIn("max_rss_bytes", snapshot)

    def test_observer_preserves_ordinary_payloads(self) -> None:
        source = self.root / "source"
        source.mkdir()
        (source / "a.txt").write_text("alpha\nbeta\n", encoding="utf-8")
        for compression in (
            gui.EXPORT_COMPRESSION_NONE,
            gui.EXPORT_COMPRESSION_DUMP,
            gui.EXPORT_COMPRESSION_ZIP,
        ):
            with self.subTest(compression=compression):
                plain = self.root / f"plain-{compression}.txt"
                observed = self.root / f"observed-{compression}.txt"
                if compression == gui.EXPORT_COMPRESSION_ZIP:
                    plain = plain.with_suffix(".zip")
                    observed = observed.with_suffix(".zip")
                common = dict(
                    root=source,
                    exclude_dirs=set(),
                    patterns=["*.txt"],
                    skip_binary=True,
                    header_full_path=False,
                    export_format=gui.EXPORT_FORMAT_LLM,
                    compression=compression,
                )
                gui.export_to_file(out_path=plain, **common)
                gui.export_to_file(
                    out_path=observed, observer=xrt.ExportObserver(), **common,
                )
                self.assertEqual(
                    gui._load_dump_snapshot(plain).files,
                    gui._load_dump_snapshot(observed).files,
                )


class _Widget:
    def __init__(self):
        self.values = {}

    def configure(self, **kwargs):
        self.values.update(kwargs)

    def cget(self, key):
        return self.values.get(key, "")

    def pack(self, **_kwargs):
        pass

    def grid(self, **_kwargs):
        pass

    def grid_remove(self):
        pass

    def winfo_manager(self):
        return ""

    def start(self, *_args):
        pass

    def stop(self):
        pass


class _ActiveRuntime:
    active = True


class ExportCoordinationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_watch_request_coalesces_while_another_job_is_active(self):
        app = object.__new__(gui.DumpItApp)
        app._export_async_enabled = True
        app._export_ui_closing = False
        app._watch_running = True
        app._watch_export_in_progress = False
        app._watch_export_pending = False
        app._watch_pending_export_id = None
        app._watch_after_id = "tick"
        app._batch_active = False
        app._export_runtime = _ActiveRuntime()
        statuses = []
        app._set_watch_status = statuses.append
        gui.DumpItApp._watch_export_now(app)
        self.assertTrue(app._watch_export_pending)
        self.assertEqual(statuses, ["Export pending"])

    def test_batch_starts_only_one_job_and_advances_after_completion(self):
        app = object.__new__(gui.DumpItApp)
        app._export_async_enabled = True
        app._export_ui_closing = False
        app._batch_mode = "export"
        app._batch_active = True
        app._batch_queue = ["one", "two"]
        app._batch_results = []
        app._batch_current_name = ""
        app._export_runtime = None
        app.lbl_batch_status = _Widget()
        app._log = lambda _message: None
        app._set_batch_running = lambda _running: None
        callbacks = []
        app.after = lambda _delay, callback: callbacks.append(callback)
        jobs = []
        app._capture_batch_export_job = lambda name: replace(
            make_job(self.root, self.root / f"{name}.cold", name),
            profile_name=name,
        )

        def start(job, operation):
            jobs.append((job.profile_name, operation))
            app._export_runtime = _ActiveRuntime()

        app._start_export_job = start
        gui.DumpItApp._batch_step(app)
        self.assertEqual(jobs, [("one", "batch")])
        self.assertEqual(app._batch_queue, ["two"])
        app._export_runtime = None
        result = xrt.ExportResult(0, 0, self.root / "one.cold")
        gui.DumpItApp._finish_batch_export(app, xrt.COMPLETED, result, None)
        self.assertEqual(app._batch_results, [("one", "OK")])
        self.assertEqual(len(callbacks), 1)
        callbacks.pop(0)()
        self.assertEqual(jobs, [("one", "batch"), ("two", "batch")])
        self.assertEqual(app._batch_queue, [])

    def test_stale_watch_completion_is_ignored_after_restart(self):
        app = object.__new__(gui.DumpItApp)
        app._export_runtime_after_id = None
        app._export_operation = "watch"
        app._export_watch_generation = 1
        app._watch_generation = 2
        app._export_progress_bar = _Widget()
        app._export_progress_panel = _Widget()
        app._export_settings_widgets = []
        app.btn_export_cancel = _Widget()
        app.btn_export = _Widget()
        app._set_batch_running = lambda _running: None
        app._export_ui_closing = False
        app._watch_running = False
        app._watch_export_pending = False
        called = []
        app._finish_watch_export = lambda *_args: called.append(True)

        class Runtime:
            state = xrt.COMPLETED
            result = None
            error = None
            def join(self):
                pass
            def drain_events(self):
                return []

        runtime = Runtime()
        app._export_runtime = runtime
        gui.DumpItApp._finish_export_runtime(app, runtime)
        self.assertEqual(called, [])
        self.assertIsNone(app._export_runtime)

    def test_close_cancels_and_joins_before_destroy(self):
        app = object.__new__(gui.DumpItApp)
        app._export_async_enabled = True
        app._export_ui_closing = False
        app._export_runtime_after_id = None
        app._watch_export_pending = False
        app._batch_queue = ["pending"]
        app._batch_active = True
        calls = []

        class Runtime:
            active = True
            def cancel(self):
                calls.append("cancel")
                self.active = False
            def join(self):
                calls.append("join")

        app._export_runtime = Runtime()
        app._watch_stop = lambda log=True: calls.append("watch_stop")
        app._store_batch_selection_to_config = lambda: None
        app._save_config = lambda silent=True: True
        app._cleanup_diff_temp_html = lambda log=True: None
        app.destroy = lambda: calls.append("destroy")
        gui.DumpItApp._on_close(app)
        self.assertLess(calls.index("cancel"), calls.index("join"))
        self.assertLess(calls.index("join"), calls.index("destroy"))
        self.assertEqual(app._batch_queue, [])


if __name__ == "__main__":
    unittest.main()
