"""Focused regression checks for the approved L5 performance patch."""
from __future__ import annotations

import json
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
    _tkinter = types.ModuleType("tkinter")
    _tkinter.Tk = object
    for _name in ("ttk", "filedialog", "messagebox", "simpledialog"):
        _module = types.ModuleType(f"tkinter.{_name}")
        setattr(_tkinter, _name, _module)
        sys.modules[f"tkinter.{_name}"] = _module
    sys.modules["tkinter"] = _tkinter

import exporter_gui as gui
from dumpit_tool import cold_context_v2 as context_v2
from dumpit_tool import cold_structure_v2 as structure_v2
from dumpit_tool import export_runtime as xrt


class _Widget:
    def __init__(self) -> None:
        self.options = {}
        self.stopped = False

    def configure(self, **kwargs) -> None:
        self.options.update(kwargs)

    def stop(self) -> None:
        self.stopped = True


class ColdL5PerformanceTests(unittest.TestCase):
    def assert_context_counts(self, spool) -> None:
        connection = spool._connection
        coverage = {
            path: json.loads(record)
            for path, record in connection.execute(
                "SELECT path, record FROM coverage ORDER BY path"
            )
        }
        for path, record in coverage.items():
            with self.subTest(path=path):
                sql_postings = connection.execute(
                    "SELECT COUNT(*) FROM postings WHERE path=?", (path,),
                ).fetchone()[0]
                sql_lines = connection.execute(
                    "SELECT COUNT(*) FROM lines WHERE path=?", (path,),
                ).fetchone()[0]
                self.assertEqual(record["posting_count"], sql_postings)
                self.assertEqual(record["line_count"], sql_lines)
        self.assertEqual(
            sum(record["posting_count"] for record in coverage.values()),
            connection.execute("SELECT COUNT(*) FROM postings").fetchone()[0],
        )

    def test_incremental_counts_match_sql_for_dedup_and_binary_sources(self) -> None:
        files = {
            "empty.txt": b"",
            "dedup.txt": b"alpha alpha alpha\nalpha\n",
            "crlf.py": (
                b"def alpha():\r\n    return beta\r\n"
                b"def alpha():\r\n    return gamma\r\n"
            ),
            "control.bin": b"alpha\x00beta\n",
            "invalid.txt": b"alpha\xffbeta\n",
        }
        with structure_v2.build_structure_spool(files) as structure:
            with context_v2.build_context_spool(files, structure, None) as context:
                self.assert_context_counts(context)
                connection = context._connection
                coverage = {
                    path: json.loads(record)
                    for path, record in connection.execute(
                        "SELECT path, record FROM coverage"
                    )
                }
                self.assertEqual(coverage["empty.txt"]["line_count"], 0)
                self.assertEqual(coverage["crlf.py"]["line_count"], 4)
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM postings "
                        "WHERE path='dedup.txt' AND field=2 AND term='alpha'"
                    ).fetchone()[0],
                    2,
                )
                self.assertGreater(
                    connection.execute(
                        "SELECT COUNT(*) FROM postings "
                        "WHERE path='crlf.py' AND field=1"
                    ).fetchone()[0],
                    0,
                )
                for path, warning in (
                    ("control.bin", "binary_control_characters"),
                    ("invalid.txt", "non_utf8_source"),
                ):
                    self.assertEqual(coverage[path]["warnings"], [warning])
                    self.assertEqual(coverage[path]["line_count"], 0)
                    self.assertEqual(
                        connection.execute(
                            "SELECT COUNT(*) FROM postings WHERE path=? AND field=2",
                            (path,),
                        ).fetchone()[0],
                        0,
                    )
        production = (ROOT / "dumpit_tool/cold_context_v2.py").read_text(encoding="utf-8")
        self.assertNotIn("SELECT COUNT(*) FROM postings WHERE path=?", production)

    def test_long_token_emissions_are_included_exactly_once(self) -> None:
        data = b"ab" + b"CD_ef$GHx" + b"xY" * 40000 + b"\n"
        files = {"long.py": data}
        with mock.patch.object(context_v2, "FRAME_BYTES", 1024):
            with structure_v2.build_structure_spool(files) as structure:
                with context_v2.build_context_spool(files, structure, None) as context:
                    self.assert_context_counts(context)
                    distinct = context._connection.execute(
                        "SELECT COUNT(DISTINCT term) FROM postings "
                        "WHERE path='long.py' AND field=2"
                    ).fetchone()[0]
                    self.assertEqual(distinct, 9)

    def test_binary_detection_after_initial_frames_subtracts_deleted_postings(self) -> None:
        files = {"late-binary.bin": b"alpha\n" * 100 + b"\x00"}
        with mock.patch.object(context_v2, "FRAME_BYTES", 64):
            with structure_v2.build_structure_spool(files) as structure:
                with context_v2.build_context_spool(files, structure, None) as context:
                    self.assert_context_counts(context)
                    record = json.loads(context._connection.execute(
                        "SELECT record FROM coverage WHERE path='late-binary.bin'"
                    ).fetchone()[0])
                    self.assertEqual(record["warnings"], ["binary_control_characters"])
                    self.assertGreater(record["posting_count"], 0)
                    self.assertEqual(
                        context._connection.execute(
                            "SELECT COUNT(*) FROM postings "
                            "WHERE path='late-binary.bin' AND field=2"
                        ).fetchone()[0],
                        0,
                    )

    def test_symbols_path_key_index_is_used_without_sort(self) -> None:
        files = {
            "pkg/a.py": b"def alpha():\n    return 1\n",
            "pkg/b.py": b"class Beta:\n    def method(self):\n        return 2\n",
        }
        with structure_v2.build_structure_spool(files) as structure:
            connection = structure._connection
            row = connection.execute(
                "SELECT sql FROM sqlite_master "
                "WHERE type='index' AND name='symbols_by_path_key'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(
                " ".join(row[0].split()),
                "CREATE INDEX symbols_by_path_key ON symbols(path, key)",
            )
            queries = (
                "SELECT record FROM symbols WHERE path=? ORDER BY key COLLATE BINARY",
                "SELECT COUNT(*) FROM symbols WHERE path=?",
                "DELETE FROM symbols WHERE path=?",
            )
            for query in queries:
                with self.subTest(query=query):
                    plan = connection.execute(
                        "EXPLAIN QUERY PLAN " + query, ("pkg/a.py",),
                    ).fetchall()
                    details = [row[-1] for row in plan]
                    self.assertTrue(
                        any("symbols_by_path_key" in detail for detail in details),
                        details,
                    )
                    self.assertFalse(
                        any("SCAN symbols" in detail or "TEMP B-TREE" in detail
                            for detail in details),
                        details,
                    )

    def test_catalog_events_metrics_and_gui_transition(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.py").write_bytes(b"import b\ndef alpha():\n    return b.beta()\n")
            (root / "b.py").write_bytes(b"def beta():\n    return 1\n")
            output = root / "out.cold"
            events = []
            metrics = xrt.ExportMetrics()
            observer = xrt.ExportObserver(callback=events.append, metrics=metrics)
            included, skipped = gui.export_to_file(
                root=root,
                out_path=output,
                exclude_dirs=set(),
                patterns=["*.py"],
                skip_binary=False,
                header_full_path=False,
                compression="cold",
                cold_level="L5",
                observer=observer,
            )
            self.assertEqual((included, skipped), (2, 0))

            catalog_start = next(
                index for index, event in enumerate(events)
                if event.event_type == "PHASE_STARTED"
                and event.phase == "dependency_graph_catalog"
            )
            catalog_complete = next(
                index for index, event in enumerate(events)
                if event.event_type == "PHASE_COMPLETED"
                and event.phase == "dependency_graph_catalog"
            )
            dependency_start = next(
                index for index, event in enumerate(events)
                if event.event_type == "PHASE_STARTED"
                and event.phase == "dependency_graph"
            )
            self.assertLess(catalog_start, catalog_complete)
            self.assertLess(catalog_complete, dependency_start)
            catalog_progress = [
                (index, event) for index, event in enumerate(events)
                if event.event_type == "PHASE_PROGRESS"
                and event.phase == "dependency_graph_catalog"
            ]
            self.assertEqual(
                [event.completed_units for _index, event in catalog_progress],
                [1, 2],
            )
            self.assertTrue(all(
                catalog_start < index < catalog_complete
                for index, _event in catalog_progress
            ))
            self.assertEqual(
                [event.sequence for event in events],
                list(range(1, len(events) + 1)),
            )
            self.assertTrue(all(
                earlier.elapsed_seconds <= later.elapsed_seconds
                for earlier, later in zip(events, events[1:])
            ))

            snapshot = metrics.snapshot()
            catalog_ns = snapshot["l5_dependency_graph_catalog_ns"]
            graph_ns = snapshot["l5_dependency_graph_ns"]
            self.assertGreater(catalog_ns, 0)
            self.assertLessEqual(catalog_ns, graph_ns)

            app = types.SimpleNamespace(
                _export_phase_label=_Widget(),
                _export_elapsed_label=_Widget(),
                _export_progress_label=_Widget(),
                _export_item_label=_Widget(),
                _export_progress_bar=_Widget(),
            )
            complete_event = events[catalog_complete]
            gui.DumpItApp._render_export_event(app, complete_event)
            self.assertEqual(
                app._export_phase_label.options["text"],
                "Dependency graph catalog",
            )
            self.assertEqual(app._export_progress_label.options["text"], "2 / 2 files")
            self.assertEqual(
                app._export_elapsed_label.options["text"],
                f"{complete_event.elapsed_seconds:.1f} s elapsed",
            )
            self.assertEqual(app._export_progress_bar.options["value"], 2)

            first_dependency = next(
                event for event in events
                if event.event_type == "PHASE_PROGRESS"
                and event.phase == "dependency_graph"
            )
            gui.DumpItApp._render_export_event(app, first_dependency)
            self.assertEqual(app._export_phase_label.options["text"], "Dependency graph")
            self.assertEqual(app._export_progress_bar.options["value"], 1)
            self.assertEqual(app._export_progress_bar.options["maximum"], 2)
            self.assertEqual(app._export_progress_bar.options["mode"], "determinate")


if __name__ == "__main__":
    unittest.main()
