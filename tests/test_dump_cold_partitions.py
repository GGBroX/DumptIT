"""Partitioned L5/L6 storage, navigation and compatibility tests."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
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
import dumpit_tool.cold_codec as cold
import dumpit_tool.cold_graph as cold_graph
import dumpit_tool.cold_partitions as cold_partitions
import dumpit_tool.cold_compact as cold_compact
from dumpit_tool.cold_decoder_text import DECODER_TEXT
from dumpit_tool.cold_levels import GRAPH_PATH, INDEX_PATH, build_index
from dumpit_tool.cold_payloads import FilePayload
from dumpit_tool.cold_structure import build_structure_index
from tests.test_dump_cold_graph import _sources
from tests.cold_legacy_fixtures import write_legacy_l5_fixture


@contextlib.contextmanager
def partition_options():
    with mock.patch.multiple(
        cold_partitions,
        MAX_PARTITION_FILES=2,
        MAX_PARTITION_SOURCE_BYTES=500,
        MAX_PARTITION_NODES=32,
        MAX_CHUNK_EDGES=2,
        MAX_CHUNK_BYTES=2048,
    ), mock.patch.object(cold_graph, "MAX_EDGES", 4):
        yield


def _strip_partition_fields(edge: dict) -> dict:
    return {
        key: value for key, value in edge.items()
        if key not in {"source_partition", "source_path", "target_partition", "target_path"}
    }


class ColdPartitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = _sources()
        cls.structure_raw = build_structure_index(cls.sources)
        cls.structure = json.loads(cls.structure_raw)
        cls.legacy_raw = cold_graph.build_dependency_graph(cls.sources, cls.structure_raw)
        cls.legacy = json.loads(cls.legacy_raw)
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name)
        cls.archive = base / "partitioned.cold"
        cls.second = base / "partitioned-second.cold"
        cls.legacy_archive = base / "legacy.cold"
        cls.v1_archive = base / "partitioned-v1.cold"
        with partition_options():
            write_legacy_l5_fixture(cls.archive, cls.sources)
            write_legacy_l5_fixture(cls.second, cls.sources)
            v1_payloads, _manifest = cold_partitions.build_partitioned_dependency_graph(
                cls.sources, cls.structure_raw, base / "v1-spool", compact=False,
            )
        v1_files = {
            **cls.sources, INDEX_PATH: cls.structure_raw, **v1_payloads,
        }
        with cls.v1_archive.open("wb") as stream:
            cold.write_cold(v1_files, stream, method="zlib", decoder_min="0.2.0")
        legacy_files = {
            **cls.sources, INDEX_PATH: cls.structure_raw, GRAPH_PATH: cls.legacy_raw,
        }
        with cls.legacy_archive.open("wb") as stream:
            cold.write_cold(legacy_files, stream, method="zlib", decoder_min="0.1.0")
        cls.decoder = base / "DumpIt_COLD_L6_decoder.txt"
        cls.decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def _call(self, operation: str, *args, **kwargs):
        function = {
            "structure": cold.structure_cold,
            "dependencies": cold.dependencies_cold,
            "references": cold.references_cold,
            "impact": cold.impact_cold,
            "graph": cold.graph_cold,
            "context": cold.context_cold,
        }[operation]
        with partition_options(), self.archive.open("rb") as stream:
            return function(stream, *args, **kwargs)

    def _run(self, archive: Path, standalone: bool, *args):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT)
        prefix = [sys.executable, str(self.decoder)] if standalone else [
            sys.executable, "-m", "dumpit_tool.cold_codec",
        ]
        return subprocess.run(
            [*prefix, *(str(item) for item in args)],
            capture_output=True, env=environment, timeout=60,
        )

    def test_deterministic_export_preserves_every_edge_and_source(self):
        self.assertEqual(self.archive.read_bytes(), self.second.read_bytes())
        with partition_options(), self.archive.open("rb") as stream:
            header = cold.info_cold(stream)["header"]
            self.assertEqual(header["decoder_min"], "0.4.0")
            verified = cold.verify_cold(stream)
            self.assertEqual(verified["verification_scope"], "FULL")
            manifest = json.loads(cold.extract_cold(stream, GRAPH_PATH))
            self.assertEqual(manifest["schema"], cold_partitions.SCHEMA)
            self.assertGreater(manifest["coverage"]["partitions"], 1)
            self.assertGreater(manifest["coverage"]["outgoing_chunks"], 1)
            _decoder, _structure, graph = cold._l5_graph_context(stream)
            self.assertIsInstance(graph, cold_compact.CompactGraph)
            outgoing = []
            incoming = []
            for partition, record in enumerate(manifest["partitions"]):
                descriptor = graph.descriptor(partition)
                for direction, target in (("outgoing", outgoing), ("incoming", incoming)):
                    for chunk_index, chunk in enumerate(descriptor[direction]["chunks"]):
                        self.assertLessEqual(chunk["edges"], 2)
                        self.assertLessEqual(chunk["bytes"], 2048)
                        raw = cold.extract_cold(stream, chunk["path"])
                        self.assertEqual(hashlib.sha256(raw).hexdigest(), chunk["sha256"])
                        target.extend(graph._read_chunk(partition, direction, chunk_index))
        self.assertEqual(len(outgoing), len(self.legacy["edges"]))
        self.assertEqual(len({edge["id"] for edge in outgoing}), len(outgoing))
        self.assertEqual(
            sorted((_strip_partition_fields(edge) for edge in outgoing), key=lambda edge: edge["id"]),
            sorted(self.legacy["edges"], key=lambda edge: edge["id"]),
        )
        self.assertEqual(
            sorted(edge["id"] for edge in incoming),
            sorted(edge["id"] for edge in outgoing if edge["target"] is not None),
        )
        self.assertTrue(any(
            edge["target"] is not None and edge["source_partition"] != edge["target_partition"]
            for edge in outgoing
        ))
        self.assertTrue(all(
            edge["target"] is not None for edge in incoming
        ))
        self.assertEqual(manifest["coverage"]["relations"], len(outgoing))
        self.assertFalse(manifest["truncated"])
        self.assertEqual(gui._read_cold_files(self.archive), self.sources)

    def test_small_graph_export_uses_compact_storage_without_limit_override(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "small.cold"
            write_legacy_l5_fixture(archive, self.sources)
            with archive.open("rb") as stream:
                self.assertEqual(cold.info_cold(stream)["header"]["decoder_min"], "0.4.0")
                manifest = json.loads(cold.extract_cold(stream, GRAPH_PATH))
                self.assertEqual(manifest["schema"], cold_partitions.SCHEMA)
                self.assertEqual(manifest["coverage"]["relations"], len(self.legacy["edges"]))
                self.assertEqual(manifest["coverage"]["nodes"], len(self.legacy["nodes"]))
                _decoder, structure, graph = cold._l5_graph_context(stream)
                self.assertIsInstance(graph, cold_compact.CompactGraph)
                actual = cold.dependencies_cold(stream, "pkg/a.py", output_bytes=None)
            expected = cold_graph.direct_query(self.legacy, self.structure, "pkg/a.py")
            self.assertEqual(actual["targets"], expected["targets"])
            self.assertEqual(
                [_strip_partition_fields(edge) for edge in actual["relations"]],
                [_strip_partition_fields(edge) for edge in expected["relations"]],
            )

    def test_cross_partition_direct_inverse_and_indirect_logical_equivalence(self):
        with partition_options(), self.archive.open("rb") as stream:
            _decoder, structure, graph = cold._l5_graph_context(stream)
            for query in ("pkg/a.py", "base.py.helper", "pkg/d.py", "src/a.js"):
                for direction in ("outbound", "inbound"):
                    with self.subTest(query=query, direction=direction, operation="direct"):
                        expected = cold_graph.direct_query(self.legacy, self.structure, query, direction=direction)
                        actual = cold_partitions.direct_query(graph, structure, query, direction=direction)
                        self.assertEqual(actual["targets"], expected["targets"])
                        for key in ("relations", "unresolved"):
                            self.assertEqual(
                                [_strip_partition_fields(edge) for edge in actual[key]],
                                [_strip_partition_fields(edge) for edge in expected[key]],
                            )
                        for key, value in expected["stats"].items():
                            if key != "scanned_edge_total":
                                self.assertEqual(actual["stats"][key], value)
                for direction in ("outbound", "inbound", "both"):
                    for depth in range(5):
                        with self.subTest(query=query, direction=direction, depth=depth):
                            expected = cold_graph.explore_query(
                                self.legacy, self.structure, query, direction=direction, depth=depth,
                            )
                            actual = cold_partitions.explore_query(
                                graph, structure, query, direction=direction, depth=depth,
                            )
                            for key in ("targets", "nodes", "frontier"):
                                self.assertEqual(actual[key], expected[key])
                            for key in ("relations", "unresolved"):
                                self.assertEqual(
                                    [_strip_partition_fields(edge) for edge in actual[key]],
                                    [_strip_partition_fields(edge) for edge in expected[key]],
                                )
                            for key, value in expected["stats"].items():
                                self.assertEqual(actual["stats"][key], value)

    def test_partitioned_pagination_is_lossless_and_cursor_bound(self):
        cases = (
            ("dependencies", ("pkg/a.py",), {}),
            ("references", ("base.py.helper",), {}),
            ("impact", ("pkg/a.py",), {"direction": "inbound", "depth": 2}),
            ("graph", ("pkg/a.py",), {"direction": "both", "depth": 1}),
        )
        for operation, args, options in cases:
            with self.subTest(operation=operation):
                unbounded = self._call(operation, *args, **options, output_bytes=None)
                keys = ("targets", "relations", "unresolved")
                if operation in ("impact", "graph"):
                    keys += ("nodes", "frontier")
                collected = {key: [] for key in keys}
                cursor = None
                pages = 0
                while True:
                    result = self._call(
                        operation, *args, **options, limit=1,
                        output_bytes=16384, cursor=cursor,
                    )
                    self.assertLessEqual(len(cold._navigation_json_output(result)), 16384)
                    for key in keys:
                        collected[key].extend(result[key])
                    pages += 1
                    self.assertLess(pages, 500)
                    if result["output"]["complete"]:
                        self.assertIsNone(result["output"]["next_cursor"])
                        break
                    cursor = result["output"]["next_cursor"]
                for key in keys:
                    self.assertEqual(collected[key], unbounded[key], key)
        first = self._call("dependencies", "pkg/a.py", limit=1, output_bytes=4096)
        cursor = first["output"]["next_cursor"]
        self.assertIsNotNone(cursor)
        with self.assertRaises(cold.ColdArchiveError):
            self._call("references", "base.py.helper", cursor=cursor, output_bytes=4096)

    def test_partitioned_l6_context_matches_legacy_selection_and_verifies_slices(self):
        partitioned = self._call("context", "run", depth=2, output_bytes=None)
        repeated = self._call("context", "run", depth=2, output_bytes=None)
        self.assertEqual(partitioned, repeated)
        self.assertEqual(partitioned["evidence"]["graph_storage"], "PARTITIONED")
        with self.legacy_archive.open("rb") as stream:
            legacy = cold.context_cold(stream, "run", depth=2, output_bytes=None)
        # Ranked direct excerpts may be ordered differently by L5's indexed
        # retrieval. The evidence and byte-identical slices must remain intact.
        self.assertEqual(
            sorted(item["id"] for item in partitioned["items"]),
            sorted(item["id"] for item in legacy["items"]),
        )
        for item in partitioned["items"]:
            if item["type"] != "excerpt":
                continue
            source = self.sources[item["path"]]
            excerpt = source[item["byte_start"]:item["byte_end"]]
            self.assertEqual(item["text"].encode("utf-8"), excerpt)
            self.assertEqual(item["excerpt_sha256"], hashlib.sha256(excerpt).hexdigest())
            self.assertEqual(item["source_sha256"], hashlib.sha256(source).hexdigest())

    def test_operation_limits_fail_closed_without_partial_results(self):
        with partition_options(), mock.patch.object(
            cold_partitions, "MAX_SCANNED_EDGES_PER_OPERATION", 1,
        ), self.archive.open("rb") as stream:
            with self.assertRaises(cold_partitions.PartitionOperationLimit):
                cold.dependencies_cold(stream, "pkg/a.py", output_bytes=None)
        with partition_options(), mock.patch.object(
            cold_partitions, "MAX_DIRECT_RECORDS_PER_OPERATION", 1,
        ), self.archive.open("rb") as stream:
            with self.assertRaises(cold_partitions.PartitionOperationLimit):
                cold.dependencies_cold(stream, "pkg/a.py", output_bytes=None)
        with partition_options(), mock.patch.object(
            cold_partitions, "MAX_EXPLORED_RELATIONS_PER_OPERATION", 1,
        ), self.archive.open("rb") as stream:
            with self.assertRaises(cold_partitions.PartitionOperationLimit):
                cold.impact_cold(stream, "pkg/a.py", depth=2, output_bytes=None)

    def test_tampered_partition_chunk_is_rejected(self):
        with self.archive.open("rb") as stream:
            payloads = cold.decode_cold(stream)
        manifest = json.loads(payloads[GRAPH_PATH])
        chunk = None
        partition = None
        for index, record in enumerate(manifest["partitions"]):
            descriptor = json.loads(payloads[record["descriptor_path"]])
            if descriptor["outgoing"]["chunks"]:
                partition = index
                chunk = descriptor["outgoing"]["chunks"][0]
                break
        self.assertIsNotNone(chunk)
        raw = payloads[chunk["path"]]
        payloads[chunk["path"]] = raw[:-1] + bytes([raw[-1] ^ 1])
        tampered = self.archive.with_name("tampered.cold")
        with tampered.open("wb") as stream:
            cold.write_cold(payloads, stream, method="zlib", decoder_min="0.3.0")
        with partition_options(), tampered.open("rb") as stream:
            _decoder, _structure, graph = cold._l5_graph_context(stream)
            with self.assertRaisesRegex(ValueError, "digest|identity"):
                graph._outgoing(partition, 0)

    def test_previous_decoder_version_rejects_partitioned_archive(self):
        for version in ("0.1.0", "0.2.0"):
            with self.subTest(version=version), mock.patch.object(
                cold, "DECODER_VERSION", version,
            ), self.archive.open("rb") as stream:
                with self.assertRaises(cold.ColdArchiveError):
                    cold.info_cold(stream)
        with mock.patch.object(cold, "DECODER_VERSION", "0.2.0"), self.v1_archive.open("rb") as stream:
            self.assertEqual(cold.info_cold(stream)["header"]["decoder_min"], "0.2.0")
            self.assertEqual(cold.verify_cold(stream)["verification_scope"], "FULL")
        with self.legacy_archive.open("rb") as stream:
            self.assertEqual(cold.info_cold(stream)["header"]["decoder_min"], "0.1.0")
            self.assertEqual(cold.verify_cold(stream)["verification_scope"], "FULL")

    def test_version1_partitioned_reader_remains_logically_equivalent(self):
        cases = (
            (cold.dependencies_cold, "pkg/a.py", {"direction": "outbound"}),
            (cold.references_cold, "base.py.helper", {}),
            (cold.impact_cold, "pkg/a.py", {"direction": "both", "depth": 2}),
            (cold.graph_cold, "base.py.helper", {"direction": "inbound", "depth": 2}),
        )
        with partition_options(), self.v1_archive.open("rb") as old, self.archive.open("rb") as new:
            for function, query, options in cases:
                with self.subTest(operation=function.__name__, query=query):
                    expected = function(old, query, **options, output_bytes=None)
                    actual = function(new, query, **options, output_bytes=None)
                    keys = ["targets", "relations", "unresolved"]
                    if function in (cold.impact_cold, cold.graph_cold):
                        keys += ["nodes", "frontier"]
                    for key in keys:
                        self.assertEqual(actual[key], expected[key], key)
                    for key, value in expected["stats"].items():
                        if key != "scanned_edge_total":
                            self.assertEqual(actual["stats"][key], value, key)

    def test_reserved_partition_prefix_cannot_be_project_source(self):
        reserved = ".dumpit-cold/graph/partitions/000000/manifest.json"
        with self.assertRaisesRegex(ValueError, "Reserved COLD path"):
            gui._write_cold_dump_atomic(
                self.archive.with_name("reserved.cold"), {reserved: b"data"}, cold_level="L5",
            )
        with self.assertRaisesRegex(ValueError, "Reserved COLD path"):
            build_index({reserved: b"data"}, "L4")

    def test_streamed_payload_identity_change_fails_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            source = base / "payload.bin"
            source.write_bytes(b"before")
            payload = FilePayload(source)
            source.write_bytes(b"after!")
            with (base / "invalid.cold").open("wb") as stream:
                with self.assertRaisesRegex(cold.ColdArchiveError, "identity changed"):
                    cold.write_cold({"payload.bin": payload}, stream)

    def test_standalone_and_integrated_partitioned_commands_are_equivalent(self):
        archive = self.archive.with_name("standalone-partitioned.cold")
        with mock.patch.object(cold_graph, "MAX_EDGES", 4):
            write_legacy_l5_fixture(archive, self.sources)
        commands = (
            ("verify", archive),
            ("structure", archive, "pkg/a.py", "--output-bytes", 65536),
            ("dependencies", archive, "pkg/a.py", "--output-bytes", 65536),
            ("references", archive, "base.py.helper", "--output-bytes", 65536),
            ("impact", archive, "pkg/a.py", "--depth", 2, "--output-bytes", 65536),
            ("graph", archive, "pkg/a.py", "--depth", 1, "--output-bytes", 65536),
            ("context", archive, "run", "--depth", 2, "--output-bytes", 65536),
        )
        for command in commands:
            with self.subTest(command=command[0]):
                integrated = self._run(archive, False, *command)
                standalone = self._run(archive, True, *command)
                self.assertEqual(integrated.returncode, 0, integrated.stderr)
                self.assertEqual(standalone.returncode, 0, standalone.stderr)
                self.assertEqual(standalone.stdout, integrated.stdout)
                self.assertEqual(standalone.stderr, integrated.stderr)


if __name__ == "__main__":
    unittest.main()
