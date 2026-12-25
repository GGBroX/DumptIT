"""Local technical checks for LARGE-C: intra-file partitioned L5 graph."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool import cold_graph_v2 as graph
from dumpit_tool import cold_structure_v2 as structure
from dumpit_tool.cold_codec import dependencies_cold, references_cold
from dumpit_tool.cold_decoder_text import DECODER_TEXT


def write_l5(files, *, method="literal"):
    with structure.build_structure_spool(files) as structure_spool:
        with graph.build_graph_spool(files, structure_spool) as graph_spool:
            output = io.BytesIO()
            v2.write_cold2(
                files, output, method=method, level="L5",
                structure=structure_spool, graph=graph_spool,
            )
    return output


def logical_graph(reader):
    descriptor = reader.root["graph_index"]
    return {
        "nodes": list(reader._iter_tree(descriptor["node_index"], graph.NODE_KIND)),
        "partitions": list(reader._iter_tree(descriptor["partition_index"], graph.PARTITION_KIND)),
        "outgoing": list(reader._iter_tree(descriptor["outgoing_index"], graph.OUTGOING_KIND)),
        "incoming": list(reader._iter_tree(descriptor["incoming_index"], graph.INCOMING_KIND)),
    }


class TestColdLargeC(unittest.TestCase):
    def test_large_file_and_symbols_split_with_stable_identities(self):
        data = (
            "".join(f"C{index:05d} = {index}\n" for index in range(8193))
            + "#" + "x" * (4 * 1024 * 1024 + 1000) + "\n"
        ).encode()
        archive = write_l5({"large.py": data})
        reader = v2.Reader(archive)
        descriptor = reader.root["graph_index"]
        self.assertEqual(descriptor["schema"], graph.SCHEMA)
        self.assertGreater(descriptor["coverage"]["partitions"], 2)
        self.assertGreater(descriptor["coverage"]["nodes"], 8192)
        partitions = list(graph.GraphReader(reader).partitions("large.py"))
        self.assertTrue(any(item["byte_index"] == 1 for item in partitions))
        self.assertTrue(any(item["symbol_slice"] == 1 for item in partitions))
        self.assertTrue(all(item["node_count"] <= graph.MAX_PARTITION_NODES for item in partitions))
        file_nodes = [key for key, value in reader._iter_tree(
            descriptor["node_index"], graph.NODE_KIND,
        ) if value["type"] == "file"]
        self.assertEqual(len(file_nodes), 1)
        self.assertEqual(reader.verify()["graph"]["integrity"], "VERIFIED")
        self.assertEqual(b"".join(reader.iter_file("large.py")), data)

    def test_cross_partition_outgoing_and_incoming_are_selective(self):
        data = (
            "def caller():\n    return target()\n#"
            + "x" * (4 * 1024 * 1024)
            + "\ndef target():\n    return 1\n"
        ).encode()
        archive = write_l5({"cross.py": data})
        outgoing = dependencies_cold(archive, "caller")
        self.assertEqual(outgoing["total"], 1)
        edge = outgoing["edges"][0]
        self.assertNotEqual(edge["source_partition"], edge["target_partition"])
        self.assertEqual(edge["source_path"], edge["target_path"])
        archive.seek(0)
        incoming = references_cold(archive, "target")
        self.assertEqual(incoming["total"], 1)
        self.assertEqual(incoming["edges"][0]["id"], edge["id"])
        reader = v2.Reader(archive)
        native = graph.GraphReader(reader)
        target = native.resolve_targets("target")[0]
        records = list(native.incident(target["id"], "incoming"))
        self.assertEqual(len(records), 1)
        self.assertLessEqual(native.scanned_edges, 1)

    def test_identities_do_not_depend_on_physical_segments(self):
        files = {"a.py": b"def f():\n    return g()\ndef g():\n    return 1\n"}
        with mock.patch.object(v2, "CHUNK_BYTES", 8):
            small = write_l5(files)
        with mock.patch.object(v2, "CHUNK_BYTES", 1024):
            large = write_l5(files)
        self.assertEqual(logical_graph(v2.Reader(small)), logical_graph(v2.Reader(large)))
        self.assertNotEqual(
            v2.Reader(small).root["segment_count"],
            v2.Reader(large).root["segment_count"],
        )

    def test_more_than_512_partitions_uses_paged_hierarchy(self):
        files = {f"pkg/f{index:04d}.py": b"VALUE = 1\n" for index in range(513)}
        with mock.patch.object(v2, "PAGE_FANOUT", 4):
            archive = write_l5(files)
        reader = v2.Reader(archive)
        descriptor = reader.root["graph_index"]
        self.assertEqual(descriptor["coverage"]["partitions"], 513)
        self.assertEqual(reader._page(
            descriptor["partition_index"], graph.PARTITION_KIND,
        )["type"], "branch")
        self.assertEqual(len(list(graph.GraphReader(reader).partitions())), 513)

    def test_more_than_20000_relations_are_not_truncated(self):
        archive = write_l5({"many.py": ("__import__('x')\n" * 20001).encode()})
        reader = v2.Reader(archive)
        descriptor = reader.root["graph_index"]
        self.assertEqual(descriptor["coverage"]["relations"], 20001)
        self.assertFalse(descriptor["truncated"])
        verified = reader.verify()["graph"]
        self.assertEqual(verified["relations"], 20001)
        self.assertEqual(verified["incoming_projections"], 0)

    def test_python_fragment_graph_preserves_lines_scopes_and_future_timing(self):
        files = {
            "complex.py": (
                "from __future__ import barry_as_FLUFL\n"
                "class Base:\n"
                "    pass\n"
                "value = 1 <> 2\n"
                "def missing(value):\n"
                "    return value\n"
                "class Complex(Base):\n"
                "    value = missing(\n"
                "        1\n"
                "    )\n"
                "    def method(self):\n"
                "        return self.value\n"
            ).encode(),
            "bad.py": b"value = 1\nfrom __future__ import annotations\n",
            "nested.py": (
                b"class C:\n"
                b"    from __future__ import barry_as_FLUFL\n"
                b"    value = 1 <> 2\n"
            ),
        }
        reader = v2.Reader(write_l5(files))
        self.assertNotIn(
            "python_parse_failed", structure.structure_file(reader, "complex.py")["warnings"],
        )
        symbols = list(structure.iter_symbols(reader, path="complex.py"))
        class_id = next(item["id"] for item in symbols if item["name"] == "Complex")
        method_id = next(item["id"] for item in symbols if item["name"] == "method")
        native = graph.GraphReader(reader)
        edges = [
            native._validate_edge(record, key, "outgoing")
            for key, record in logical_graph(reader)["outgoing"]
        ]
        class_call = next(
            edge for edge in edges
            if edge["path"] == "complex.py" and edge["line"] == 8 and edge["relation"] == "calls"
        )
        self.assertEqual(class_call["source"], class_id)
        method_reference = next(
            edge for edge in edges
            if edge["path"] == "complex.py" and edge["line"] == 12
            and edge["relation"] == "references"
        )
        self.assertEqual(method_reference["source"], method_id)
        misplaced = next(
            edge for edge in edges
            if edge["path"] == "bad.py" and edge["relation"] == "imports"
        )
        self.assertEqual(misplaced["line"], 2)
        self.assertEqual(misplaced["details"]["module"], "__future__")
        nested = next(
            edge for edge in edges
            if edge["path"] == "nested.py" and edge["relation"] == "imports"
        )
        self.assertEqual(nested["line"], 2)
        self.assertEqual(nested["details"]["module"], "__future__")
        self.assertEqual(reader.verify()["integrity"], "VERIFIED")

    def test_large_python_class_graph_avoids_quadratic_symbol_rescans(self):
        count = 20000
        data = ("class Large:\n" + "".join(
            f"    def method_{index:05d}(self):\n"
            f"        return \"xxxxxxxxxxxxxxxxxxxxxxxx\"\n"
            for index in range(count)
        )).encode()
        reader = v2.Reader(write_l5({"large.py": data}))
        descriptor = reader.root["graph_index"]
        self.assertEqual(descriptor["coverage"]["nodes"], count + 3)
        self.assertEqual(descriptor["coverage"]["relations"], 0)
        self.assertFalse(descriptor["truncated"])
        symbols = list(structure.iter_symbols(reader, path="large.py"))
        self.assertEqual(len(symbols), count + 2)
        self.assertEqual(symbols[-1]["name"], f"method_{count - 1:05d}")
        self.assertEqual(symbols[-1]["ordinal"], count + 1)
        self.assertEqual(reader.verify()["graph"]["integrity"], "VERIFIED")

    def test_standalone_l5_graph_commands(self):
        files = {
            "a.py": b"import b\ndef alpha():\n    return b.beta()\n",
            "b.py": b"def beta():\n    return 1\n",
        }
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "export.cold"
            archive.write_bytes(write_l5(files).getvalue())
            decoder = Path(folder) / "decoder.txt"
            decoder.write_text(DECODER_TEXT, encoding="utf-8", newline="\n")
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
            commands = (
                ("verify",),
                ("dependencies", "a.py"),
                ("references", "beta"),
                ("impact", "beta", "--depth", 1),
                ("graph", "a.py", "--depth", 1),
            )
            for command in commands:
                with self.subTest(command=command[0]):
                    standalone = subprocess.run(
                        [sys.executable, str(decoder), command[0], str(archive), *(str(item) for item in command[1:])],
                        capture_output=True, timeout=60, env=environment,
                    )
                    self.assertEqual(standalone.returncode, 0, standalone.stderr)
                    result = json.loads(standalone.stdout)
                    if command[0] == "verify":
                        self.assertEqual(result["graph"]["schema"], graph.SCHEMA)
                    else:
                        self.assertEqual(result["operation"], command[0])


if __name__ == "__main__":
    unittest.main()
