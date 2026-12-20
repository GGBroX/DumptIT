"""Compact L5 binary codec and bounded chunk writer tests."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dumpit_tool import cold_graph as legacy
from dumpit_tool.cold_compact import (
    CompactIncomingWriter,
    CompactOutgoingWriter,
    decode_incoming_chunk,
    decode_outgoing_chunk,
    encode_incoming_chunk,
    encode_outgoing_chunk,
    read_payload_bytes,
)
from dumpit_tool.cold_payloads import Payload


NODE_IDS = ["l5f:a", "l5f:b", "l5s:helper"]
NODE_NUMBERS = {identifier: index for index, identifier in enumerate(NODE_IDS)}
NODE_PATHS = {"l5f:a": "a.py", "l5f:b": "b.py", "l5s:helper": "a.py"}
NODE_PARTITIONS = {"l5f:a": 0, "l5s:helper": 0, "l5f:b": 1}


def _edge(target: str | None, line: int, details: dict | None = None) -> dict:
    record = {
        "source": "l5f:a",
        "target": target,
        "relation": "references",
        "path": "a.py",
        "line": line,
        "column": line - 1,
        "detection": "ast_reference",
        "resolution": "unresolved" if target is None else "resolved",
        "details": details or {"match_model": "name", "value": "helper"},
    }
    edge = {"id": legacy._edge_id(record), **record}
    edge.update({
        "source_partition": 0,
        "source_path": "a.py",
        "target_partition": NODE_PARTITIONS[target] if target is not None else None,
        "target_path": NODE_PATHS[target] if target is not None else None,
    })
    return edge


class ColdCompactTests(unittest.TestCase):
    def test_outgoing_round_trip_preserves_full_records_and_json_types(self):
        edges = [
            _edge("l5s:helper", 1, {
                "text": "repeat", "nested": ["repeat", -7, 0, 2.5, True, False, None],
                "object": {"repeat": "repeat", "unicode": "Δ"},
            }),
            _edge(None, 2, {"reason": "unresolved", "attempts": 3}),
            _edge("l5f:b", 3, {"repeat": "repeat"}),
        ]
        encoded = encode_outgoing_chunk(edges, NODE_NUMBERS)
        self.assertEqual(encoded, encode_outgoing_chunk(edges, NODE_NUMBERS))
        decoded = decode_outgoing_chunk(encoded, NODE_IDS, NODE_PATHS, NODE_PARTITIONS)
        self.assertEqual(decoded, edges)
        self.assertEqual(encode_outgoing_chunk(decoded, NODE_NUMBERS), encoded)
        with self.assertRaisesRegex(ValueError, "Trailing"):
            decode_outgoing_chunk(encoded + b"\x00", NODE_IDS, NODE_PATHS, NODE_PARTITIONS)

    def test_non_finite_and_unknown_values_fail_closed(self):
        edge = _edge(None, 1)
        edge["details"] = {"value": float("nan")}
        with self.assertRaisesRegex(ValueError, "non-finite"):
            encode_outgoing_chunk([edge], NODE_NUMBERS)
        edge["details"] = {"value": {1, 2}}
        with self.assertRaisesRegex(ValueError, "non-JSON"):
            encode_outgoing_chunk([edge], NODE_NUMBERS)

    def test_incoming_round_trip_and_trailing_bytes(self):
        edges = [_edge("l5f:b", 1), _edge("l5f:b", 2, {"value": "different"})]
        encoded = encode_incoming_chunk(edges, NODE_NUMBERS)
        self.assertEqual(
            decode_incoming_chunk(encoded, NODE_IDS, NODE_PATHS, NODE_PARTITIONS), edges,
        )
        with self.assertRaisesRegex(ValueError, "Trailing"):
            decode_incoming_chunk(encoded + b"\x00", NODE_IDS, NODE_PATHS, NODE_PARTITIONS)

    def test_bounded_writers_preserve_every_record(self):
        edges = [_edge("l5s:helper" if index % 2 else None, index + 1) for index in range(5)]
        incoming_edges = [
            _edge("l5f:b", index + 10, {"value": index}) for index in range(5)
        ]
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            payloads: dict[str, object] = {}
            outgoing = CompactOutgoingWriter(payloads, base, 0, NODE_NUMBERS, 2, 2048)
            for edge in edges:
                outgoing.write(edge)
            outgoing.finish()
            incoming = CompactIncomingWriter(
                payloads, base, 1, NODE_NUMBERS, 2, 2048, NODE_PATHS, NODE_PARTITIONS,
            )
            for edge in incoming_edges:
                incoming.write({
                    key: edge[key]
                    for key in (
                        "source", "target", "relation", "line", "column",
                        "detection", "resolution", "details",
                    )
                })
            incoming.finish()
            self.assertEqual(outgoing.edges, len(edges))
            self.assertEqual(incoming.edges, len(incoming_edges))
            self.assertEqual(len(outgoing.chunks), 3)
            self.assertEqual(len(incoming.chunks), 3)
            decoded_edges = []
            decoded_incoming = []
            for chunk in outgoing.chunks:
                payload = payloads[chunk["path"]]
                self.assertIsInstance(payload, Payload)
                raw = read_payload_bytes(payload, 2048)
                self.assertLessEqual(len(raw), 2048)
                decoded_edges.extend(decode_outgoing_chunk(raw, NODE_IDS, NODE_PATHS, NODE_PARTITIONS))
            for chunk in incoming.chunks:
                payload = payloads[chunk["path"]]
                self.assertIsInstance(payload, Payload)
                raw = read_payload_bytes(payload, 2048)
                self.assertLessEqual(len(raw), 2048)
                expanded = decode_incoming_chunk(raw, NODE_IDS, NODE_PATHS, NODE_PARTITIONS)
                expanded_bytes = sum(
                    len(json.dumps(
                        edge, ensure_ascii=False, allow_nan=False,
                        sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8")) + 1
                    for edge in expanded
                )
                self.assertLessEqual(expanded_bytes, 2048)
                decoded_incoming.extend(expanded)
            self.assertEqual(decoded_edges, edges)
            self.assertEqual(decoded_incoming, incoming_edges)


if __name__ == "__main__":
    unittest.main()
