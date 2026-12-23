"""Explicit COLD/1 L5 fixtures for historical reader compatibility tests."""
from __future__ import annotations

from pathlib import Path
import tempfile

from dumpit_tool import cold_codec as cold
from dumpit_tool.cold_levels import GRAPH_PATH, INDEX_PATH, build_index
from dumpit_tool.cold_partitions import build_dependency_graph_archive
from dumpit_tool.cold_search import build_context_index


def write_legacy_l5_fixture(out_path: Path, files: dict[str, bytes], *, observer=None) -> None:
    """Reproduce the pre-E GUI L5 representation without routing production export."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    archive_files: dict[str, object] = dict(files)
    structure_raw = build_index(files, "L4", observer=observer)
    archive_files[INDEX_PATH] = structure_raw
    with tempfile.TemporaryDirectory(prefix="dumpit-cold-legacy-graph-") as graph_spool:
        graph_payloads, _decoder_min, _graph_info = build_dependency_graph_archive(
            files, structure_raw, Path(graph_spool), observer=observer,
        )
        archive_files.update(graph_payloads)
        with tempfile.TemporaryDirectory(prefix="dumpit-cold-legacy-context-") as context_spool:
            context_payloads, _context_info = build_context_index(
                files, structure_raw, graph_payloads[GRAPH_PATH],
                Path(context_spool), observer=observer,
            )
            archive_files.update(context_payloads)
            instructions = (
                b"DUMP-COLD/1 | L5 | Explicit historical fixture with pre-E indexes.\n"
            )
            with out_path.open("wb") as stream:
                cold.write_cold(
                    archive_files, stream, method="zlib", decoder_min="0.4.0",
                    instructions=instructions, observer=observer,
                )
