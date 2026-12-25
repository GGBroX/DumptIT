"""Atomic, lossless block optimization for current single-file COLD/2 L5 archives.

The streaming writer and source prefix remain unchanged. Only the current
structure/graph/context metadata region is rewritten with logical page references.
"""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
import struct
import tempfile

from .cold_codec_v2 import (
    BLOCK_DECODER_MIN,
    BLOCK_DIRECTORY_ENTRY,
    COPY_BYTES,
    FOOTER,
    FOOTER_MAGIC,
    MAGIC,
    MAX_BLOCK_DIRECTORY_BYTES,
    MAX_BLOCK_PAGES,
    MAX_BLOCK_RAW_BYTES,
    MAX_PAGE_DIRECTORY_BYTES,
    MAX_ROOT_BYTES,
    METADATA_BLOCK_VERSION,
    PAGE_DIRECTORY_ENTRY,
    Cold2Error,
    Reader,
    _check_ref,
    _encode_metadata_block,
    _json_bytes,
    _logical_ref,
    _uint,
)

_PHYSICAL_REF_FIELDS = {"offset", "length", "sha256", "first", "last"}


def _fail(message: str):
    raise Cold2Error(message)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _current_tree_specs(root):
    from . import cold_context_v2 as context
    from . import cold_graph_v2 as graph
    from . import cold_structure_v2 as structure

    if root.get("decoder_min") != "0.10.0" or "metadata_blocks" in root:
        _fail("Block optimization requires an unoptimized decoder 0.10.0 L5 archive")
    if root.get("level") != "L5" or root.get("graph_index", {}).get("schema") != graph.SCHEMA:
        _fail("Block optimization supports only the current L5 graph/5 layout")
    if root.get("structure_index", {}).get("schema") != structure.SCHEMA:
        _fail("Block optimization supports only the current L4 structure/2 layout")
    context_descriptor = root.get("context_index")
    if context_descriptor is not None and context_descriptor.get("schema") != context.SCHEMA:
        _fail("Block optimization supports only the current L5 context/3 layout")
    specs = [
        ("structure_index", (
            ("inventory_index", structure.INVENTORY_KIND),
            ("coverage_index", structure.COVERAGE_KIND),
            ("symbol_index", structure.SYMBOLS_KIND),
            ("locator_index", structure.LOCATORS_KIND),
        )),
        ("graph_index", (
            ("node_index", graph.NODE_KIND),
            ("partition_index", graph.PARTITION_KIND),
            ("outgoing_index", graph.OUTGOING_KIND),
            ("incoming_index", graph.INCOMING_KIND),
        )),
    ]
    if context_descriptor is not None:
        specs.append(("context_index", (
            ("terms_index", context.TERMS_KIND),
            ("postings_index", context.POSTINGS_KIND),
            ("line_index", context.LINES_KIND),
            ("coverage_index", context.COVERAGE_KIND),
        )))
    return specs


def _logical_digest(reader, ref, kind):
    digest = hashlib.sha256()
    count = 0
    for key, value in reader._iter_tree(ref, kind):
        row = _json_bytes([key, value])
        digest.update(len(row).to_bytes(8, "big"))
        digest.update(row)
        count += 1
    return {"records": count, "sha256": digest.hexdigest()}


def _file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            chunk = stream.read(COPY_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class _BlockOptimizer:
    def __init__(self, reader, specs, folder, *, observer=None):
        self.reader = reader
        self.specs = specs
        self.folder = Path(folder)
        self.observer = observer
        self.blocks = tempfile.TemporaryFile(prefix="dumpit-cold2-blocks-", dir=self.folder)
        self.block_directory = tempfile.TemporaryFile(prefix="dumpit-cold2-block-directory-", dir=self.folder)
        self.page_directory = tempfile.TemporaryFile(prefix="dumpit-cold2-page-directory-", dir=self.folder)
        self.page_ids = {}
        self.visiting = set()
        self.source_intervals = []
        self.target_intervals = []
        self.new_refs = {}
        self.pending_pages = []
        self.pending_ids = []
        self.pending_bytes = 0
        self.block_count = 0
        self.page_count = 0
        self.category = None
        self.categories = {}
        self.metadata_start = None

    def _checkpoint(self):
        if self.observer is not None:
            self.observer.checkpoint()

    def close(self):
        self.blocks.close()
        self.block_directory.close()
        self.page_directory.close()

    def _physical(self, ref):
        _check_ref(ref)
        if set(ref) != _PHYSICAL_REF_FIELDS:
            _fail("Nested logical or unknown metadata references are not accepted for optimization")
        if ref["offset"] < len(MAGIC) or ref["offset"] + ref["length"] > self.reader.root_offset:
            _fail("Metadata reference outside the original COLD/2 payload")
        return ref

    def _collect_source_tree(self, ref, kind, seen, depth, leaf_callback=None):
        if ref is None:
            return
        if depth > 64:
            _fail("Source metadata tree exceeds the optimization depth bound")
        ref = self._physical(ref)
        offset = ref["offset"]
        if offset in seen:
            _fail("Cycle or duplicate reference in source metadata")
        seen.add(offset)
        page = self.reader._page(ref, kind)
        self.source_intervals.append((offset, ref["length"]))
        if page["type"] == "branch":
            for child in page["children"]:
                self._collect_source_tree(child, kind, seen, depth + 1, leaf_callback)
        elif leaf_callback is not None:
            for entry in page["entries"]:
                leaf_callback(entry["value"])

    def collect_source_intervals(self):
        seen = set()

        def segment(record):
            if not isinstance(record, dict):
                _fail("Invalid source segment during optimization")
            offset = _uint(record["offset"])
            length = _uint(record["stored_bytes"])
            if not length:
                _fail("Empty source segment during optimization")
            self.source_intervals.append((offset, length))

        def source(desc):
            if not isinstance(desc, dict) or "segments" not in desc:
                _fail("Invalid source descriptor during optimization")
            self._collect_source_tree(desc["segments"], "segments", seen, 0, segment)

        self._collect_source_tree(self.reader.root["source_index"], "sources", seen, 0, source)

    def _flush_block(self):
        if not self.pending_pages:
            return
        self._checkpoint()
        if self.block_count >= MAX_BLOCK_DIRECTORY_BYTES // BLOCK_DIRECTORY_ENTRY.size:
            _fail("Metadata block directory exceeds its format bound")
        stored = _encode_metadata_block(self.pending_pages)
        block_id = self.block_count
        relative_offset = self.blocks.tell()
        self.blocks.write(stored)
        self.block_directory.write(BLOCK_DIRECTORY_ENTRY.pack(
            relative_offset, len(stored), hashlib.sha256(stored).digest(),
        ))
        first_page = self.pending_ids[0]
        for page_index, page_id in enumerate(self.pending_ids):
            if page_id != first_page + page_index:
                _fail("Nonsequential logical page identifier during block construction")
            self.page_directory.write(PAGE_DIRECTORY_ENTRY.pack(block_id, page_index))
        stats = self.categories[self.category]
        stats["blocks"] += 1
        stats["stored_bytes"] += len(stored)
        self.block_count += 1
        self.pending_pages = []
        self.pending_ids = []
        self.pending_bytes = 0

    def _start_category(self, category):
        self._flush_block()
        self.category = category
        self.categories[category] = {"pages": 0, "raw_page_bytes": 0, "blocks": 0, "stored_bytes": 0}

    def _add_page(self, raw):
        if (self.pending_pages
                and (self.pending_bytes + len(raw) > MAX_BLOCK_RAW_BYTES
                     or len(self.pending_pages) >= MAX_BLOCK_PAGES)):
            self._flush_block()
        if self.page_count >= MAX_PAGE_DIRECTORY_BYTES // PAGE_DIRECTORY_ENTRY.size:
            _fail("Logical page directory exceeds its format bound")
        page_id = self.page_count
        self.page_count += 1
        if self.page_count % 256 == 0:
            self._checkpoint()
        self.pending_pages.append(raw)
        self.pending_ids.append(page_id)
        self.pending_bytes += len(raw)
        stats = self.categories[self.category]
        stats["pages"] += 1
        stats["raw_page_bytes"] += len(raw)
        if self.pending_bytes == MAX_BLOCK_RAW_BYTES or len(self.pending_pages) == MAX_BLOCK_PAGES:
            self._flush_block()
        return page_id

    def _process_tree(self, ref, kind, depth=0):
        if ref is None:
            return None
        if depth > 64:
            _fail("Metadata tree exceeds the optimization depth bound")
        ref = self._physical(ref)
        offset = ref["offset"]
        if offset in self.visiting:
            _fail("Cycle detected in metadata references")
        if offset in self.page_ids:
            _fail("Duplicate or shared metadata page reference")
        self.visiting.add(offset)
        try:
            page = self.reader._page(ref, kind)
            if page["type"] == "branch":
                children = [
                    self._process_tree(child, kind, depth + 1)
                    for child in page["children"]
                ]
                page = dict(page)
                page["children"] = children
            raw = _json_bytes(page)
            page_id = self._add_page(raw)
            self.page_ids[offset] = page_id
            self.target_intervals.append((offset, ref["length"]))
            return _logical_ref(page_id, ref)
        finally:
            self.visiting.remove(offset)

    def process(self):
        self.collect_source_intervals()
        for category, trees in self.specs:
            self._start_category(category)
            self.new_refs[category] = {}
            descriptor = self.reader.root[category]
            for field, kind in trees:
                self.new_refs[category][field] = self._process_tree(descriptor[field], kind)
        self._flush_block()
        self._validate_intervals()

    def _validate_intervals(self):
        if not self.target_intervals:
            _fail("No supported L5 metadata pages found")
        self.metadata_start = min(offset for offset, _length in self.target_intervals)
        if any(offset + length > self.metadata_start for offset, length in self.source_intervals):
            _fail("Source and target metadata regions overlap or are interleaved")
        expected = len(MAGIC)
        for offset, length in sorted(self.source_intervals + self.target_intervals):
            if offset != expected or length <= 0:
                _fail(
                    "Noncontiguous, overlapping or unknown COLD/2 payload layout: "
                    f"offset={offset}, expected={expected}, length={length}"
                )
            expected = offset + length
        if expected != self.reader.root_offset:
            _fail("Metadata regions do not end at the original COLD/2 root")

    def _copy_spool(self, spool, output):
        spool.flush()
        length = spool.tell()
        spool.seek(0)
        digest = hashlib.sha256()
        remaining = length
        while remaining:
            self._checkpoint()
            chunk = spool.read(min(COPY_BYTES, remaining))
            if not chunk:
                _fail("Truncated temporary optimization spool")
            output.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        return length, digest.hexdigest()

    def _write_block_directory(self, output):
        self.block_directory.flush()
        length = self.block_directory.tell()
        self.block_directory.seek(0)
        digest = hashlib.sha256()
        for _ in range(self.block_count):
            entry = self.block_directory.read(BLOCK_DIRECTORY_ENTRY.size)
            if len(entry) != BLOCK_DIRECTORY_ENTRY.size:
                _fail("Truncated temporary block directory")
            relative, stored_length, stored_digest = BLOCK_DIRECTORY_ENTRY.unpack(entry)
            absolute = _uint(self.metadata_start + relative)
            packed = BLOCK_DIRECTORY_ENTRY.pack(absolute, stored_length, stored_digest)
            output.write(packed)
            digest.update(packed)
        if self.block_directory.read(1):
            _fail("Unexpected trailing temporary block directory data")
        return length, digest.hexdigest()

    def _check_input_unchanged(self, input_path, expected):
        opened = os.fstat(self.reader.stream.fileno())
        current = input_path.stat()
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns")
        if (tuple(getattr(opened, field) for field in fields) != expected
                or tuple(getattr(current, field) for field in fields) != expected):
            _fail("Input archive changed during block optimization")

    def write_atomic(self, input_path, output_path, expected_input_stat):
        input_path = Path(input_path)
        output_path = Path(output_path)
        if input_path.resolve() == output_path.resolve():
            _fail("Input and output archive paths must differ")
        if not output_path.parent.is_dir():
            _fail("Output parent directory does not exist")
        self._check_input_unchanged(input_path, expected_input_stat)
        temporary_name = None
        try:
            with tempfile.NamedTemporaryFile(
                prefix=output_path.name + ".", suffix=".tmp",
                dir=output_path.parent, delete=False,
            ) as output:
                temporary_name = output.name
                remaining = self.metadata_start
                position = 0
                while remaining:
                    self._checkpoint()
                    chunk = self.reader.read_at(position, min(COPY_BYTES, remaining))
                    output.write(chunk)
                    position += len(chunk)
                    remaining -= len(chunk)
                block_bytes, _blocks_sha = self._copy_spool(self.blocks, output)
                block_directory_offset = output.tell()
                block_directory_bytes, block_directory_sha = self._write_block_directory(output)
                page_directory_offset = output.tell()
                page_directory_bytes, page_directory_sha = self._copy_spool(self.page_directory, output)
                if block_bytes + block_directory_bytes + page_directory_bytes == 0:
                    _fail("Empty optimized metadata region")

                root = copy.deepcopy(self.reader.root)
                for category, trees in self.specs:
                    for field, _kind in trees:
                        root[category][field] = self.new_refs[category][field]
                if "context_index" in root:
                    root["context_index"]["structure_sha256"] = _sha256(_json_bytes(root["structure_index"]))
                    root["context_index"]["graph_sha256"] = _sha256(_json_bytes(root["graph_index"]))
                root["decoder_min"] = BLOCK_DECODER_MIN
                root["metadata_blocks"] = {
                    "version": METADATA_BLOCK_VERSION,
                    "metadata_start": self.metadata_start,
                    "block_directory": {
                        "offset": block_directory_offset,
                        "length": block_directory_bytes,
                        "sha256": block_directory_sha,
                    },
                    "page_directory": {
                        "offset": page_directory_offset,
                        "length": page_directory_bytes,
                        "sha256": page_directory_sha,
                    },
                }
                raw_root = _json_bytes(root)
                if len(raw_root) > MAX_ROOT_BYTES:
                    _fail("Optimized COLD/2 root exceeds its format bound")
                root_offset = output.tell()
                if root_offset != page_directory_offset + page_directory_bytes:
                    _fail("Noncanonical optimized directory layout")
                _uint(root_offset + len(raw_root) + FOOTER.size)
                output.write(raw_root)
                prefix = struct.pack(
                    "<16sQQ32s", FOOTER_MAGIC, root_offset, len(raw_root),
                    hashlib.sha256(raw_root).digest(),
                )
                output.write(prefix + hashlib.sha256(prefix).digest())
                output.flush()
                os.fsync(output.fileno())

            with open(temporary_name, "rb") as stream:
                optimized = Reader(stream)
                self._checkpoint()
                verification = optimized.verify()
                self._checkpoint()
                equivalence = self._equivalence(optimized)
                self._checkpoint()
            source_prefix_sha = self._source_prefix_sha256(input_path)
            if self._source_prefix_sha256(temporary_name) != source_prefix_sha:
                _fail("Optimized source prefix differs from the input")
            original_bytes = input_path.stat().st_size
            optimized_bytes = os.path.getsize(temporary_name)
            input_sha = _file_sha256(input_path)
            output_sha = _file_sha256(temporary_name)
            self._check_input_unchanged(input_path, expected_input_stat)
            os.replace(temporary_name, output_path)
            temporary_name = None
            return {
                "input": str(input_path),
                "output": str(output_path),
                "input_bytes": original_bytes,
                "output_bytes": optimized_bytes,
                "reduction_bytes": original_bytes - optimized_bytes,
                "reduction_percent": (original_bytes - optimized_bytes) * 100.0 / original_bytes,
                "input_sha256": input_sha,
                "output_sha256": output_sha,
                "metadata_start": self.metadata_start,
                "source_prefix_bytes": self.metadata_start,
                "source_prefix_sha256": source_prefix_sha,
                "blocks": self.block_count,
                "pages": self.page_count,
                "categories": self.categories,
                "verification": verification,
                "logical_equivalence": equivalence,
                "authenticity": "UNVERIFIED",
            }
        finally:
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name)
                except FileNotFoundError:
                    pass

    def _source_prefix_sha256(self, input_path):
        digest = hashlib.sha256()
        with open(input_path, "rb") as stream:
            remaining = self.metadata_start
            while remaining:
                self._checkpoint()
                chunk = stream.read(min(COPY_BYTES, remaining))
                if not chunk:
                    _fail("Truncated input source prefix")
                digest.update(chunk)
                remaining -= len(chunk)
        return digest.hexdigest()

    def _equivalence(self, optimized):
        result = {}
        for category, trees in self.specs:
            result[category] = {}
            for field, kind in trees:
                before = _logical_digest(self.reader, self.reader.root[category][field], kind)
                after = _logical_digest(optimized, optimized.root[category][field], kind)
                if before != after:
                    _fail(f"Logical metadata equivalence failed for {category}.{field}")
                result[category][field] = before
        return result


def optimize_cold2_file(input_path, output_path, *, observer=None):
    """Optimize one current L5 file and atomically publish only a verified result."""
    input_path = Path(input_path)
    output_path = Path(output_path)
    if input_path.resolve() == output_path.resolve():
        _fail("Input and output archive paths must differ")
    if observer is not None:
        observer.checkpoint()
    with open(input_path, "rb") as stream:
        stat = os.fstat(stream.fileno())
        expected_input_stat = tuple(
            getattr(stat, field) for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns")
        )
        reader = Reader(stream)
        original_verification = reader.verify()
        if observer is not None:
            observer.checkpoint()
        specs = _current_tree_specs(reader.root)
        with tempfile.TemporaryDirectory(prefix="dumpit-cold2-optimize-") as folder:
            optimizer = _BlockOptimizer(reader, specs, folder, observer=observer)
            try:
                optimizer.process()
                if observer is not None:
                    observer.checkpoint()
                report = optimizer.write_atomic(input_path, output_path, expected_input_stat)
            finally:
                optimizer.close()
    report["original_verification"] = original_verification
    return report
