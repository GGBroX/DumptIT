#!/usr/bin/env python3
"""COLD/1: self-contained compact corpus archive with on-demand navigation.

Python 3.11+ / standard library only.  Not the DUMP-COLD/1 or /2 format.
Store originals in solid ~2 MiB XZ-compressed blocks with a compact manifest,
optional bounded lexical filters and line anchors, and an embedded decoder.
"""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import lzma
import os
import pathlib
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile
import zlib
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from typing import Iterator

FORMAT = "COLD/1"
COLD_INDEX_FORMAT = "COLD-INDEX/1"
TOKEN_RE = re.compile(rb"[a-z0-9_]+")
MAX_INDEX_TOKEN = 128
ANCHOR_LINES = 128
BLOOM_BYTES = 512
BLOOM_BITS = BLOOM_BYTES * 8
CHUNK = 64 * 1024
BLOCK_SIZE = 2 * 1024 * 1024
ZIP_STAMP = (1980, 1, 1, 0, 0, 0)


class ArchiveError(Exception):
    pass


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def safe_relative(path: str) -> str:
    if not path or "\\" in path or "\0" in path or path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise ArchiveError(f"Invalid relative path: {path!r}")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ArchiveError(f"Invalid relative path: {path!r}")
    return path


def zip_write(zf: zipfile.ZipFile, name: str, data: bytes) -> None:
    item = zipfile.ZipInfo(name, ZIP_STAMP)
    item.compress_type = zipfile.ZIP_STORED
    item.create_system = 3
    item.external_attr = (0o100644 << 16)
    zf.writestr(item, data)


def pack(root: pathlib.Path, output: pathlib.Path, block_bytes: int = BLOCK_SIZE,
         level: int = 6) -> dict:
    """Produce the unique COLD format from a directory (no legacy profiles)."""
    root = root.resolve(strict=True)
    output = output.resolve()
    if not root.is_dir():
        raise ArchiveError("Source must be a directory")
    if output.exists():
        raise ArchiveError(f"Refusing to overwrite existing archive: {output}")
    candidates = {}
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (pathlib.Path(current) / d).is_symlink())
        for name in sorted(names):
            file = pathlib.Path(current) / name
            if file.is_file() and not file.is_symlink() and file.resolve() != output:
                rel = safe_relative(file.relative_to(root).as_posix())
                candidates[rel] = file

    class PathPayload:
        def __init__(self, path):
            self.path = path
            self.size = path.stat().st_size
            digest = hashlib.sha256()
            with path.open("rb") as inp:
                for chunk in iter(lambda: inp.read(CHUNK), b""):
                    digest.update(chunk)
            self.sha256 = digest.hexdigest()

        def open(self):
            return self.path.open("rb")

    with output.open("w+b") as handle:
        return pack_sources({name: PathPayload(file) for name, file in candidates.items()},
                            handle, block_bytes=block_bytes, level=level)


def _trigram_bits(a: int, b: int, c: int):
    value = (a << 16) | (b << 8) | c
    mixed = (value * 0x9E3779B1) & 0xFFFFFFFF
    mixed ^= mixed >> 16
    return mixed & (BLOOM_BITS - 1), ((mixed * 0x85EBCA6B) ^ (mixed >> 11)) & (BLOOM_BITS - 1)


def _bloom_query_positions(needle: bytes):
    bits = set()
    for i in range(len(needle) - 2):
        bits.update(_trigram_bits(needle[i], needle[i + 1], needle[i + 2]))
    return sorted(bits)


class _ColdIndexBuilder:
    """File-backed, language-independent ASCII-token and line-anchor index.

    A file with an ASCII token longer than MAX_INDEX_TOKEN is explicitly
    excluded from the inverted index. Searches scan excluded files, so an
    omitted token can never cause a false negative.
    """

    def __init__(self, directory, observer=None):
        self.observer = observer
        self.rows_written = 0
        self.connection = sqlite3.connect(str(pathlib.Path(directory) / "two-index.sqlite"))
        self.connection.execute("PRAGMA journal_mode=OFF")
        self.connection.execute("PRAGMA synchronous=OFF")
        self.connection.executescript("""
            CREATE TABLE anchors(file_id INTEGER NOT NULL, line INTEGER NOT NULL,
                offset INTEGER NOT NULL, PRIMARY KEY(file_id, line)) WITHOUT ROWID;
            CREATE TABLE bloom(file_id INTEGER PRIMARY KEY, mask BLOB NOT NULL);
        """)
        self.unindexed = []
        self.file_id = -1
        self.buffer = b""
        self.complete = True
        self.byte_offset = 0
        self.line = 1
        self.bloom_mask = bytearray(BLOOM_BYTES)
        self.bloom_seen = set()

    def begin_file(self, file_id):
        self.file_id = file_id
        self.buffer = b""
        self.complete = True
        self.byte_offset = 0
        self.line = 1
        self.bloom_mask = bytearray(BLOOM_BYTES)
        self.bloom_seen = set()

    def _emit(self, token):
        if len(token) > MAX_INDEX_TOKEN:
            self.complete = False
        elif len(token) >= 3 and self.complete:
            if token not in self.bloom_seen:
                if len(self.bloom_seen) < 8192:
                    self.bloom_seen.add(token)
                mask = self.bloom_mask
                for i in range(len(token) - 2):
                    bit_a, bit_b = _trigram_bits(token[i], token[i + 1], token[i + 2])
                    mask[bit_a >> 3] |= 1 << (bit_a & 7)
                    mask[bit_b >> 3] |= 1 << (bit_b & 7)

    def feed(self, chunk):
        # Anchors remain valid even if the lexical index is incomplete.
        offset = 0
        while True:
            end = chunk.find(b"\n", offset)
            if end < 0:
                break
            self.line += 1
            if (self.line - 1) % ANCHOR_LINES == 0:
                self.connection.execute(
                    "INSERT INTO anchors(file_id,line,offset) VALUES(?,?,?)",
                    (self.file_id, self.line, self.byte_offset + end + 1))
            offset = end + 1
        self.byte_offset += len(chunk)
        if not self.complete:
            return
        lower = self.buffer + chunk.lower()
        self.buffer = b""
        for match in TOKEN_RE.finditer(lower):
            token = match.group()
            if match.end() == len(lower):
                self.buffer = token
                if len(token) > MAX_INDEX_TOKEN:
                    self.complete = False
                    self.buffer = b""
                break
            self._emit(token)
            if not self.complete:
                break

    def end_file(self):
        if self.complete and self.buffer:
            self._emit(self.buffer)
        if not self.complete:
            self.unindexed.append(self.file_id)
        self.connection.execute("INSERT INTO bloom(file_id,mask) VALUES(?,?)",
                                (self.file_id, bytes(self.bloom_mask)))
        self.buffer = b""
        self.bloom_mask = None
        self.bloom_seen = None
        self.connection.commit()

    def _make_index(self, path, sql, encode_row):
        digest = hashlib.sha256()
        rows = 0
        with lzma.LZMAFile(str(path), "wb", preset=6) as dest:
            for record in self.connection.execute(sql):
                if self.observer is not None and (rows & 4095) == 0:
                    self.observer.checkpoint()
                line = encode_row(record)
                dest.write(line)
                digest.update(line)
                rows += 1
                self.rows_written += 1
                if self.observer is not None and (rows & 8191) == 0:
                    self.observer.progress("cold_index", self.rows_written,
                                           self.total_rows, "rows", "index")
        return {"sha256": digest.hexdigest(), "rows": rows,
                "stored_bytes": path.stat().st_size}

    def _make_bloom(self, path):
        digest = hashlib.sha256()
        amount = 0
        rows = 0
        compressor = zlib.compressobj(6)
        with path.open("wb") as dest:
            for file_id, mask in self.connection.execute("SELECT file_id,mask FROM bloom ORDER BY file_id"):
                if file_id != rows or len(mask) != BLOOM_BYTES:
                    raise ArchiveError("Inconsistent COLD bloom files")
                rows += 1
                amount += len(mask)
                digest.update(mask)
                dest.write(compressor.compress(mask))
            dest.write(compressor.flush())
        return {"sha256": digest.hexdigest(), "rows": rows, "raw_bytes": amount,
                "stored_bytes": path.stat().st_size, "bits_per_file": BLOOM_BITS}

    def finish_indexes(self, directory):
        self.connection.commit()
        self.total_rows = self.connection.execute("SELECT COUNT(*) FROM anchors").fetchone()[0]
        if self.observer is not None:
            self.observer.phase_started("cold_index", self.total_rows, "rows")
        root = pathlib.Path(directory)
        anchors = root / "anchors.xz"
        anchors_meta = self._make_index(
            anchors, "SELECT file_id,line,offset FROM anchors ORDER BY file_id,line",
            lambda row: f"{row[0]}\t{row[1]}\t{row[2]}\n".encode("ascii"))
        bloom = root / "bloom.z"
        bloom_meta = self._make_bloom(bloom)
        if self.observer is not None:
            self.observer.phase_completed("cold_index", self.total_rows,
                                          self.total_rows, "rows")
        return None, None, anchors, anchors_meta, bloom, bloom_meta

    def close(self):
        self.connection.close()


def _add_index_to_archive(output, one_bytes, indexer, temp_dir, file_count):
    """Keep optional navigation indexes within twice the decoder-equipped base.

    The base COLD archive is always complete without optional index members.
    """
    _terms, _terms_meta, anchors, anchors_meta, bloom, bloom_meta = indexer.finish_indexes(temp_dir)
    source_manifest_hash = None
    output.seek(0)
    with zipfile.ZipFile(output, "r") as base:
        source_manifest_hash = hashlib.sha256(base.read("manifest.json")).hexdigest()
    # Only materialize structures actually used by the decoder.
    choices = ((False, True, True), (False, False, True), (False, True, False))
    for _with_terms, with_anchors, with_bloom in choices:
        if indexer.observer is not None:
            indexer.observer.checkpoint()
        meta = {"format": COLD_INDEX_FORMAT, "source_manifest_sha256": source_manifest_hash,
                "file_count": file_count,
                "unindexed_files": indexer.unindexed if with_bloom else [],
                "anchors": anchors_meta if with_anchors else None,
                "bloom": bloom_meta if with_bloom else None,
                "anchor_step_lines": ANCHOR_LINES}
        with tempfile.TemporaryFile(mode="w+b") as candidate:
            output.seek(0)
            shutil.copyfileobj(output, candidate, CHUNK)
            candidate.seek(0, 2)
            with zipfile.ZipFile(candidate, "a", allowZip64=True) as zf:
                for member, enabled, source in (
                    ("index/anchors.xz", with_anchors, anchors),
                    ("index/bloom.z", with_bloom, bloom),
                ):
                    if not enabled:
                        continue
                    info = zipfile.ZipInfo(member, ZIP_STAMP)
                    info.compress_type = zipfile.ZIP_STORED
                    info.create_system = 3
                    info.external_attr = (0o100644 << 16)
                    with zf.open(info, "w") as dest, source.open("rb") as inp:
                        shutil.copyfileobj(inp, dest, CHUNK)
                zip_write(zf, "index/metadata.json", canonical_json(meta))
            candidate.seek(0, 2)
            size = candidate.tell()
            if size > 2 * one_bytes:
                continue
            candidate.seek(0)
            output.seek(0)
            output.truncate()
            shutil.copyfileobj(candidate, output, CHUNK)
            output.flush()
            return {"one_bytes": one_bytes, "archive_bytes": size,
                    "anchors_indexed": with_anchors,
                    "bloom_indexed": with_bloom,
                    "line_anchors": anchors_meta["rows"] if with_anchors else 0,
                    "fallback_files": len(indexer.unindexed) if with_bloom else file_count}
    output.seek(0, 2)
    return {"one_bytes": one_bytes, "archive_bytes": one_bytes,
            "anchors_indexed": False,
            "bloom_indexed": False,
            "line_anchors": 0, "fallback_files": file_count}

def pack_sources(sources, output, *, block_bytes: int = BLOCK_SIZE, level: int = 6,
                 observer=None) -> dict:
    """Export exact collected payloads. The caller owns filtering, temp file and commit.

    Sources are bytes or objects exposing size/sha256/open(). No rescan of root.
    Uses at most one raw solid block and one compressor buffer at a time.
    """
    import io
    if block_bytes < 65536:
        raise ArchiveError("Block size must be >= 65536 bytes")
    if level not in range(10):
        raise ArchiveError("XZ preset must be between 0 and 9")
    names = sorted((safe_relative(name) for name in sources), key=lambda s: s.encode("utf-8"))
    files = []
    blocks = []
    raw = bytearray()
    raw_total = 0
    start = time.perf_counter()
    with ExitStack() as stack:
        temp_dir = stack.enter_context(tempfile.TemporaryDirectory())
        indexer = _ColdIndexBuilder(temp_dir, observer)
        if indexer is not None:
            stack.callback(indexer.close)

        with zipfile.ZipFile(output, "w", allowZip64=True) as zf:
            def flush():
                if not raw:
                    return
                if observer is not None:
                    observer.checkpoint()
                ident = len(blocks)
                member = f"blocks/{ident:08d}.xz"
                compressed = lzma.compress(bytes(raw), preset=level, format=lzma.FORMAT_XZ)
                zip_write(zf, member, compressed)
                blocks.append({"name": member, "raw_size": len(raw),
                               "sha256": hashlib.sha256(raw).hexdigest(),
                               "stored_size": len(compressed)})
                raw.clear()

            for idx, rel in enumerate(names, 1):
                if observer is not None:
                    observer.checkpoint()
                if indexer is not None:
                    indexer.begin_file(idx - 1)
                payload = sources[rel]
                if isinstance(payload, bytes):
                    source = io.BytesIO(payload)
                    expected_size = len(payload)
                    expected_hash = hashlib.sha256(payload).hexdigest()
                else:
                    source = payload.open()
                    expected_size = payload.size
                    expected_hash = payload.sha256
                digest = hashlib.sha256()
                segments = []
                size = 0
                with source:
                    while True:
                        if observer is not None:
                            observer.checkpoint()
                        data = source.read(CHUNK)
                        if not data:
                            break
                        digest.update(data)
                        size += len(data)
                        raw_total += len(data)
                        if indexer is not None:
                            indexer.feed(data)
                        pos = 0
                        while pos < len(data):
                            if len(raw) >= block_bytes:
                                flush()
                            count = min(len(data) - pos, block_bytes - len(raw))
                            block_id = len(blocks)
                            offset = len(raw)
                            raw.extend(data[pos:pos + count])
                            if (segments and segments[-1][0] == block_id and
                                segments[-1][1] + segments[-1][2] == offset):
                                segments[-1][2] += count
                            else:
                                segments.append([block_id, offset, count])
                            pos += count
                if size != expected_size or digest.hexdigest() != expected_hash:
                    raise ArchiveError(f"Source changed during capture: {rel}")
                if indexer is not None:
                    indexer.end_file()
                files.append({"path": rel, "size": size, "sha256": digest.hexdigest(),
                              "segments": segments})
                if observer is not None and (idx % 32 == 0 or idx == len(names)):
                    observer.progress("cold_blocks", idx, len(names), "files", rel)
            flush()
            from dumpit_tool.cold_embedded_decoder import decoder_source_bytes
            decoder = decoder_source_bytes()
            manifest = {"format": FORMAT, "block_bytes": block_bytes,
                        "compression": f"xz-{level}", "files": files, "blocks": blocks,
                        "decoder_sha256": hashlib.sha256(decoder).hexdigest()}
            zip_write(zf, "manifest.json", canonical_json(manifest))
            member = zipfile.ZipInfo("__main__.py", ZIP_STAMP)
            member.compress_type = zipfile.ZIP_DEFLATED
            member.create_system = 3
            member.external_attr = (0o100644 << 16)
            zf.writestr(member, decoder)
        output.flush()
        one_bytes = output.tell()
        report = {"files": len(files), "raw_bytes": raw_total,
                  "archive_bytes": one_bytes, "blocks": len(blocks), "format": FORMAT}
        report.update(_add_index_to_archive(output, one_bytes, indexer, temp_dir, len(files)))
        report["seconds"] = round(time.perf_counter() - start, 3)
        return report

class Reader:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.zf = zipfile.ZipFile(self.path, "r")
        names = self.zf.namelist()
        if len(set(names)) != len(names):
            raise ArchiveError("Duplicate ZIP members")
        try:
            manifest = json.loads(self.zf.read("manifest.json"))
        except (KeyError, ValueError) as e:
            raise ArchiveError("Missing or invalid manifest") from e
        if manifest.get("format") != FORMAT:
            raise ArchiveError(f"Not a {FORMAT} archive")
        if "__main__.py" not in names:
            raise ArchiveError("Missing embedded decoder")
        embedded = self.zf.read("__main__.py")
        if hashlib.sha256(embedded).hexdigest() != manifest.get("decoder_sha256"):
            raise ArchiveError("Embedded decoder integrity failure")
        self.meta = manifest
        self.blocks = manifest["blocks"]
        self._cold_index = None
        if "index/metadata.json" in names:
            try:
                index = json.loads(self.zf.read("index/metadata.json"))
                if (index["format"] != COLD_INDEX_FORMAT or
                    index["source_manifest_sha256"] != hashlib.sha256(
                        self.zf.read("manifest.json")).hexdigest() or
                    index["file_count"] != len(manifest["files"])):
                    raise ArchiveError("Invalid COLD index binding")
                if "terms" in index or "index/terms.xz" in names:
                    raise ArchiveError("Unsupported redundant terms index")
                for section, member in (("anchors", "index/anchors.xz"),
                                        ("bloom", "index/bloom.z")):
                    if bool(index.get(section)) != (member in names):
                        raise ArchiveError("COLD index member mismatch")
                self._cold_index = index
            except (KeyError, ValueError, TypeError) as exc:
                raise ArchiveError("Invalid COLD index metadata") from exc
        self.files = {}
        self._cached_block_id = None
        self._cached_block = b""
        for f in manifest["files"]:
            name = safe_relative(f["path"])
            if name in self.files:
                raise ArchiveError("Duplicate logical path")
            if sum(seg[2] for seg in f["segments"]) != f["size"]:
                raise ArchiveError(f"Inconsistent file length: {name}")
            for i, offset, n in f["segments"]:
                if i < 0 or i >= len(self.blocks) or offset < 0 or n < 0 or offset + n > self.blocks[i]["raw_size"]:
                    raise ArchiveError("Invalid segment")
            self.files[name] = f

    def close(self):
        self.zf.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _block_range(self, block_id: int, start: int, length: int) -> Iterator[bytes]:
        # Exactly one decompressed block retained, at most block_bytes.
        if self._cached_block_id != block_id:
            block = self.blocks[block_id]
            source_hash = hashlib.sha256()
            buf = bytearray()
            with self.zf.open(block["name"]) as member:
                with lzma.LZMAFile(member, "rb") as src:
                    while True:
                        chunk = src.read(CHUNK)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        source_hash.update(chunk)
                        if len(buf) > block["raw_size"]:
                            raise ArchiveError(f"Oversized decoded block: {block_id}")
            if len(buf) != block["raw_size"] or source_hash.hexdigest() != block["sha256"]:
                raise ArchiveError(f"Corrupt block: {block_id}")
            self._cached_block_id = block_id
            self._cached_block = bytes(buf)
        position = start
        final = start + length
        while position < final:
            next_pos = min(final, position + CHUNK)
            yield self._cached_block[position:next_pos]
            position = next_pos

    def iter_file(self, path: str, offset: int = 0, length: int | None = None) -> Iterator[bytes]:
        f = self.files.get(safe_relative(path))
        if f is None:
            raise ArchiveError(f"Unknown source: {path}")
        size = f["size"]
        if offset < 0 or offset > size or (length is not None and length < 0):
            raise ArchiveError("Invalid range")
        finish = size if length is None else min(size, offset + length)
        cursor = 0
        for bid, boff, n in f["segments"]:
            begin, end = max(offset, cursor), min(finish, cursor + n)
            if begin < end:
                yield from self._block_range(bid, boff + begin - cursor, end - begin)
            cursor += n
            if cursor >= finish:
                break

    def verify_file(self, path: str) -> dict:
        f = self.files[path]
        digest = hashlib.sha256()
        total = 0
        for data in self.iter_file(path):
            digest.update(data)
            total += len(data)
        ok = total == f["size"] and digest.hexdigest() == f["sha256"]
        if not ok:
            raise ArchiveError(f"File integrity failure: {path}")
        return {"path": path, "bytes": total, "sha256": digest.hexdigest(), "verified": True}

    def verify_all(self) -> dict:
        for p in self.files:
            self.verify_file(p)
        # Also authenticate entire raw blocks, including every unused byte.
        for i, b in enumerate(self.blocks):
            digest = hashlib.sha256()
            amount = 0
            for data in self._block_range(i, 0, b["raw_size"]):
                digest.update(data)
                amount += len(data)
            if amount != b["raw_size"] or digest.hexdigest() != b["sha256"]:
                raise ArchiveError(f"Block integrity failure: {i}")
        # Verify optional index payloads as part of the archive verification.
        if self._cold_index:
            anchors = self._index_rows("anchors")
            if anchors is not None:
                for _ in anchors:
                    pass
            if self._cold_index.get("bloom"):
                self.bloom_candidates(b"abc")
        return {"verified": True, "files": len(self.files), "blocks": len(self.blocks),
                "raw_bytes": sum(f["size"] for f in self.files.values()),
                "decoder_sha256": self.meta["decoder_sha256"]}

    def _index_rows(self, section):
        """Stream and validate compressed index rows before trusting exclusions."""
        if not self._cold_index or not self._cold_index.get(section):
            return None
        if section != "anchors":
            raise ArchiveError("Unsupported COLD index section")
        member = "index/anchors.xz"
        expected = self._cold_index[section]
        def rows():
            digest = hashlib.sha256()
            count = 0
            try:
                with self.zf.open(member, "r") as source:
                    with lzma.LZMAFile(source, "rb") as inp:
                        while True:
                            line = inp.readline(256)
                            if not line:
                                break
                            if not line.endswith(b"\n"):
                                raise ArchiveError(f"Oversized COLD index row: {section}")
                            digest.update(line)
                            count += 1
                            yield line
            except (OSError, EOFError, lzma.LZMAError, zipfile.BadZipFile) as exc:
                raise ArchiveError(f"Corrupt COLD index: {section}") from exc
            if digest.hexdigest() != expected["sha256"] or count != expected["rows"]:
                raise ArchiveError(f"COLD index integrity failure: {section}")
        return rows()

    def bloom_candidates(self, needle: bytes):
        if (not re.fullmatch(rb"[a-z0-9_]{3,}", needle) or
            not self._cold_index or not self._cold_index.get("bloom")):
            return None
        expected = self._cold_index["bloom"]
        if expected.get("bits_per_file") != BLOOM_BITS:
            raise ArchiveError("Unsupported COLD bloom width")
        positions = _bloom_query_positions(needle)
        candidates = set()
        digest = hashlib.sha256()
        decompressor = zlib.decompressobj()
        buffer = bytearray()
        count = 0
        ordered = tuple(self.files)
        try:
            with self.zf.open("index/bloom.z") as source:
                while True:
                    compressed = source.read(CHUNK)
                    if not compressed:
                        break
                    while compressed:
                        buffer.extend(decompressor.decompress(compressed, 8 * BLOOM_BYTES))
                        compressed = decompressor.unconsumed_tail
                        while len(buffer) >= BLOOM_BYTES:
                            mask = memoryview(buffer)[:BLOOM_BYTES]
                            digest.update(mask)
                            if count >= len(ordered):
                                raise ArchiveError("COLD bloom count exceeds manifest")
                            if all(mask[bit >> 3] & (1 << (bit & 7)) for bit in positions):
                                candidates.add(ordered[count])
                            mask.release()
                            del buffer[:BLOOM_BYTES]
                            count += 1
                buffer.extend(decompressor.flush())
        except (OSError, EOFError, zipfile.BadZipFile, zlib.error) as exc:
            raise ArchiveError("Corrupt COLD bloom index") from exc
        if (buffer or not decompressor.eof or decompressor.unused_data or
            count != expected["rows"] or count != len(ordered) or
            digest.hexdigest() != expected["sha256"]):
            raise ArchiveError("COLD bloom index integrity failure")
        for file_id in self._cold_index["unindexed_files"]:
            if not isinstance(file_id, int) or file_id < 0 or file_id >= len(ordered):
                raise ArchiveError("Invalid COLD fallback file")
            candidates.add(ordered[file_id])
        return candidates

    def index_candidates(self, needle: bytes):
        """Return bloom-selected candidates or None to scan everything.

        Only ASCII-token substrings can use the filter. The result is a
        conservative superset of every literal match, never a completeness claim.
        """
        return self.bloom_candidates(needle)

    def _nearest_anchor(self, path: str, first_line: int):
        if first_line <= 1:
            return 1, 0
        rows = self._index_rows("anchors")
        if rows is None:
            return 1, 0
        target = list(self.files).index(path)
        anchor = 1, 0
        previous = None
        for row in rows:
            try:
                file_id, line, offset = map(int, row.rstrip(b"\n").split(b"\t"))
                if (not 0 <= file_id < len(self.files) or line < 2 or offset < 0 or
                    previous is not None and (file_id, line) <= previous):
                    raise ValueError("Invalid anchor")
            except ValueError as exc:
                raise ArchiveError("Invalid COLD anchor") from exc
            previous = file_id, line
            if file_id == target and line <= first_line:
                anchor = line, offset
        return anchor

    def iter_lines(self, path: str, max_line_bytes: int = 256 * 1024,
                   start_line: int = 1):
        """Yield (line number, byte start, prefix bytes, truncated), bounded by
        max_line_bytes; continued scanning consumes the entire source.
        """
        if start_line < 1:
            raise ArchiveError("Invalid starting line")
        line_num, current_start = self._nearest_anchor(path, start_line)
        cursor = current_start
        current = bytearray()
        truncated = False
        for chunk in self.iter_file(path, offset=current_start):
            pos = 0
            while pos < len(chunk):
                nl = chunk.find(b"\n", pos)
                end = len(chunk) if nl < 0 else nl + 1
                part = chunk[pos:end]
                cap = max_line_bytes - len(current)
                if cap < len(part):
                    truncated = True
                if cap > 0:
                    current.extend(part[:cap])
                cursor += len(part)
                pos = end
                if nl >= 0:
                    if line_num >= start_line:
                        yield line_num, current_start, bytes(current), truncated
                    line_num += 1
                    current_start = cursor
                    current.clear()
                    truncated = False
        if current_start < cursor and line_num >= start_line:
            yield line_num, current_start, bytes(current), truncated


def matches(reader, pattern: str, prefix: str = "", limit: int = 25,
            start: int = 0, max_line_bytes: int = 256 * 1024):
    """Exhaustive byte-stream literal scan (ASCII-insensitive, UTF-8 exact for
    non-ASCII). Searches through arbitrarily long lines, across chunk edges.
    max_line_bytes is retained for CLI compatibility but does not cap scanning.
    """
    needle = pattern.encode("utf-8").lower()
    if not needle or limit <= 0 or start < 0:
        raise ArchiveError("Invalid query, limit or start")
    seen = 0
    hits = []
    prev_hit = None
    overlap = max(len(needle) - 1, 0)
    indexed_candidates = reader.index_candidates(needle) if hasattr(reader, "index_candidates") else None
    for name in reader.files:
        if not name.startswith(prefix) or (indexed_candidates is not None and
                                           name not in indexed_candidates):
            continue
        tail = b""
        consumed = 0
        newlines = 0
        for chunk in reader.iter_file(name):
            data = tail + chunk
            base = consumed - len(tail)
            line_base = newlines - tail.count(b"\n")
            folded = data.lower()
            index = 0
            while True:
                match = folded.find(needle, index)
                if match < 0:
                    break
                index = match + 1
                abs_off = base + match
                if abs_off + len(needle) <= consumed:
                    continue  # Entire match was already in the previous scan window.
                line_num = line_base + data[:match].count(b"\n") + 1
                if (name, line_num) == prev_hit:
                    continue  # One returned candidate per source line.
                prev_hit = (name, line_num)
                if seen >= start:
                    left = max(data.rfind(b"\n", 0, match) + 1, match - 140)
                    next_break = data.find(b"\n", match)
                    right = min(len(data) if next_break < 0 else next_break, match + len(needle) + 140)
                    preview = data[left:right].decode("utf-8", "replace").strip()
                    hits.append({"path": name, "line": line_num, "byte_offset": abs_off,
                                 "preview": preview, "evidence": "literal_ascii_casefold_utf8"})
                    if len(hits) >= limit:
                        return {"hits": hits, "next_start": seen + 1, "complete": False,
                                "verification": "decoded_blocks_sha256"}
                seen += 1
            consumed += len(chunk)
            newlines += chunk.count(b"\n")
            tail = data[-overlap:] if overlap else b""
    return {"hits": hits, "next_start": None, "complete": True,
            "verification": "decoded_blocks_sha256"}


def outline(reader, path, limit=100, window_lines=100):
    """Domain-independent structure *candidates*, never parser assertions.

    Recognizes headings, indentation transitions, delimiter openings and
    fallback line windows so unknown formats remain navigable.
    """
    if limit <= 0 or window_lines <= 0:
        raise ArchiveError("Invalid outline limit")
    candidates = []
    depth = 0
    previous = None
    last_emitted = None
    last_line = 0

    def emit(number, offset, kind, depth_hint, text, trunc, certainty="heuristic"):
        nonlocal last_emitted
        if last_emitted == (number, kind):
            return
        candidates.append({"line": number, "byte_offset": offset, "kind": kind,
                           "depth_hint": max(0, depth_hint), "text": text[:180],
                           "truncated": trunc, "certainty": certainty})
        last_emitted = (number, kind)

    for number, offset, raw, truncated in reader.iter_lines(path):
        last_line = number
        whole = raw.decode("utf-8", "replace").rstrip("\r\n")
        line = whole.strip()
        indent = len(whole) - len(whole.lstrip())
        if not line:
            continue
        heading = (re.match(r"^#{1,6}\s+", line) or
                   re.match(r"^\d+(?:\.\d+)*[.)]?\s+\S", line) or
                   (line.isupper() and any(ch.isalpha() for ch in line) and
                    not any(ch in "=(){}" for ch in line) and 4 < len(line) < 90))
        opener = line.endswith("{") or line.endswith("[") or line == "{"
        closer = line in ("}", "]", ")")
        colon_header = line.endswith(":") and len(line) < 250
        if number == 1 or (number - 1) % window_lines == 0:
            emit(number, offset, "window_anchor", depth, line, truncated, "observed")
        if previous is not None:
            pn, po, pline, pind, ptrunc = previous
            if indent > pind and not opener and len(pline) < 250:
                emit(pn, po, "indentation_header_candidate", depth, pline, ptrunc)
            if line == "{" and len(pline) < 250:
                emit(pn, po, "delimiter_header_candidate", depth, pline, ptrunc)
        if heading:
            emit(number, offset, "heading_candidate", depth, line, truncated)
        elif opener:
            emit(number, offset, "delimiter_open", depth, line, truncated, "observed")
        elif colon_header:
            emit(number, offset, "colon_header_candidate", depth, line, truncated)
        elif closer:
            emit(number, offset, "delimiter_close", depth - 1, line, truncated, "observed")
        if len(candidates) >= limit:
            return {"path": path, "candidates": candidates[:limit], "complete": False,
                    "interpretation": "heuristic_or_observed_syntax"}
        if opener:
            depth += 1
        elif closer:
            depth = max(0, depth - 1)
        previous = (number, offset, line, indent, truncated)
    return {"path": path, "candidates": candidates, "complete": True,
            "interpretation": "heuristic_or_observed_syntax"}


def context(reader, task: str, limit: int = 10, prefix: str = "", max_line_bytes: int = 256 * 1024):
    terms = sorted(set(re.findall(r"\w+", task.casefold())))
    if not terms:
        raise ArchiveError("Task contains no searchable terms")
    winners = []
    serial = 0
    truncated_lines = 0
    for name in reader.files:
        if not name.startswith(prefix):
            continue
        for n, off, raw, trunc in reader.iter_lines(name, max_line_bytes=max_line_bytes):
            truncated_lines += int(trunc)
            candidate = raw.decode("utf-8", "replace")
            lower = candidate.casefold()
            present = [term for term in terms if term in lower]
            if not present:
                continue
            score = 10 * len(present) + sum(min(lower.count(t), 4) for t in present)
            if len(candidate) > 400:
                score -= 2
            record = {"path": name, "line": n, "byte_offset": off, "score": score,
                      "terms": present, "preview": candidate.strip()[:320], "line_truncated": trunc,
                      "evidence": "lexical_heuristic"}
            key = (score, -serial)
            serial += 1
            if len(winners) < limit:
                heapq.heappush(winners, (key, record))
            elif key > winners[0][0]:
                heapq.heapreplace(winners, (key, record))
    ordered = [v for _, v in sorted(winners, key=lambda x: x[0], reverse=True)]
    return {"task": task, "terms": terms, "results": ordered,
            "retrieval": "on_demand", "semantic_dependencies": "not_asserted",
            "coverage": "partial_long_lines" if truncated_lines else "complete_lines",
            "truncated_lines": truncated_lines}


def parse_cli():
    p = argparse.ArgumentParser(description="Self-contained COLD decoder: python ARCHIVE.cold COMMAND [ARGS]")
    sp = p.add_subparsers(dest="command", required=True)
    for name in ("info", "list", "cat", "lines", "find", "outline", "context", "verify"):
        cmd = sp.add_parser(name)
        # Archive is optional only when running the embedded ZIP application.
        cmd.add_argument("archive", nargs="?")
        if name in ("cat", "lines", "outline"):
            cmd.add_argument("path")
        if name in ("find", "context"):
            cmd.add_argument("query")
        if name in ("list", "find", "context"):
            cmd.add_argument("--prefix", default="")
        if name in ("find", "outline", "context", "list", "lines"):
            cmd.add_argument("--limit", type=int, default=30)
        if name == "find":
            cmd.add_argument("--start", type=int, default=0)
        if name == "cat":
            cmd.add_argument("--offset", type=int, default=0)
            cmd.add_argument("--length", type=int)
        if name == "lines":
            cmd.add_argument("--start", type=int, required=True)
            cmd.add_argument("--end", type=int, required=True)
    args = p.parse_args()
    if args.archive is None:
        candidate = pathlib.Path(sys.argv[0])
        if candidate.is_file() and zipfile.is_zipfile(candidate):
            args.archive = str(candidate)
        else:
            p.error("Archive path required outside embedded decoder")
    return args


def main():
    a = parse_cli()
    with Reader(a.archive) as r:
        if a.command == "info":
            output = {"format": FORMAT,
                      "index": r._cold_index, "file_count": len(r.files), "blocks": len(r.blocks),
                      "source_bytes": sum(f["size"] for f in r.files.values()),
                      "archive_bytes": pathlib.Path(a.archive).stat().st_size,
                      "operations": ["list", "cat", "lines", "find", "outline", "context", "verify"]}
        elif a.command == "list":
            found = [dict(path=n, size=f["size"], sha256=f["sha256"]) for n, f in r.files.items() if n.startswith(a.prefix)]
            output = {"files": found[:a.limit], "total": len(found), "truncated": len(found) > a.limit}
        elif a.command == "cat":
            stdout = sys.stdout.buffer
            for b in r.iter_file(a.path, a.offset, a.length):
                stdout.write(b)
            stdout.flush()
            return
        elif a.command == "lines":
            if a.start < 1 or a.end < a.start:
                raise ArchiveError("Invalid line range")
            selected = []
            next_line = None
            for num, offset, raw, truncated in r.iter_lines(a.path, start_line=a.start):
                if num > a.end:
                    break
                if num >= a.start:
                    if len(selected) >= a.limit:
                        next_line = num
                        break
                    selected.append({"line": num, "byte_offset": offset,
                                     "text": raw.decode("utf-8", "replace").rstrip("\r\n"),
                                     "truncated": truncated})
            output = {"path": a.path, "lines": selected, "next_line": next_line,
                      "complete": next_line is None}
        elif a.command == "find":
            output = matches(r, a.query, a.prefix, a.limit, a.start)
        elif a.command == "outline":
            output = outline(r, a.path, a.limit)
        elif a.command == "context":
            output = context(r, a.query, a.limit, a.prefix)
        elif a.command == "verify":
            output = r.verify_all()
        else:
            raise ArchiveError("Unsupported action")
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ArchiveError, OSError, lzma.LZMAError, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
