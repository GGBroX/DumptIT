"""Text-compatible COLD/1 transport: zlib + Base85, decoder included.

The original, indexed COLD ZIP remains the logical container. This module
only supplies an ASCII transport. The wrapper can be opened as a text document
and executed by Python with the same CLI as the contained COLD archive.
"""
from __future__ import annotations

import base64
import hashlib
import pathlib
import tempfile
import zlib

MAGIC = b"#!/usr/bin/env python3\n# COLD-ASCII/1\n"
PAYLOAD_MARKER = b"# COLD-ASCII-PAYLOAD-BEGIN\n"
INPUT_CHUNK = 64 * 1024
# Each complete line is 100 Base85 characters, encoding 80 binary bytes.
BASE85_BYTES_PER_LINE = 80


# This source is written verbatim at the beginning of each ASCII archive.
# It must use only the standard library: no DumpIt installation is required.
_WRAPPER = '''#!/usr/bin/env python3
# COLD-ASCII/1
"""COLD ASCII transport. Compressed Base85 payload, self-contained decoder.

Usage: python this_file.cold info | list | find | lines | outline | context | verify
The payload is a compressed binary COLD archive with the original indexed
sources; execute this file to decode and query it without a separate decoder.
"""
import base64
import hashlib
import pathlib
import subprocess
import sys
import tempfile
import zlib

COLD_BINARY_SHA256 = "{sha}"
COLD_BINARY_BYTES = {size}
PAYLOAD_MARKER = b"# COLD-ASCII-PAYLOAD-BEGIN\\n"


def _restore(source, destination):
    found = False
    digest = hashlib.sha256()
    count = 0
    decompressor = zlib.decompressobj()
    with source.open("rb") as stream, destination.open("wb") as output:
        for line in stream:
            if not found:
                if line == PAYLOAD_MARKER:
                    found = True
                continue
            if not line.startswith(b"#"):
                raise ValueError("Invalid COLD ASCII payload line")
            symbols = line[1:].strip()
            if not symbols or len(symbols) > 100:
                raise ValueError("Invalid COLD ASCII Base85 line")
            decoded = base64.b85decode(symbols)
            if decompressor.eof:
                raise ValueError("Trailing COLD ASCII compressed data")
            block = decompressor.decompress(decoded)
            if decompressor.unused_data:
                raise ValueError("Trailing compressed data")
            digest.update(block)
            count += len(block)
            output.write(block)
        if not found or not decompressor.eof:
            raise ValueError("Incomplete COLD ASCII payload")
        block = decompressor.flush()
        digest.update(block)
        count += len(block)
        output.write(block)
    if count != COLD_BINARY_BYTES or digest.hexdigest() != COLD_BINARY_SHA256:
        raise ValueError("COLD ASCII integrity mismatch")


def main():
    with tempfile.TemporaryDirectory(prefix="cold-ascii-") as temp_dir:
        archive = pathlib.Path(temp_dir) / "payload.cold"
        _restore(pathlib.Path(__file__), archive)
        return subprocess.call([sys.executable, str(archive), *sys.argv[1:]])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, zlib.error) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        sys.exit(2)
# COLD-ASCII-PAYLOAD-BEGIN
'''


def _bytes_and_sha256(path: pathlib.Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(INPUT_CHUNK), b""):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def write_ascii_cold(binary_archive: pathlib.Path, output, *, observer=None) -> int:
    """Stream an existing COLD ZIP to zlib/Base85 ASCII; output remains seekable."""
    binary_archive = pathlib.Path(binary_archive)
    size, sha = _bytes_and_sha256(binary_archive)
    output.write(_WRAPPER.format(sha=sha, size=size).encode("ascii"))
    compressor = zlib.compressobj(level=6)
    waiting = bytearray()

    def emit(encoded_binary: bytes) -> None:
        encoded = base64.b85encode(encoded_binary)
        for i in range(0, len(encoded), 100):
            output.write(b"#" + encoded[i:i + 100] + b"\n")

    with binary_archive.open("rb") as source:
        while True:
            if observer is not None:
                observer.checkpoint()
            block = source.read(INPUT_CHUNK)
            if not block:
                break
            waiting.extend(compressor.compress(block))
            full = len(waiting) // BASE85_BYTES_PER_LINE * BASE85_BYTES_PER_LINE
            if full:
                emit(bytes(waiting[:full]))
                del waiting[:full]
    waiting.extend(compressor.flush())
    if waiting:
        emit(bytes(waiting))
    return output.tell()


def is_ascii_cold(path: pathlib.Path) -> bool:
    with pathlib.Path(path).open("rb") as source:
        return source.read(len(MAGIC)) == MAGIC


def restore_ascii_cold(path: pathlib.Path, output: pathlib.Path) -> None:
    """Convert a text COLD wrapper to the inner COLD ZIP, verifying its SHA-256."""
    import ast
    source = pathlib.Path(path)
    output = pathlib.Path(output)
    with source.open("rb") as stream:
        if stream.read(len(MAGIC)) != MAGIC:
            raise ValueError("Not a COLD-ASCII/1 archive")
        stream.seek(0)
        header = bytearray()
        while True:
            line = stream.readline(4096)
            if not line:
                raise ValueError("Missing COLD ASCII payload")
            header.extend(line)
            if line == PAYLOAD_MARKER:
                break
            if len(header) > 16384:
                raise ValueError("Oversize COLD ASCII header")
        # Parse literals without executing untrusted archive code.
        try:
            tree = ast.parse(header.decode("ascii"))
            fields = {
                target.id: ast.literal_eval(node.value)
                for node in tree.body if isinstance(node, ast.Assign)
                for target in node.targets if isinstance(target, ast.Name)
                and target.id in ("COLD_BINARY_BYTES", "COLD_BINARY_SHA256")
            }
            expected_size = fields["COLD_BINARY_BYTES"]
            expected_sha = fields["COLD_BINARY_SHA256"]
        except (ValueError, KeyError, SyntaxError, UnicodeError) as exc:
            raise ValueError("Invalid COLD ASCII metadata") from exc
        if (type(expected_size) is not int or expected_size < 0 or
                not isinstance(expected_sha, str) or len(expected_sha) != 64 or
                any(c not in "0123456789abcdef" for c in expected_sha)):
            raise ValueError("Invalid COLD ASCII metadata values")
        decompressor = zlib.decompressobj()
        digest = hashlib.sha256()
        total = 0
        with output.open("wb") as dest:
            for line in stream:
                if not line.startswith(b"#") or len(line) > 102:
                    raise ValueError("Malformed COLD ASCII payload")
                symbols = line[1:].strip()
                if not symbols or len(symbols) > 100 or decompressor.eof:
                    raise ValueError("Invalid COLD ASCII Base85 payload")
                try:
                    block = decompressor.decompress(base64.b85decode(symbols))
                except (ValueError, zlib.error) as exc:
                    raise ValueError("Corrupt COLD ASCII payload") from exc
                if decompressor.unused_data:
                    raise ValueError("Trailing compressed data")
                total += len(block)
                if total > expected_size:
                    raise ValueError("COLD ASCII payload exceeds declared size")
                digest.update(block)
                dest.write(block)
            if not decompressor.eof:
                raise ValueError("Truncated COLD ASCII payload")
            tail = decompressor.flush()
            total += len(tail)
            digest.update(tail)
            dest.write(tail)
        if total != expected_size or digest.hexdigest() != expected_sha:
            raise ValueError("COLD ASCII payload integrity mismatch")


class AsciiReader:
    """Reader bridge with temporary storage released on close, including errors."""

    def __init__(self, path):
        from .cold_one import Reader
        self._tmp = tempfile.TemporaryDirectory(prefix="dumpit-cold-ascii-")
        self._reader = None
        try:
            temp = pathlib.Path(self._tmp.name) / "payload.cold"
            restore_ascii_cold(pathlib.Path(path), temp)
            self._reader = Reader(temp)
            self.files = self._reader.files
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._reader is not None:
            self._reader.close()
            self._reader = None
        self._tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def verify_all(self):
        return self._reader.verify_all()

    def iter_file(self, path):
        yield from self._reader.iter_file(path)
