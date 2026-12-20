"""Bounded-memory payload sources for deterministic COLD archive writing."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO

COPY_CHUNK_BYTES = 1024 * 1024


class Payload:
    """A readable immutable payload with a precomputed identity."""

    size: int
    sha256: str

    def open(self) -> BinaryIO:
        raise NotImplementedError

    def read_segment(self, index: int, segment_bytes: int) -> bytes:
        with self.open() as stream:
            stream.seek(index * segment_bytes)
            return stream.read(segment_bytes)


class BytesPayload(Payload):
    def __init__(self, data: bytes) -> None:
        if type(data) is not bytes:
            raise TypeError("BytesPayload requires bytes")
        self.data = data
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()

    def open(self) -> BinaryIO:
        import io
        return io.BytesIO(self.data)

    def read_segment(self, index: int, segment_bytes: int) -> bytes:
        start = index * segment_bytes
        return self.data[start:start + segment_bytes]


class FilePayload(Payload):
    """An immutable temporary file read in bounded chunks."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        digest = hashlib.sha256()
        size = 0
        with self.path.open("rb") as stream:
            while True:
                chunk = stream.read(COPY_CHUNK_BYTES)
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
        self.size = size
        self.sha256 = digest.hexdigest()

    def open(self) -> BinaryIO:
        return self.path.open("rb")


def as_payload(value: object) -> Payload:
    if isinstance(value, Payload):
        return value
    if type(value) is bytes:
        return BytesPayload(value)
    raise TypeError("COLD payload must be bytes or a Payload instance")


def payloads_equal(first: Payload, second: Payload) -> bool:
    if first.size != second.size or first.sha256 != second.sha256:
        return False
    with first.open() as left, second.open() as right:
        while True:
            left_chunk = left.read(COPY_CHUNK_BYTES)
            right_chunk = right.read(COPY_CHUNK_BYTES)
            if left_chunk != right_chunk:
                return False
            if not left_chunk:
                return True
