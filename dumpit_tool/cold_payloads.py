"""Bounded-memory payload sources for deterministic COLD archive writing."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import BinaryIO

COPY_CHUNK_BYTES = 1024 * 1024

_Signature = tuple[int, int, int, int, int]
_IGNORE_CROSS_API_CTIME_NS = os.name == "nt"


def _stat_signature(stat) -> _Signature:
    return (
        stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns,
        getattr(stat, "st_ino", 0), getattr(stat, "st_dev", 0),
    )


def _capture_file(
    path: Path, *, observer=None,
) -> tuple[int, str, _Signature, _Signature, _Signature]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        original = _stat_signature(os.fstat(stream.fileno()))
        while True:
            if observer is not None:
                observer.checkpoint()
            chunk = stream.read(COPY_CHUNK_BYTES)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        final = _stat_signature(os.fstat(stream.fileno()))
    current = _stat_signature(path.stat())
    return size, digest.hexdigest(), original, final, current


def _identity_changes(
    before: _Signature, after: _Signature, *, cross_api: bool = False,
) -> tuple[tuple[str, int, int], ...]:
    names = ("size", "mtime_ns", "ctime_ns", "ino", "dev")
    return tuple(
        (name, old, new)
        for name, old, new in zip(names, before, after)
        if old != new and not (
            cross_api and _IGNORE_CROSS_API_CTIME_NS and name == "ctime_ns"
        )
    )


def _identity_changed(
    before: _Signature, after: _Signature, *, cross_api: bool = False,
) -> bool:
    return bool(_identity_changes(before, after, cross_api=cross_api))


def _format_identity_changes(
    before: _Signature, after: _Signature, *, cross_api: bool = False,
) -> str:
    changes = ", ".join(
        f"{name}={old}->{new}"
        for name, old, new in _identity_changes(before, after, cross_api=cross_api)
    )
    return changes or "none"


def _snapshot_change_error(
    path: Path,
    *,
    captured_size: int,
    captured_sha256: str,
    original: _Signature,
    final: _Signature,
    current: _Signature,
    observer=None,
) -> ValueError:
    lines = [
        f"Source changed while capturing its snapshot: {path}",
        f"identity original->final: {_format_identity_changes(original, final)}",
        f"identity original->current: {_format_identity_changes(original, current, cross_api=True)}",
        f"captured size={captured_size} sha256={captured_sha256}",
    ]
    try:
        size, sha256, verify_original, verify_final, verify_current = _capture_file(
            path, observer=observer,
        )
    except OSError as exc:
        lines.append(
            "diagnostic CONTENT_COMPARISON_UNAVAILABLE: "
            f"re-read failed ({type(exc).__name__}: {exc})"
        )
    else:
        if (
            _identity_changed(verify_original, verify_final)
            or _identity_changed(verify_original, verify_current, cross_api=True)
        ):
            lines.append(
                "diagnostic CONTENT_COMPARISON_UNAVAILABLE: identity changed again during re-read; "
                f"original->final: {_format_identity_changes(verify_original, verify_final)}; "
                f"original->current: {_format_identity_changes(verify_original, verify_current, cross_api=True)}"
            )
        elif (size, sha256) == (captured_size, captured_sha256):
            lines.append(
                "diagnostic CURRENT_CONTENT_MATCHES_CAPTURED: stable re-read; "
                "size and SHA-256 are identical"
            )
        else:
            lines.append(
                f"diagnostic CONTENT_DIFFERS: stable re-read; size={size} sha256={sha256}"
            )
    lines.append("export remains rejected")
    return ValueError("\n".join(lines))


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
    """A file identity captured in bounded chunks and checked on every write."""

    def __init__(self, path: Path, *, observer=None) -> None:
        self.path = Path(path)
        size, sha256, original, final, current = _capture_file(
            self.path, observer=observer,
        )
        if (
            _identity_changed(original, final)
            or _identity_changed(original, current, cross_api=True)
        ):
            raise _snapshot_change_error(
                self.path,
                captured_size=size,
                captured_sha256=sha256,
                original=original,
                final=final,
                current=current,
                observer=observer,
            )
        self.size = size
        self.sha256 = sha256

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
