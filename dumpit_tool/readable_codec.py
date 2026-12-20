"""DumpIt Readable/1: deterministic, uncompressed UTF-8 source archive.

This module deliberately does not modify the existing DumpIt exporters.
Archive structure (all control records are ASCII + LF)::

    DUMPIT-READABLE/1
    FILES 2
    @FILE {"id":1,"path":"...","bytes":N,"sha256":"...","ref":null}
    @FILE {"id":2,"path":"...","bytes":N,"sha256":"...","ref":1}
    @DATA 1 N
    <exact N bytes of UTF-8 source>
    @END 1
    @REF 2 1
    @DONE

The byte count (not a line delimiter) determines where payloads end. The LF
following each payload is framing, not a byte of the file. @REF records make
identical files share the same readable payload. Reading can be done without
writing anything to disk; no executable code, decompression or base encoding.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
from typing import Mapping

MAGIC = b"DUMPIT-READABLE/1\n"
MAX_FILES = 100_000
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class ReadableArchiveError(ValueError):
    """Invalid, unsupported or unsafe DumpIt Readable archive."""


@dataclass(frozen=True)
class ReadableFile:
    path: str
    data: bytes


def _safe_path(raw: str) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 4096:
        raise ReadableArchiveError("Invalid file path")
    if ("\\" in raw or "\x00" in raw or raw.startswith("/")
            or ":" in raw.split("/", 1)[0]):
        raise ReadableArchiveError(f"Absolute or non-portable path: {raw!r}")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ReadableArchiveError(f"Unsafe path component: {raw!r}")
    for part in parts:
        if (part[-1] in (" ", ".") or any(ord(char) < 32 or char in '<>:"|?*' for char in part)):
            raise ReadableArchiveError(f"Non-portable path component: {raw!r}")
        device = part.split(".", 1)[0].upper()
        if device in {"CON", "PRN", "AUX", "NUL"} or re.fullmatch(r"(?:COM|LPT)[1-9]", device):
            raise ReadableArchiveError(f"Reserved device name: {raw!r}")
    return raw


def _validate_bytes(data: bytes, path: str) -> None:
    if len(data) > MAX_FILE_BYTES:
        raise ReadableArchiveError(f"File too large: {path}")
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ReadableArchiveError(f"File is not UTF-8 text: {path}") from exc


def encode_readable(files: Mapping[str, bytes]) -> bytes:
    """Create a deterministic, lossless Readable/1 archive from UTF-8 files.

    No normalization of line endings, BOM, whitespace or code is performed.
    Input ordering does not affect output. Unsupported byte encodings fail.
    """
    if len(files) > MAX_FILES:
        raise ReadableArchiveError("Too many files")
    normalized: list[tuple[str, bytes]] = []
    seen_paths: set[str] = set()
    total = 0
    for raw_path, source in files.items():
        path = _safe_path(raw_path)
        key = path.casefold()
        if key in seen_paths:
            raise ReadableArchiveError(f"Conflicting file paths: {path}")
        seen_paths.add(key)
        if not isinstance(source, bytes):
            raise TypeError(f"File data must be bytes: {path}")
        _validate_bytes(source, path)
        total += len(source)
        if total > MAX_TOTAL_BYTES:
            raise ReadableArchiveError("Total source data too large")
        normalized.append((path, source))

    normalized.sort(key=lambda item: item[0])
    meta: list[dict[str, object]] = []
    digest_to_ids: dict[str, int] = {}
    for number, (path, data) in enumerate(normalized, 1):
        sha = hashlib.sha256(data).hexdigest()
        ref = digest_to_ids.get(sha)
        if ref is None:
            digest_to_ids[sha] = number
        meta.append({"id": number, "path": path, "bytes": len(data), "sha256": sha, "ref": ref})

    output = io.BytesIO()
    output.write(MAGIC)
    output.write(f"FILES {len(meta)}\n".encode("ascii"))
    for record in meta:
        output.write(b"@FILE ")
        output.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode("ascii"))
        output.write(b"\n")
    for record, (_, data) in zip(meta, normalized):
        file_id = record["id"]
        ref = record["ref"]
        if ref is not None:
            output.write(f"@REF {file_id} {ref}\n".encode("ascii"))
        else:
            output.write(f"@DATA {file_id} {len(data)}\n".encode("ascii"))
            output.write(data)
            output.write(b"\n")
            output.write(f"@END {file_id}\n".encode("ascii"))
    output.write(b"@DONE\n")
    return output.getvalue()


def _line(stream: io.BytesIO, *, limit: int = 16384) -> bytes:
    result = stream.readline(limit + 1)
    if not result.endswith(b"\n") or len(result) > limit:
        raise ReadableArchiveError("Malformed or oversized control record")
    return result


def _strict_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReadableArchiveError("Duplicate manifest key")
        result[key] = value
    return result


def _number(value: object, *, ceiling: int) -> int:
    if type(value) is not int or not (0 <= value <= ceiling):
        raise ReadableArchiveError("Invalid number in manifest")
    return value


def decode_readable(archive: bytes) -> dict[str, bytes]:
    """Validate entire archive, then return its original source bytes by path.

    Raises ReadableArchiveError on any malformed control record, hash mismatch,
    unsupported encoding or path traversal. No filesystem writes are performed.
    """
    if not isinstance(archive, bytes):
        raise TypeError("Archive must be bytes")
    if len(archive) > MAX_TOTAL_BYTES + 32 * MAX_FILES + 16 * 1024 * MAX_FILES:
        raise ReadableArchiveError("Archive too large")
    stream = io.BytesIO(archive)
    if _line(stream) != MAGIC:
        raise ReadableArchiveError("Unsupported archive version")
    count_line = _line(stream)
    match = re.fullmatch(rb"FILES (0|[1-9][0-9]*)\n", count_line)
    if match is None:
        raise ReadableArchiveError("Invalid file count")
    count = _number(int(match.group(1)), ceiling=MAX_FILES)
    records: list[dict[str, object]] = []
    paths: set[str] = set()
    total_size = 0
    for expected in range(1, count + 1):
        line = _line(stream)
        if not line.startswith(b"@FILE "):
            raise ReadableArchiveError("Missing manifest entry")
        try:
            record = json.loads(line[6:-1].decode("ascii"), object_pairs_hook=_strict_object_pairs)
        except (UnicodeError, ValueError) as exc:
            raise ReadableArchiveError("Malformed manifest JSON") from exc
        if not isinstance(record, dict) or set(record) != {"id", "path", "bytes", "sha256", "ref"}:
            raise ReadableArchiveError("Invalid manifest schema")
        if record["id"] != expected or type(record["id"]) is not int:
            raise ReadableArchiveError("Out-of-order file IDs")
        path = _safe_path(record["path"])
        if path.casefold() in paths:
            raise ReadableArchiveError("Duplicate file path")
        paths.add(path.casefold())
        size = _number(record["bytes"], ceiling=MAX_FILE_BYTES)
        total_size += size
        if total_size > MAX_TOTAL_BYTES:
            raise ReadableArchiveError("Total source data too large")
        sha = record["sha256"]
        if not isinstance(sha, str) or _SHA256.fullmatch(sha) is None:
            raise ReadableArchiveError("Invalid SHA-256")
        ref = record["ref"]
        if ref is not None:
            if type(ref) is not int or not 1 <= ref < expected:
                raise ReadableArchiveError("Forward or invalid payload reference")
            target = records[ref - 1]
            if target["sha256"] != sha or target["bytes"] != size:
                raise ReadableArchiveError("Reference content mismatch")
        records.append(record)

    payloads: dict[int, bytes] = {}
    files: dict[str, bytes] = {}
    for record in records:
        file_id = int(record["id"])
        ref = record["ref"]
        if ref is not None:
            if _line(stream) != f"@REF {file_id} {ref}\n".encode("ascii"):
                raise ReadableArchiveError("Invalid reference control record")
            data = payloads[int(ref)]
        else:
            size = int(record["bytes"])
            if _line(stream) != f"@DATA {file_id} {size}\n".encode("ascii"):
                raise ReadableArchiveError("Invalid payload control record")
            data = stream.read(size)
            if len(data) != size or stream.read(1) != b"\n":
                raise ReadableArchiveError("Truncated payload or invalid framing")
            if _line(stream) != f"@END {file_id}\n".encode("ascii"):
                raise ReadableArchiveError("Invalid payload terminator")
            _validate_bytes(data, str(record["path"]))
        if hashlib.sha256(data).hexdigest() != record["sha256"]:
            raise ReadableArchiveError("Payload SHA-256 mismatch")
        payloads[file_id] = data
        files[str(record["path"])] = data
    if _line(stream) != b"@DONE\n" or stream.read(1):
        raise ReadableArchiveError("Missing end marker or trailing bytes")
    return files


def restore_readable(archive: bytes, destination: Path) -> list[Path]:
    """Restore validated files into a *new empty* directory, without overwrite.

    Symlink-containing destination trees are refused. This helper is not used
    automatically by the existing DumpIt import engine.
    """
    files = decode_readable(archive)  # validate all before any filesystem write
    root = Path(destination)
    if root.exists():
        if root.is_symlink() or not root.is_dir() or any(root.iterdir()):
            raise ReadableArchiveError("Destination must be an empty real directory")
    else:
        root.mkdir(parents=True, exist_ok=False)
    written: list[Path] = []
    for rel, data in files.items():
        target = root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink() or target.exists():
            raise ReadableArchiveError("Refusing to overwrite destination file")
        with target.open("xb") as handle:
            handle.write(data)
        written.append(target)
    return written
