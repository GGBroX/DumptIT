#!/usr/bin/env python3
from __future__ import annotations

from typing import Optional, Set, Callable, Mapping
from dataclasses import dataclass

import os
import sys
import platform
import fnmatch
import configparser
import json
import hashlib
import lzma
import stat
import tarfile
import unicodedata
import zipfile
import zlib
import difflib
import html as html_lib
import tempfile
import webbrowser
import shutil
import uuid
import threading
import subprocess
import shlex
import re
from pathlib import Path
from datetime import datetime

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

APP_NAME = "DumpIt"
CONFIG_FILE_NAME = "dumpit.ini"

DEFAULT_INCLUDE = "*.al,app.json,*.gd,*.tscn,*.tres,*.cfg,*.ini,*.json,*.md,*.txt"
DEFAULT_EXCLUDE_DIRS = ".git,.vscode,.alpackages,bin,obj,node_modules,.idea,.vs,.devcontainer,.godot,.import"

SECTION_APP = "app"
PROFILE_PREFIX = "profile:"  # es: profile:Default
APP_BATCH_SELECTED_KEY = "batch_selected_profiles"  # csv list of profile names
APP_OPEN_PROFILES_KEY = "open_profiles"  # JSON list, in tab order
APP_WINDOW_SIZE_KEY = "window_size"  # Width x height only; no window placement
APP_COLLAPSED_SECTIONS_KEY = "collapsed_sections"  # JSON section list
DIFF_TEMP_HTML_PREFIX = "dumpit_diff_"
DIFF_TEMP_HTML_SUFFIX = ".html"
TIMESTAMP_FORMAT = "%Y-%m-%d_%H%M%S"
TIMESTAMP_STEM_RE = re.compile(r"^(?P<base>.+)_\d{4}-\d{2}-\d{2}_\d{6}$")
COLD_TIMESTAMP_LEVEL_RE = re.compile(
    r"^(?P<base>.+)_(?P<ts>\d{4}-\d{2}-\d{2}_\d{6})_(?P<level>L[3-6]|ONE|TWO)$", re.IGNORECASE
)
COLD_LEVEL_TIMESTAMP_RE = re.compile(
    r"^(?P<base>.+)_(?P<level>L[3-6]|ONE|TWO)_(?P<ts>\d{4}-\d{2}-\d{2}_\d{6})$", re.IGNORECASE
)
COLD_LEVEL_SUFFIX_RE = re.compile(r"^(?P<base>.+)_(?P<level>L[3-6]|ONE|TWO)$", re.IGNORECASE)
DEFAULT_TIMESTAMP_KEEP_OLD = "10"

EXPORT_FORMAT_STANDARD = "standard"
EXPORT_FORMAT_LLM = "llm"
EXPORT_FORMAT_VALUES = (EXPORT_FORMAT_STANDARD, EXPORT_FORMAT_LLM)
DEFAULT_EXPORT_FORMAT = EXPORT_FORMAT_STANDARD
LLM_OUTPUT_SUFFIX = "_LLM"
EXPORT_COMPRESSION_NONE = "none"
EXPORT_COMPRESSION_ZIP = "zip"
EXPORT_COMPRESSION_DUMP = "dump"
EXPORT_COMPRESSION_COLD = "cold"
# DUMP remains readable for legacy data but is no longer an export choice.
EXPORT_COMPRESSION_VALUES = (
    EXPORT_COMPRESSION_NONE,
    EXPORT_COMPRESSION_ZIP,
    EXPORT_COMPRESSION_COLD,
)
LEGACY_EXPORT_COMPRESSION_VALUES = EXPORT_COMPRESSION_VALUES + (EXPORT_COMPRESSION_DUMP,)
# COLD has one archive format, with its decoder embedded regardless of filename.
DEFAULT_EXPORT_COMPRESSION = EXPORT_COMPRESSION_NONE
DEFAULT_ZIP_LEVEL = "6"
MAX_DUMP_DECOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_ZIP2ASCII_FILE_BYTES = 1024 * 1024 * 1024
MAX_ZIP2ASCII_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_ZIP2ASCII_MEMBERS = 200000
ZIP2ASCII_SUPPORTED_FORMATS = "ZIP, TAR, TAR.GZ, TAR.BZ2, TAR.XZ"
_DUMP_COMPRESSION_SUFFIXES = (".zip", ".xz", ".cold")


from dumpit_tool.readable_codec import MAGIC as DUMP_READABLE_MAGIC, encode_readable, decode_readable
from dumpit_tool import export_runtime as xrt


def normalize_export_compression(value: str, *, strict: bool = False) -> str:
    normalized = str(value or DEFAULT_EXPORT_COMPRESSION).strip().lower()
    # Existing XZ-enabled profiles migrate to ZIP, not to disabled compression.
    if normalized == "xz":
        return EXPORT_COMPRESSION_ZIP
    if normalized in LEGACY_EXPORT_COMPRESSION_VALUES:
        return normalized
    if strict:
        raise ValueError(f"Unsupported export compression: {value!r}")
    return DEFAULT_EXPORT_COMPRESSION


def normalize_zip_level(value: str, *, strict: bool = False) -> int:
    try:
        level = int(str(value).strip())
        if 0 <= level <= 9:
            return level
    except (TypeError, ValueError):
        pass
    if strict:
        raise ValueError("ZIP compression level must be an integer from 0 to 9.")
    return int(DEFAULT_ZIP_LEVEL)


def _dump_envelope_suffix(path: Path) -> str:
    suffix = path.suffix.lower()
    return suffix if suffix in _DUMP_COMPRESSION_SUFFIXES else ""


def _without_compression_suffix(path: Path) -> Path:
    return path.with_suffix("") if _dump_envelope_suffix(path) else path


def _with_envelope_suffix(path: Path, suffix: str) -> Path:
    return Path(str(path) + suffix) if suffix else path


def apply_export_compression_suffix(path: Path, compression: str) -> Path:
    compression = normalize_export_compression(compression, strict=True)
    base = _without_compression_suffix(path)
    suffix = {
        EXPORT_COMPRESSION_ZIP: ".zip",
        EXPORT_COMPRESSION_COLD: ".cold",
    }.get(compression, "")
    return _with_envelope_suffix(base, suffix)


def _read_limited_dump_stream(stream) -> str:
    chunks: list[bytes] = []
    total = 0
    while chunk := stream.read(1024 * 1024):
        total += len(chunk)
        if total > MAX_DUMP_DECOMPRESSED_BYTES:
            raise ValueError("Compressed dump exceeds the 1 GiB decompressed safety limit.")
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8-sig", errors="replace")


def read_dump_text(path: Path) -> str:
    """Read plain, ZIP, and legacy XZ dumps without changing patch-file handling."""
    suffix = _dump_envelope_suffix(path)
    if not suffix:
        archive = _read_dump_archive_bytes(path)
        if archive is not None:
            # Preserve the type of the user-facing reader; the structural parser
            # uses the codec directly and does not parse these records as legacy.
            return archive.decode("utf-8", errors="strict")
        return read_text_safely(path)
    if suffix == ".cold":
        raise ValueError("COLD dumps require the structured Import/Diff reader.")
    if suffix == ".xz":
        try:
            with lzma.open(path, "rb") as stream:
                return _read_limited_dump_stream(stream)
        except (lzma.LZMAError, EOFError) as exc:
            raise ValueError(f"Invalid or corrupted XZ dump: {path}") from exc

    try:
        with zipfile.ZipFile(path, mode="r") as archive:
            members = archive.infolist()
            if len(members) != 1:
                raise ValueError("ZIP dump must contain exactly one text dump file.")
            member = members[0]
            # Never extract to disk; reject directories or nested/archive paths.
            if (member.is_dir() or not member.filename or
                    "/" in member.filename or "\\" in member.filename or
                    member.filename in {".", ".."}):
                raise ValueError("ZIP dump member must be a single regular file with no path.")
            if member.flag_bits & 0x1:
                raise ValueError("Encrypted ZIP dumps are not supported.")
            if member.file_size > MAX_DUMP_DECOMPRESSED_BYTES:
                raise ValueError("Compressed dump exceeds the 1 GiB decompressed safety limit.")
            with archive.open(member, mode="r") as stream:
                return _read_limited_dump_stream(stream)
    except (zipfile.BadZipFile, EOFError, RuntimeError, OSError, NotImplementedError) as exc:
        raise ValueError(f"Invalid or corrupted ZIP dump: {path}") from exc


def _commit_atomic_output(temporary: Path, out_path: Path, observer: xrt.ExportObserver) -> None:
    """Checkpoint before commit; never raise a cancellation after os.replace."""
    observer.checkpoint()
    with observer.measure("publish_ns"):
        os.replace(temporary, out_path)
    observer.emit(
        "PHASE_COMPLETED", "publication",
        completed_units=1, total_units=1, unit_name="state",
    )


def _write_zip_dump_atomic(
    out_path: Path, content: str, level: int, *, observer: xrt.ExportObserver | None = None,
) -> None:
    """Publish a single-member ZIP only after successful completion."""
    observer = observer or xrt.ExportObserver()
    ensure_parent_dir(out_path)
    payload = content.encode("utf-8")
    observer.phase_started("archive_serialization", total_units=len(payload), unit_name="bytes")
    tmp_path: Path | None = None
    try:
        with observer.measure("archive_serialization_ns"):
            with tempfile.NamedTemporaryFile(
                mode="wb", prefix=f".{out_path.name}.", suffix=".tmp",
                dir=out_path.parent, delete=False,
            ) as temp_file:
                tmp_path = Path(temp_file.name)
                with zipfile.ZipFile(
                    temp_file, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=level,
                ) as archive:
                    archive.writestr(out_path.with_suffix("").name, payload)
        observer.phase_completed(
            "archive_serialization", len(payload), len(payload), "bytes",
        )
        observer.phase_started("publication", total_units=1, unit_name="state")
        _commit_atomic_output(tmp_path, out_path, observer)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _write_readable_dump_atomic(
    out_path: Path, payload: bytes, *, observer: xrt.ExportObserver | None = None,
) -> None:
    """Publish validated Readable/1 bytes atomically, without text-mode conversion."""
    observer = observer or xrt.ExportObserver()
    ensure_parent_dir(out_path)
    observer.phase_started("archive_serialization", total_units=len(payload), unit_name="bytes")
    temporary: Path | None = None
    try:
        with observer.measure("archive_serialization_ns"):
            with tempfile.NamedTemporaryFile(mode="wb", dir=out_path.parent,
                                             prefix=f".{out_path.name}.", suffix=".tmp",
                                             delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(payload)
        observer.phase_completed(
            "archive_serialization", len(payload), len(payload), "bytes",
        )
        observer.phase_started("publication", total_units=1, unit_name="state")
        _commit_atomic_output(temporary, out_path, observer)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _write_text_dump_atomic(
    out_path: Path, content: str, *, observer: xrt.ExportObserver | None = None,
) -> None:
    """Publish UTF-8 text with platform-newline behavior unchanged."""
    observer = observer or xrt.ExportObserver()
    ensure_parent_dir(out_path)
    observer.phase_started("archive_serialization", total_units=len(content), unit_name="characters")
    temporary: Path | None = None
    try:
        with observer.measure("archive_serialization_ns"):
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline=None,
                                             dir=out_path.parent,
                                             prefix=f".{out_path.name}.", suffix=".tmp",
                                             delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(content)
        observer.phase_completed(
            "archive_serialization", len(content), len(content), "characters",
        )
        observer.phase_started("publication", total_units=1, unit_name="state")
        _commit_atomic_output(temporary, out_path, observer)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def cold_decoder_sidecar_path(out_path: Path) -> Path:
    """Return the universal standalone decoder associated with a COLD export."""
    return out_path.with_name(f"{out_path.name}.decoder.txt")


def _write_cold_one_atomic(
    out_path: Path, files: dict[str, object], *,
    observer: xrt.ExportObserver | None = None,
    ascii_compressed: bool = False,
) -> None:
    """Publish binary COLD or ASCII zlib/Base85 COLD atomically."""
    from dumpit_tool.cold_one import pack_sources
    observer = observer or xrt.ExportObserver()
    ensure_parent_dir(out_path)
    temporary: Path | None = None
    observer.phase_started("cold_blocks", len(files), "files")
    try:
        with tempfile.NamedTemporaryFile(
            mode="w+b", dir=out_path.parent,
            prefix=f".{out_path.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            with observer.measure("archive_serialization_ns"):
                if ascii_compressed:
                    from dumpit_tool.cold_ascii import write_ascii_cold
                    with tempfile.NamedTemporaryFile(
                        mode="w+b", dir=out_path.parent,
                        prefix=f".{out_path.name}.binary.", suffix=".tmp", delete=False,
                    ) as inner:
                        inner_path = Path(inner.name)
                    try:
                        with inner_path.open("w+b") as inner:
                            report = pack_sources(files, inner, observer=observer)
                        write_ascii_cold(inner_path, handle, observer=observer)
                    finally:
                        inner_path.unlink(missing_ok=True)
                else:
                    report = pack_sources(files, handle, observer=observer)
        observer.set_metric("archive_bytes", temporary.stat().st_size)
        observer.set_metric("source_file_count", report["files"])
        observer.set_metric("source_total_bytes", report["raw_bytes"])
        observer.set_metric("archive_segment_count", report["blocks"])
        observer.set_metric("cold_reference_base_bytes", report["one_bytes"])
        observer.set_metric("cold_line_anchors", report["line_anchors"])
        observer.phase_completed("cold_blocks", len(files), len(files), "files")
        observer.phase_started("publication", total_units=1, unit_name="state")
        _commit_atomic_output(temporary, out_path, observer)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _write_cold_dump_atomic(
    out_path: Path, files: dict[str, object], *,
    observer: xrt.ExportObserver | None = None,
    ascii_compressed: bool = False,
) -> None:
    """Single COLD payload; optional self-decoding ASCII transport."""
    _write_cold_one_atomic(out_path, files, observer=observer,
                           ascii_compressed=ascii_compressed)


@dataclass(frozen=True)
class _Zip2AsciiPayload:
    """Reopen one archive member while pack_sources verifies its identity."""

    size: int
    sha256: str
    opener: Callable[[], object]

    def open(self):
        return self.opener()


_ZIP2ASCII_WINDOWS_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)


def _zip2ascii_member_path(raw: str) -> str:
    """Validate a portable, NFC relative path before it enters COLD."""
    if not isinstance(raw, str) or not raw or len(raw) > 4096:
        raise ValueError("Invalid archive member path")
    if raw != unicodedata.normalize("NFC", raw):
        raise ValueError(f"Archive member path is not NFC: {raw!r}")
    if "\\" in raw or "\0" in raw or raw.startswith("/"):
        raise ValueError(f"Unsafe archive member path: {raw!r}")
    if any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in raw):
        raise ValueError(f"Unsupported Unicode in archive member path: {raw!r}")
    parts = raw.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"Unsafe archive member path: {raw!r}")
    for part in parts:
        if part != part.rstrip(" .") or any(char in ':*?"<>|' for char in part):
            raise ValueError(f"Windows-unsafe archive member path: {raw!r}")
        if part.split(".", 1)[0].upper() in _ZIP2ASCII_WINDOWS_DEVICES:
            raise ValueError(f"Reserved Windows device in archive path: {raw!r}")
    return raw


def _zip2ascii_path_id(path: str) -> str:
    return unicodedata.normalize("NFC", path.casefold())


class _Zip2AsciiSourceBuilder:
    """Validate and hash archive members with bounded memory and output."""

    def __init__(self, observer: xrt.ExportObserver):
        self.observer = observer
        self.sources: dict[str, _Zip2AsciiPayload] = {}
        self.members = 0
        self.total_bytes = 0
        self._files: dict[str, str] = {}
        self._directories: set[str] = set()

    def _register(self, raw: str, *, directory: bool) -> str:
        self.members += 1
        if self.members > MAX_ZIP2ASCII_MEMBERS:
            raise ValueError(f"Archive exceeds the {MAX_ZIP2ASCII_MEMBERS} member limit")
        path = _zip2ascii_member_path(raw)
        identity = _zip2ascii_path_id(path)
        parts = path.split("/")
        parents = {"/".join(parts[:index]) for index in range(1, len(parts))}
        parent_ids = {_zip2ascii_path_id(parent) for parent in parents}
        if parent_ids & self._files.keys():
            raise ValueError(f"Archive file/directory conflict: {path!r}")
        if directory:
            if identity in self._files:
                raise ValueError(f"Archive file/directory conflict: {path!r}")
            self._directories.add(identity)
        else:
            if identity in self._files:
                raise ValueError(f"Duplicate or colliding archive path: {path!r}")
            if identity in self._directories:
                raise ValueError(f"Archive file/directory conflict: {path!r}")
            self._files[identity] = path
        self._directories.update(parent_ids)
        return path

    def _progress(self, path: str) -> None:
        self.observer.progress(
            "archive_read", self.members, None, "members", path,
        )

    def add_directory(self, raw: str) -> None:
        path = self._register(raw[:-1] if raw.endswith("/") else raw, directory=True)
        self._progress(path)

    def add_file(self, raw: str, declared_size: int, opener: Callable[[], object]) -> None:
        path = self._register(raw, directory=False)
        if type(declared_size) is not int or declared_size < 0:
            raise ValueError(f"Invalid declared size for archive member: {path!r}")
        if declared_size > MAX_ZIP2ASCII_FILE_BYTES:
            raise ValueError(f"Archive member exceeds the file size limit: {path!r}")
        if self.total_bytes + declared_size > MAX_ZIP2ASCII_TOTAL_BYTES:
            raise ValueError("Archive exceeds the total decompressed size limit")
        digest = hashlib.sha256()
        actual_size = 0
        with opener() as stream:
            while True:
                self.observer.checkpoint()
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                actual_size += len(chunk)
                if actual_size > MAX_ZIP2ASCII_FILE_BYTES:
                    raise ValueError(f"Archive member exceeds the file size limit: {path!r}")
                if self.total_bytes + actual_size > MAX_ZIP2ASCII_TOTAL_BYTES:
                    raise ValueError("Archive exceeds the total decompressed size limit")
                digest.update(chunk)
        if actual_size != declared_size:
            raise ValueError(f"Archive member size mismatch: {path!r}")
        self.total_bytes += actual_size
        self.sources[path] = _Zip2AsciiPayload(
            actual_size, digest.hexdigest(), opener,
        )
        self._progress(path)


def _open_zip2ascii_tar_member(archive: tarfile.TarFile, member: tarfile.TarInfo):
    stream = archive.extractfile(member)
    if stream is None:
        raise OSError(f"Cannot read TAR member: {member.name!r}")
    return stream


def _finish_zip2ascii_conversion(
    builder: _Zip2AsciiSourceBuilder, out_path: Path,
    observer: xrt.ExportObserver,
) -> tuple[int, int]:
    observer.phase_completed(
        "archive_read", builder.members, builder.members, "members",
    )
    _write_cold_dump_atomic(
        out_path, builder.sources, observer=observer, ascii_compressed=True,
    )
    return len(builder.sources), 0


def _convert_zip2ascii_zip(
    archive: zipfile.ZipFile, out_path: Path, observer: xrt.ExportObserver,
) -> tuple[int, int]:
    builder = _Zip2AsciiSourceBuilder(observer)
    observer.phase_started("archive_read", unit_name="members")
    for member in archive.infolist():
        if member.is_dir():
            builder.add_directory(member.filename)
            continue
        mode = (member.external_attr >> 16) & 0xFFFF
        file_type = stat.S_IFMT(mode)
        if member.create_system == 3 and file_type not in (0, stat.S_IFREG):
            raise ValueError(f"Non-regular ZIP member is not supported: {member.filename!r}")
        if member.flag_bits & 0x1:
            raise ValueError(f"Encrypted ZIP member is not supported: {member.filename!r}")
        builder.add_file(
            member.filename, member.file_size,
            lambda archive=archive, member=member: archive.open(member, "r"),
        )
    return _finish_zip2ascii_conversion(builder, out_path, observer)


def _convert_zip2ascii_tar(
    archive: tarfile.TarFile, out_path: Path, observer: xrt.ExportObserver,
) -> tuple[int, int]:
    builder = _Zip2AsciiSourceBuilder(observer)
    observer.phase_started("archive_read", unit_name="members")
    for member in archive:
        if member.isdir():
            builder.add_directory(member.name)
        elif member.isfile():
            builder.add_file(
                member.name, member.size,
                lambda archive=archive, member=member: _open_zip2ascii_tar_member(archive, member),
            )
        else:
            raise ValueError(f"Non-regular TAR member is not supported: {member.name!r}")
    return _finish_zip2ascii_conversion(builder, out_path, observer)


def convert_archive_to_ascii(
    archive_path: Path, out_path: Path, *,
    observer: xrt.ExportObserver | None = None,
) -> tuple[int, int]:
    """Convert supported archives to atomic, self-decoding COLD-ASCII/1.

    ZIP and TAR variants are detected by opening them, not by filename suffix.
    RAR, 7Z and other formats require a decoder that is not part of DumpIt.
    """
    source = Path(archive_path).resolve()
    output = Path(out_path).resolve()
    if not source.exists():
        raise FileNotFoundError(f"Archive does not exist: {source}")
    if not source.is_file():
        raise ValueError(f"Archive path is not a file: {source}")
    if canon_path(source) == canon_path(output):
        raise ValueError("Input archive and ASCII output must be different files")
    observer = observer or xrt.ExportObserver()
    observer.checkpoint()
    try:
        if zipfile.is_zipfile(source):
            with zipfile.ZipFile(source, "r") as archive:
                return _convert_zip2ascii_zip(archive, output, observer)
        with tarfile.open(source, "r:*") as archive:
            return _convert_zip2ascii_tar(archive, output, observer)
    except xrt.ExportCancelled:
        raise
    except ValueError:
        raise
    except (EOFError, RuntimeError, NotImplementedError,
            zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error) as exc:
        raise ValueError(
            f"Invalid, corrupted or unsupported archive. Supported formats: "
            f"{ZIP2ASCII_SUPPORTED_FORMATS}. {exc}"
        ) from exc


def _read_dump_archive_bytes(path: Path) -> bytes | None:
    """Detect only uncompressed Readable/1 archives; legacy handling unchanged."""
    with path.open("rb") as handle:
        if handle.read(len(DUMP_READABLE_MAGIC)) != DUMP_READABLE_MAGIC:
            return None
        data = DUMP_READABLE_MAGIC + handle.read(MAX_DUMP_DECOMPRESSED_BYTES + 1)
    if len(data) > MAX_DUMP_DECOMPRESSED_BYTES:
        raise ValueError("Readable archive exceeds 1 GiB input safety limit")
    return data


def _read_readable_files(path: Path) -> dict[str, bytes] | None:
    if _dump_envelope_suffix(path):
        return None
    payload = _read_dump_archive_bytes(path)
    return decode_readable(payload) if payload is not None else None


class _ColdOneReaderBridge:
    """Expose the existing COLD streaming interface for Import and Diff."""

    def __init__(self, source):
        self.source = source

    def files(self):
        for path, meta in self.source.files.items():
            yield path, meta["size"], meta["sha256"]

    def iter_file(self, path):
        yield from self.source.iter_file(path)


def _read_cold_files(path: Path) -> dict[str, bytes] | None:
    """Read only the unified COLD archive; legacy variants are unsupported."""
    suffix = _dump_envelope_suffix(path)
    if suffix not in ("", ".cold"):
        return None
    with path.open("rb") as stream:
        prefix = stream.read(4)
    from dumpit_tool.cold_ascii import is_ascii_cold, AsciiReader
    if prefix == b"PK\x03\x04":
        from dumpit_tool.cold_one import Reader
        source = Reader(path)
    elif is_ascii_cold(path):
        source = AsciiReader(path)
    else:
        if suffix == ".cold":
            raise ValueError(f"Invalid or unsupported COLD archive: {path}")
        return None
    with source as reader:
        reader.verify_all()
        return {name: b"".join(reader.iter_file(name)) for name in reader.files}


COLD_STREAM_RESIDENT_BYTES = 8 * 1024 * 1024
COLD_STREAM_COPY_BYTES = 1024 * 1024


def _open_verified_cold_stream(path: Path) -> tuple | None:
    """Verify unified COLD before selective Import/Diff access."""
    suffix = _dump_envelope_suffix(path)
    if suffix not in ("", ".cold"):
        return None
    with path.open("rb") as stream:
        prefix = stream.read(4)
    from dumpit_tool.cold_ascii import is_ascii_cold, AsciiReader
    if prefix == b"PK\x03\x04":
        from dumpit_tool.cold_one import Reader
        source = Reader(path)
    elif is_ascii_cold(path):
        source = AsciiReader(path)
    else:
        if suffix == ".cold":
            raise ValueError(f"Invalid or unsupported COLD archive: {path}")
        return None
    try:
        source.verify_all()
        return source, _ColdOneReaderBridge(source)
    except BaseException:
        source.close()
        raise


def _materialize_cold_payload(
    reader: object, path: str, expected_size: int, expected_sha256: str,
    output: object | None = None,
) -> bytes | None:
    """Copy one verified payload to bytes or a binary stream with identity checks."""
    digest = hashlib.sha256()
    size = 0
    parts: list[bytes] = []
    for chunk in reader.iter_file(path):
        digest.update(chunk)
        size += len(chunk)
        if output is None:
            parts.append(chunk)
        else:
            output.write(chunk)
    if size != expected_size or digest.hexdigest() != expected_sha256:
        raise ValueError(f"COLD payload identity mismatch during streaming copy: {path}")
    return b"".join(parts) if output is None else None


def _validate_spooled_utf8(path: Path, source_path: str) -> None:
    """Validate strict UTF-8 incrementally without resident file content."""
    import codecs
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    try:
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(COLD_STREAM_COPY_BYTES)
                if not chunk:
                    break
                decoder.decode(chunk, final=False)
            decoder.decode(b"", final=True)
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"COLD Diff supports strict UTF-8 file payloads only: {source_path}"
        ) from exc


def normalize_export_format(value: str, *, strict: bool = False) -> str:
    normalized = str(value or DEFAULT_EXPORT_FORMAT).strip().lower()
    if normalized in EXPORT_FORMAT_VALUES:
        return normalized
    if strict:
        raise ValueError(f"Unsupported export format: {value!r}")
    return DEFAULT_EXPORT_FORMAT


LIGHT_THEME_COLORS = {
    "bg": "#f0f0f0",
    "panel": "#f0f0f0",
    "panel_2": "#ffffff",
    "fg": "#000000",
    "muted": "#4b5563",
    "border": "#c9c9c9",
    "entry_bg": "#ffffff",
    "button_bg": "#f3f4f6",
    "button_active": "#e5e7eb",
    "tab_bg": "#e5e7eb",
    "accent": "#2563eb",
    "select_bg": "#2563eb",
    "select_fg": "#ffffff",
}

DARK_THEME_COLORS = {
    "bg": "#0f172a",
    "panel": "#111827",
    "panel_2": "#1f2937",
    "fg": "#e5e7eb",
    "muted": "#9ca3af",
    "border": "#374151",
    "entry_bg": "#020617",
    "button_bg": "#1f2937",
    "button_active": "#374151",
    "tab_bg": "#111827",
    "accent": "#3b82f6",
    "select_bg": "#2563eb",
    "select_fg": "#ffffff",
}


def get_default_project_dir() -> Path:
    # Se è un exe (PyInstaller), usa la cartella dell'exe; altrimenti cwd
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def get_config_path() -> Path:
    system = platform.system().lower()
    if system.startswith("win"):
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_NAME / CONFIG_FILE_NAME
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / APP_NAME / CONFIG_FILE_NAME


def ensure_parent_dir(p: Path) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)


def get_diff_temp_dir() -> Path:
    return Path(tempfile.gettempdir()) / APP_NAME


def cleanup_diff_temp_html_files() -> tuple[int, int]:
    """Delete temporary HTML files generated by the visual diff viewer.

    Returns:
        (deleted_count, failed_count)
    """
    temp_dir = get_diff_temp_dir()
    if not temp_dir.exists():
        return (0, 0)

    deleted = 0
    failed = 0
    for p in temp_dir.glob(f"{DIFF_TEMP_HTML_PREFIX}*{DIFF_TEMP_HTML_SUFFIX}"):
        try:
            if p.is_file():
                p.unlink()
                deleted += 1
        except Exception:
            failed += 1
    return deleted, failed


def is_os_dark_mode_enabled() -> bool:
    """Best-effort OS app theme detection.

    Windows: reads AppsUseLightTheme from the user theme registry key.
    macOS: reads AppleInterfaceStyle.
    Linux: checks common GTK/GNOME dark-theme hints.
    Unknown/unsupported systems default to light mode.
    """
    system = platform.system().lower()

    if system.startswith("win"):
        try:
            import winreg  # type: ignore

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                value, _type = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return int(value) == 0
        except Exception:
            return False

    if system == "darwin":
        try:
            proc = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            return "dark" in (proc.stdout or "").strip().lower()
        except Exception:
            return False

    # Linux / BSD best effort.
    for env_name in ("GTK_THEME", "QT_STYLE_OVERRIDE", "XDG_CURRENT_DESKTOP"):
        value = os.environ.get(env_name, "")
        if "dark" in value.lower():
            return True

    try:
        proc = subprocess.run(
            ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        if "dark" in (proc.stdout or "").lower():
            return True
    except Exception:
        pass

    try:
        proc = subprocess.run(
            ["gsettings", "get", "org.gnome.desktop.interface", "gtk-theme"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        return "dark" in (proc.stdout or "").lower()
    except Exception:
        return False



def _normalize_patch_raw_path(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    # Unified diff paths may be followed by timestamps separated by tabs/spaces.
    raw = raw.split("\t", 1)[0].strip()
    if raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]
    return raw.replace("\\", "/")


def _strip_patch_path(raw_path: str, strip_level: int) -> str | None:
    raw_path = _normalize_patch_raw_path(raw_path)
    if not raw_path or raw_path == "/dev/null":
        return None

    # Ignore absolute paths and drive-prefixed paths before stripping.
    if raw_path.startswith("/") or (len(raw_path) >= 3 and raw_path[1:3] == ":/"):
        return None

    parts = [part for part in raw_path.split("/") if part not in ("", ".")]
    if strip_level > 0:
        parts = parts[strip_level:]
    if not parts:
        return None
    if any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def collect_unified_patch_target_paths(patch_path: Path, strip_level: int) -> set[str]:
    """Return target relative paths touched by a unified patch.

    This is intentionally conservative. It is used only for backup creation;
    git apply is still the source of truth for actual patch validation/application.
    """
    touched: set[str] = set()
    old_path: str | None = None

    for line in read_text_safely(patch_path).splitlines():
        if line.startswith("--- "):
            old_path = line[4:].strip()
            continue
        if line.startswith("+++ "):
            new_path = line[4:].strip()
            candidate = new_path if _normalize_patch_raw_path(new_path) != "/dev/null" else old_path
            rel = _strip_patch_path(candidate or "", strip_level)
            if rel:
                touched.add(rel)
            old_path = None

    return touched


def create_patch_backup(
    root: Path,
    patch_path: Path,
    strip_level: int,
    patch_directory: str | None = None,
) -> tuple[Path | None, int]:
    touched = {
        _prepend_patch_directory(rel, patch_directory)
        for rel in collect_unified_patch_target_paths(patch_path, strip_level)
    }
    existing = []
    for rel in sorted(touched, key=str.lower):
        src = root / Path(*rel.split("/"))
        try:
            if src.is_file():
                existing.append((rel, src))
        except OSError:
            pass

    if not existing:
        return None, 0

    backup_root = root / ".dumpit_patch_backup" / datetime.now().strftime("%Y%m%d_%H%M%S")
    for rel, src in existing:
        dst = backup_root / Path(*rel.split("/"))
        ensure_parent_dir(dst)
        shutil.copy2(src, dst)
    return backup_root, len(existing)


def _patch_rel_path(root: Path, rel_posix: str) -> Path:
    return root / Path(*rel_posix.split("/"))


def _normalize_patch_directory(patch_directory: str | None) -> str | None:
    if not patch_directory:
        return None
    normalized = patch_directory.replace("\\", "/").strip().strip("/")
    if not normalized or normalized == ".":
        return None
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _prepend_patch_directory(rel_posix: str, patch_directory: str | None) -> str:
    patch_directory = _normalize_patch_directory(patch_directory)
    if not patch_directory:
        return rel_posix
    return f"{patch_directory}/{rel_posix}"


@dataclass(slots=True, frozen=True)
class PatchTargetSpec:
    patch_identity: str
    raw_path: str
    action: str


@dataclass(slots=True, frozen=True)
class PatchTargetMapping:
    patch_identity: str
    raw_path: str
    action: str
    rel_path: str
    target_path: Path


def _collect_patch_target_specs(patch_path: Path, *, reverse: bool) -> tuple[PatchTargetSpec, ...]:
    """Return one effective target path per patch file.

    The mapping is derived from complete ``diff --git`` blocks so a/... and
    b/... header aliases never count as two independent files.
    """
    text = read_text_safely(patch_path)
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in text.splitlines():
        if line.startswith("diff --git "):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append(current)

    specs: list[PatchTargetSpec] = []
    for block_index, block in enumerate(blocks, start=1):
        header = block[0][len("diff --git "):].strip()
        header_paths = _split_diff_git_paths(header)
        diff_old = header_paths[0] if len(header_paths) >= 1 else ""
        diff_new = header_paths[1] if len(header_paths) >= 2 else diff_old

        old_raw = ""
        new_raw = ""
        is_new_file = False
        is_deleted_file = False
        for line in block[1:]:
            if line.startswith("new file mode "):
                is_new_file = True
            elif line.startswith("deleted file mode "):
                is_deleted_file = True
            elif line.startswith("--- "):
                old_raw = line[4:].strip()
            elif line.startswith("+++ "):
                new_raw = line[4:].strip()

        old_norm = _normalize_patch_raw_path(old_raw or diff_old)
        new_norm = _normalize_patch_raw_path(new_raw or diff_new)
        old_is_null = old_norm == "/dev/null"
        new_is_null = new_norm == "/dev/null"

        forward_action = "modify"
        if old_is_null or is_new_file:
            forward_action = "create"
        elif new_is_null or is_deleted_file:
            forward_action = "delete"

        if reverse:
            action = "delete" if forward_action == "create" else "create" if forward_action == "delete" else "modify"
            effective_raw = old_norm if not old_is_null else new_norm
        else:
            action = forward_action
            effective_raw = new_norm if not new_is_null else old_norm

        if not effective_raw or effective_raw == "/dev/null":
            continue
        identity = f"block#{block_index}:{old_norm or '?'}->{new_norm or '?'}"
        specs.append(PatchTargetSpec(identity, effective_raw, action))

    if specs:
        return tuple(specs)

    # Plain unified diffs may omit diff --git headers. Pair ---/+++ lines so
    # the two sides of one file cannot be mistaken for independent patch files.
    pending_old = ""
    for pair_index, line in enumerate(text.splitlines(), start=1):
        if line.startswith("--- "):
            pending_old = _normalize_patch_raw_path(line[4:].strip())
            continue
        if not line.startswith("+++ ") or not pending_old:
            continue
        new_norm = _normalize_patch_raw_path(line[4:].strip())
        old_norm = pending_old
        pending_old = ""
        old_is_null = old_norm == "/dev/null"
        new_is_null = new_norm == "/dev/null"
        forward_action = "create" if old_is_null else "delete" if new_is_null else "modify"
        if reverse:
            action = "delete" if forward_action == "create" else "create" if forward_action == "delete" else "modify"
            effective_raw = old_norm if not old_is_null else new_norm
        else:
            action = forward_action
            effective_raw = new_norm if not new_is_null else old_norm
        if effective_raw and effective_raw != "/dev/null":
            specs.append(
                PatchTargetSpec(
                    f"unified#{pair_index}:{old_norm or '?'}->{new_norm or '?'}",
                    effective_raw,
                    action,
                )
            )
    if specs:
        return tuple(specs)

    # Final fallback for non-standard patches exposing only raw path headers.
    fallback: list[PatchTargetSpec] = []
    seen: set[str] = set()
    for raw in collect_patch_raw_paths(patch_path):
        norm = _normalize_patch_raw_path(raw)
        if not norm or norm == "/dev/null" or norm in seen:
            continue
        seen.add(norm)
        fallback.append(PatchTargetSpec(f"raw:{norm}", norm, "modify"))
    return tuple(fallback)


def resolve_patch_target_mapping(
    *,
    root: Path,
    patch_path: Path,
    strip_level: int,
    reverse: bool,
    patch_directory: str | None = None,
    reject_existing_creates: bool = False,
    containment_root: Path | None = None,
) -> tuple[PatchTargetMapping, ...]:
    """Resolve and validate the complete patch-path -> filesystem mapping.

    This is the shared safety boundary for Git apply and DumpIt apply. A
    candidate is invalid before hunk validation if paths collapse many-to-one,
    escape the resolved root, or (during auto-detect) a create maps onto an
    already existing target.
    """
    root_resolved = root.resolve()
    containment_resolved = (containment_root or root).resolve()
    patch_directory = _normalize_patch_directory(patch_directory)
    mappings: list[PatchTargetMapping] = []
    target_owner: dict[str, PatchTargetMapping] = {}

    for spec in _collect_patch_target_specs(patch_path, reverse=reverse):
        rel = _strip_patch_path(spec.raw_path, strip_level)
        if not rel:
            raise ValueError(
                f"invalid patch mapping: {spec.raw_path!r} does not survive -p{strip_level}"
            )
        rel = _prepend_patch_directory(rel, patch_directory)
        target = _patch_rel_path(root_resolved, rel).resolve(strict=False)
        try:
            target.relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError(
                f"invalid patch mapping: {spec.raw_path!r} resolves outside cwd {root_resolved}: {target}"
            ) from exc
        try:
            target.relative_to(containment_resolved)
        except ValueError as exc:
            raise ValueError(
                f"invalid patch mapping: {spec.raw_path!r} resolves outside selected target "
                f"{containment_resolved}: {target}"
            ) from exc

        mapping = PatchTargetMapping(
            patch_identity=spec.patch_identity,
            raw_path=spec.raw_path,
            action=spec.action,
            rel_path=rel,
            target_path=target,
        )
        key = os.path.normcase(str(target))
        previous = target_owner.get(key)
        if previous is not None and previous.patch_identity != mapping.patch_identity:
            raise ValueError(
                "invalid patch mapping: multiple patch files resolve to the same target: "
                f"{previous.raw_path!r} -> {previous.target_path}; "
                f"{mapping.raw_path!r} -> {mapping.target_path}"
            )
        target_owner[key] = mapping

        if reject_existing_creates and mapping.action == "create" and mapping.target_path.exists():
            raise ValueError(
                "invalid auto-detect candidate: create-file patch maps onto an existing target: "
                f"{mapping.raw_path!r} -> {mapping.target_path}"
            )
        mappings.append(mapping)

    if not mappings:
        raise ValueError("No file paths were found in this patch.")
    return tuple(mappings)


def _format_patch_mapping(mapping: tuple[PatchTargetMapping, ...]) -> tuple[str, ...]:
    return tuple(
        f"{item.action.upper():6s} {item.raw_path} -> {item.target_path}"
        for item in mapping
    )


def _collect_patch_preview_rel_paths(
    patch_path: Path,
    strip_level: int,
    patch_directory: str | None = None,
) -> tuple[str, ...]:
    """Return all relative paths needed to preview a patch application.

    Both old and new side paths are included so rename/delete/create hunks can be
    represented in the before/after visual diff.
    """
    paths: set[str] = set()
    old_path: str | None = None

    for line in read_text_safely(patch_path).splitlines():
        if line.startswith("--- "):
            old_path = line[4:].strip()
            continue
        if line.startswith("+++ "):
            new_path = line[4:].strip()
            for raw in (old_path, new_path):
                rel = _strip_patch_path(raw or "", strip_level)
                if rel:
                    paths.add(_prepend_patch_directory(rel, patch_directory))
            old_path = None

    # Fallback for unusual patches that expose only diff --git headers or mode changes.
    if not paths:
        for raw in collect_patch_raw_paths(patch_path):
            rel = _strip_patch_path(raw, strip_level)
            if rel:
                paths.add(_prepend_patch_directory(rel, patch_directory))

    return tuple(sorted(paths, key=str.lower))


def _read_file_for_patch_preview(path: Path) -> str:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(str(path))

    try:
        size = path.stat().st_size
    except OSError:
        size = -1

    if is_probably_binary(path):
        digest = "unknown"
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            pass
        return f"[[BINARY FILE | size={size} | sha256={digest}]]\n"

    return read_text_safely(path)


def _read_patch_preview_snapshot(root: Path, rel_paths: tuple[str, ...]) -> dict[str, str]:
    files: dict[str, str] = {}
    for rel in rel_paths:
        path = _patch_rel_path(root, rel)
        try:
            if path.is_file():
                files[rel] = _read_file_for_patch_preview(path)
        except OSError:
            continue
    return files


def _prepare_patch_preview_temp_root(root: Path, rel_paths: tuple[str, ...], temp_root: Path) -> None:
    for rel in rel_paths:
        src = _patch_rel_path(root, rel)
        dst = _patch_rel_path(temp_root, rel)
        ensure_parent_dir(dst)
        if src.is_file():
            shutil.copy2(src, dst)


def build_patch_preview_diff(
    *,
    root: Path,
    patch_path: Path,
    strip_level: int,
    reverse: bool,
    patch_directory: str | None = None,
) -> DumpDiffResult:
    """Build a before/after visual diff for a patch without touching the target root."""
    rel_paths = _collect_patch_preview_rel_paths(patch_path, strip_level, patch_directory)
    if not rel_paths:
        raise ValueError("No file paths were found in this patch.")

    before_files = _read_patch_preview_snapshot(root, rel_paths)

    with tempfile.TemporaryDirectory(prefix="dumpit_patch_preview_") as tmp:
        temp_root = Path(tmp).resolve()
        _prepare_patch_preview_temp_root(root, rel_paths, temp_root)

        ok, output = run_git_apply_patch(
            root=temp_root,
            patch_path=patch_path,
            strip_level=strip_level,
            reverse=reverse,
            check_only=False,
            patch_directory=patch_directory,
        )
        if not ok:
            raise RuntimeError(output)

        after_files = _read_patch_preview_snapshot(temp_root, rel_paths)

    before = DumpSnapshot(
        source=root / f"__patch_preview_before__{patch_path.name}",
        files=before_files,
    )
    after = DumpSnapshot(
        source=root / f"__patch_preview_after__{patch_path.name}",
        files=after_files,
    )
    return compare_dump_snapshots(before, after)


def _hash_file_for_patch_state(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _snapshot_patch_target_state(
    *,
    root: Path,
    patch_path: Path,
    strip_level: int,
    patch_directory: str | None = None,
) -> dict[str, tuple[str, int, str]]:
    """Capture target file state for the paths referenced by a patch.

    Used after a successful git apply exit code to reject false positives where
    Git skipped every path and changed nothing.
    """
    state: dict[str, tuple[str, int, str]] = {}
    rel_paths = _collect_patch_preview_rel_paths(patch_path, strip_level, patch_directory)

    for rel in rel_paths:
        path = _patch_rel_path(root, rel)
        try:
            if path.is_file():
                stat = path.stat()
                state[rel] = ("file", int(stat.st_size), _hash_file_for_patch_state(path))
            elif path.exists():
                state[rel] = ("other", 0, "")
            else:
                state[rel] = ("missing", 0, "")
        except OSError as e:
            state[rel] = ("error", 0, str(e))
    return state


def _format_patch_state_paths(state: dict[str, tuple[str, int, str]], limit: int = 5) -> str:
    paths = list(state.keys())
    if not paths:
        return "none"
    sample = paths[:limit]
    text = ", ".join(sample)
    if len(paths) > limit:
        text += f", ... (+{len(paths) - limit})"
    return text


def _git_apply_output_has_skipped_patch(output: str) -> bool:
    return bool(re.search(r"(?im)^\s*Skipped patch ['\"]?.+", output or ""))


def run_git_apply_patch(
    *,
    root: Path,
    patch_path: Path,
    strip_level: int,
    reverse: bool,
    check_only: bool,
    patch_directory: str | None = None,
) -> tuple[bool, str]:
    git = shutil.which("git")
    if not git:
        return False, "git.exe not found in PATH. Install Git for Windows or add git.exe to PATH."

    try:
        resolve_patch_target_mapping(
            root=root,
            patch_path=patch_path,
            strip_level=strip_level,
            reverse=reverse,
            patch_directory=patch_directory,
        )
    except Exception as exc:
        return False, f"Patch mapping preflight failed: {exc}"

    cmd = [git, "apply"]
    if check_only:
        cmd.append("--check")
    if reverse:
        cmd.append("-R")
    patch_directory = _normalize_patch_directory(patch_directory)
    if patch_directory:
        cmd.append(f"--directory={patch_directory}")
    cmd.append(f"-p{strip_level}")
    cmd.append(str(patch_path))

    before_state: dict[str, tuple[str, int, str]] | None = None
    if not check_only:
        before_state = _snapshot_patch_target_state(
            root=root,
            patch_path=patch_path,
            strip_level=strip_level,
            patch_directory=patch_directory,
        )

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system().lower().startswith("win") else 0
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=creationflags,
    )
    output = "\n".join(x for x in [proc.stdout.strip(), proc.stderr.strip()] if x)
    if _git_apply_output_has_skipped_patch(output):
        return False, (
            "git apply skipped one or more patch files; no reliable change was applied. "
            "This usually means the patch path does not resolve from the selected target/cwd. "
            f"Output: {output}"
        )
    if proc.returncode == 0:
        if not check_only and before_state is not None:
            after_state = _snapshot_patch_target_state(
                root=root,
                patch_path=patch_path,
                strip_level=strip_level,
                patch_directory=patch_directory,
            )
            if before_state == after_state:
                return False, (
                    "git apply exited with OK, but none of the patch target files changed. "
                    "Treating this as a failed application because Git most likely skipped the patch paths "
                    "or the selected cwd/--directory combination is wrong. "
                    f"Checked paths: {_format_patch_state_paths(after_state)}. "
                    f"Output: {output or 'OK'}"
                )
        return True, output or "OK"
    return False, output or f"git apply failed with exit code {proc.returncode}"


@dataclass(slots=True, frozen=True)
class PatchApplyPlan:
    root: Path
    strip_level: int
    patch_directory: str | None
    check_output: str
    attempts: tuple[str, ...]


def _get_git_worktree_root(path: Path) -> Path | None:
    """Return the Git worktree root for path, if path is inside a worktree.

    git apply behaves differently when executed from a subdirectory of a
    worktree: paths may be treated relative to the repository root and skipped
    without a fatal exit code. DumpIt therefore runs patch application from the
    worktree root and uses --directory for selected subfolders.
    """
    git = shutil.which("git")
    if not git:
        return None

    try:
        proc = subprocess.run(
            [git, "rev-parse", "--show-toplevel"],
            cwd=str(path),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except Exception:
        return None

    if proc.returncode != 0:
        return None

    raw = (proc.stdout or "").strip()
    if not raw:
        return None

    try:
        root = Path(raw).resolve()
    except Exception:
        root = Path(raw)

    try:
        if root.exists() and root.is_dir():
            return root
    except OSError:
        pass
    return None


def _unique_existing_paths(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []
    for path in paths:
        try:
            resolved = path.resolve()
        except Exception:
            resolved = path
        key = canon_path(resolved)
        if key in seen or not resolved.exists() or not resolved.is_dir():
            continue
        seen.add(key)
        out.append(resolved)
    return out


def _candidate_patch_roots(profile_root: Path) -> list[Path]:
    # If the selected target is inside a Git worktree, always apply from the
    # worktree root. Applying from a subfolder can make git apply skip paths
    # while still returning exit code 0. The selected subfolder is represented
    # separately through --directory.
    git_root = _get_git_worktree_root(profile_root)
    if git_root is not None:
        return _unique_existing_paths([git_root])

    # Non-Git fallback: Batch profiles may point either to a root folder or to
    # a source subfolder. Try the selected folder first, then a few parents.
    candidates = [profile_root]
    parent = profile_root
    for _ in range(3):
        parent = parent.parent
        candidates.append(parent)
    return _unique_existing_paths(candidates)


def _candidate_patch_directories(root: Path, profile_root: Path) -> list[str | None]:
    candidates: list[str | None] = [None]
    try:
        rel = profile_root.resolve().relative_to(root.resolve())
    except ValueError:
        rel = None
    except Exception:
        rel = None

    if rel and rel.parts:
        rel_posix = rel.as_posix()
        if rel_posix and rel_posix != ".":
            candidates.append(rel_posix)

    out: list[str | None] = []
    seen: set[str] = set()
    for candidate in candidates:
        normalized = _normalize_patch_directory(candidate)
        key = normalized or ""
        if key in seen:
            continue
        seen.add(key)
        out.append(normalized)
    return out


def _split_diff_git_paths(payload: str) -> list[str]:
    try:
        return shlex.split(payload, posix=True)
    except Exception:
        return payload.split()


def collect_patch_raw_paths(patch_path: Path) -> tuple[str, ...]:
    """Collect raw file paths referenced by a patch header.

    The result is used only to rank and prune cwd/-p auto-detect attempts;
    git apply --check remains the validation source of truth.
    """
    paths: list[str] = []
    for line in read_text_safely(patch_path).splitlines():
        if line.startswith("diff --git "):
            parts = _split_diff_git_paths(line[len("diff --git "):].strip())
            if len(parts) >= 2:
                paths.extend(parts[:2])
            continue
        if line.startswith("--- ") or line.startswith("+++ "):
            paths.append(line[4:].strip())

    out: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        norm = _normalize_patch_raw_path(raw)
        if not norm or norm == "/dev/null" or norm in seen:
            continue
        seen.add(norm)
        out.append(norm)
    return tuple(out)


def collect_patch_side_raw_paths(patch_path: Path, *, side: str) -> tuple[str, ...]:
    if side not in {"old", "new"}:
        raise ValueError("side must be 'old' or 'new'")

    prefix = "--- " if side == "old" else "+++ "
    out: list[str] = []
    seen: set[str] = set()
    for line in read_text_safely(patch_path).splitlines():
        if not line.startswith(prefix):
            continue
        norm = _normalize_patch_raw_path(line[4:].strip())
        if not norm or norm == "/dev/null" or norm in seen:
            continue
        seen.add(norm)
        out.append(norm)
    return tuple(out)


def _patch_has_git_ab_prefix(raw_paths: tuple[str, ...]) -> bool:
    for raw in raw_paths:
        parts = [part for part in _normalize_patch_raw_path(raw).split("/") if part not in ("", ".")]
        if parts and parts[0] in {"a", "b"}:
            return True
    return False


def _strip_level_possible(raw_paths: tuple[str, ...], strip_level: int) -> bool:
    if strip_level < 0:
        return False
    if not raw_paths:
        return True
    # git apply rejects a strip level if it removes every component from even
    # one file header in the patch. Require all usable patch paths to survive.
    return all(_strip_patch_path(raw, strip_level) is not None for raw in raw_paths)


def _candidate_strip_levels(preferred: int, raw_paths: tuple[str, ...] | None = None) -> list[int]:
    raw_paths = raw_paths or ()

    levels: list[int] = []
    # Standard git patches use a/... and b/... headers. For those, -p1 is the
    # correct first probe regardless of a stale/manual value left in the field.
    if _patch_has_git_ab_prefix(raw_paths):
        levels.append(1)

    levels.extend([preferred, 0, 1, 2, 3, 4, 5, 6])

    out: list[int] = []
    for level in levels:
        if level >= 0 and level not in out and _strip_level_possible(raw_paths, level):
            out.append(level)
    return out


def _rel_exists(root: Path, rel_posix: str) -> bool:
    try:
        return (root / Path(*rel_posix.split("/"))).exists()
    except OSError:
        return False


def _rel_parent_exists(root: Path, rel_posix: str) -> bool:
    try:
        return (root / Path(*rel_posix.split("/"))).parent.exists()
    except OSError:
        return False


def _score_patch_candidate(
    *,
    root: Path,
    strip_level: int,
    patch_directory: str | None,
    target_specs: tuple[PatchTargetSpec, ...],
    all_raw_paths: tuple[str, ...],
    preferred_strip_level: int,
) -> int:
    # Existing files are positive evidence only for modify/delete semantics.
    # Create targets never gain score merely because a basename already exists.
    existing_score = 0
    parent_score = 0
    for spec in target_specs:
        rel = _strip_patch_path(spec.raw_path, strip_level)
        if rel:
            rel = _prepend_patch_directory(rel, patch_directory)
        if not rel:
            continue
        exists = _rel_exists(root, rel)
        if spec.action in {"modify", "delete"} and exists:
            existing_score += 1
        if _rel_parent_exists(root, rel):
            parent_score += 1

    # Standard Git a/... b/... patches have a strong structural prior for -p1.
    # Auto-detect may still choose another level, but only when validation gives
    # it real evidence instead of an unrelated basename hit.
    canonical_git_bonus = 1_000_000_000 if _patch_has_git_ab_prefix(all_raw_paths) and strip_level == 1 else 0
    preferred_strip_bonus = 100_000_000 if strip_level == preferred_strip_level else 0
    return canonical_git_bonus + preferred_strip_bonus + existing_score * 1000 + parent_score


def _short_first_error(output: str, max_len: int = 220) -> str:
    text = " ".join((output or "").split())
    if not text:
        return "git apply failed"
    return text[:max_len] + ("..." if len(text) > max_len else "")


def detect_git_apply_plan(
    *,
    profile_root: Path,
    patch_path: Path,
    preferred_strip_level: int,
    reverse: bool,
) -> PatchApplyPlan:
    attempts: list[str] = []
    last_error = ""

    raw_paths = collect_patch_raw_paths(patch_path)
    target_specs = _collect_patch_target_specs(patch_path, reverse=reverse)

    roots = _candidate_patch_roots(profile_root)
    levels = _candidate_strip_levels(preferred_strip_level, raw_paths)

    ranked: list[tuple[int, int, int, int, Path, int, str | None]] = []
    for root_index, root in enumerate(roots):
        directories = _candidate_patch_directories(root, profile_root)
        for dir_index, patch_directory in enumerate(directories):
            for level_index, strip_level in enumerate(levels):
                if not _strip_level_possible(raw_paths, strip_level):
                    continue
                try:
                    resolve_patch_target_mapping(
                        root=root,
                        patch_path=patch_path,
                        strip_level=strip_level,
                        reverse=reverse,
                        patch_directory=patch_directory,
                        reject_existing_creates=True,
                        containment_root=profile_root,
                    )
                except Exception as exc:
                    directory_text = f" --directory={patch_directory}" if patch_directory else ""
                    attempts.append(f"INVALID cwd={root}{directory_text} -p{strip_level}: {exc}")
                    continue
                score = _score_patch_candidate(
                    root=root,
                    strip_level=strip_level,
                    patch_directory=patch_directory,
                    target_specs=target_specs,
                    all_raw_paths=raw_paths,
                    preferred_strip_level=preferred_strip_level,
                )
                # Higher score first. root/dir/level indexes preserve stable fallback order.
                ranked.append((-score, root_index, dir_index, level_index, root, strip_level, patch_directory))

    if not ranked:
        detail = "\n".join(attempts[-12:])
        raise RuntimeError(
            "No safe cwd/-p candidate survived patch mapping preflight."
            + ("\nAttempts:\n" + detail if detail else "")
        )

    ranked.sort()

    best_failed_score = -1
    best_failed_root: Path | None = None
    best_failed_strip_level: int | None = None
    best_failed_patch_directory: str | None = None
    best_failed_output = ""

    for neg_score, _root_index, _dir_index, _level_index, root, strip_level, patch_directory in ranked:
        score = -neg_score
        ok, output = run_git_apply_patch(
            root=root,
            patch_path=patch_path,
            strip_level=strip_level,
            reverse=reverse,
            check_only=True,
            patch_directory=patch_directory,
        )
        marker = "OK" if ok else "FAIL"
        directory_text = f" --directory={patch_directory}" if patch_directory else ""
        attempts.append(f"{marker} cwd={root}{directory_text} -p{strip_level} score={score}: {_short_first_error(output)}")
        if ok:
            return PatchApplyPlan(
                root=root,
                strip_level=strip_level,
                patch_directory=patch_directory,
                check_output=output,
                attempts=tuple(attempts),
            )
        last_error = output
        if score > best_failed_score:
            best_failed_score = score
            best_failed_root = root
            best_failed_strip_level = strip_level
            best_failed_patch_directory = patch_directory
            best_failed_output = output

    detail = "\n".join(attempts[-12:])
    if best_failed_score > 0 and best_failed_root is not None and best_failed_strip_level is not None:
        raise RuntimeError(
            "Patch path resolved, but git apply --check failed. "
            f"Best candidate: cwd={best_failed_root}"
            f"{(' --directory=' + best_failed_patch_directory) if best_failed_patch_directory else ''} "
            f"-p{best_failed_strip_level} score={best_failed_score}. "
            "This usually means the patch is stale, already partly applied, or the target files differ from the patch base. "
            f"Last error: {_short_first_error(best_failed_output or last_error, 500)}"
            + ("\nAttempts:\n" + detail if detail else "")
        )

    raise RuntimeError(
        "No valid cwd/-p combination found. Last error: "
        f"{_short_first_error(last_error, 500)}"
        + ("\nAttempts:\n" + detail if detail else "")
    )



# ---------- DumpIt transactional patch engine ----------
DUMPIT_PATCH_STATUS_APPLICABLE_EXACT = "APPLICABLE_EXACT"
DUMPIT_PATCH_STATUS_APPLICABLE_EXACT_EOF_CONTEXT = "APPLICABLE_EXACT_EOF_CONTEXT"
DUMPIT_PATCH_STATUS_APPLICABLE_EXACT_OFFSET = "APPLICABLE_EXACT_OFFSET"
DUMPIT_PATCH_STATUS_APPLICABLE_EXACT_OFFSET_EOF_CONTEXT = "APPLICABLE_EXACT_OFFSET_EOF_CONTEXT"
DUMPIT_PATCH_STATUS_APPLICABLE_RELOCATED = "APPLICABLE_RELOCATED"
DUMPIT_PATCH_STATUS_APPLICABLE_RELOCATED_EOF_CONTEXT = "APPLICABLE_RELOCATED_EOF_CONTEXT"
DUMPIT_PATCH_STATUS_APPLICABLE_CONTEXT_FUZZY = "APPLICABLE_CONTEXT_FUZZY"
DUMPIT_PATCH_STATUS_APPLICABLE_FUZZY_POSITIONAL = "APPLICABLE_FUZZY_POSITIONAL"
DUMPIT_PATCH_STATUS_ALREADY_APPLIED = "ALREADY_APPLIED"
DUMPIT_PATCH_STATUS_FAILED_NOT_FOUND = "FAILED_NOT_FOUND"
DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS = "FAILED_AMBIGUOUS"
DUMPIT_PATCH_STATUS_FAILED_FILE_MISSING = "FAILED_FILE_MISSING"
DUMPIT_PATCH_FAILED_STATUSES = {
    DUMPIT_PATCH_STATUS_FAILED_NOT_FOUND,
    DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS,
    DUMPIT_PATCH_STATUS_FAILED_FILE_MISSING,
}
DUMPIT_PATCH_HUNK_RE = re.compile(
    r"^@@\s+-(?P<old_start>\d+)(?:,(?P<old_count>\d+))?\s+\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))?\s+@@(?P<section>.*)$"
)


@dataclass(slots=True, frozen=True)
class UnifiedPatchHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    section: str
    lines: tuple[str, ...]


@dataclass(slots=True, frozen=True)
class UnifiedPatchFile:
    old_path: str
    new_path: str
    hunks: tuple[UnifiedPatchHunk, ...]


@dataclass(slots=True, frozen=True)
class DumpItPatchHunkResult:
    file_path: str
    hunk_index: int
    status: str
    line_no: int | None = None
    detail: str = ""

    @property
    def failed(self) -> bool:
        return self.status in DUMPIT_PATCH_FAILED_STATUSES


@dataclass(slots=True)
class DumpItPatchFileResult:
    rel_path: str
    target_path: Path
    existed: bool
    encoding: str
    newline: str
    final_newline: bool
    before_text: str
    after_text: str | None
    hunk_results: tuple[DumpItPatchHunkResult, ...]
    action: str = "modify"

    @property
    def failed(self) -> bool:
        return any(item.failed for item in self.hunk_results)

    @property
    def changed(self) -> bool:
        if self.failed:
            return False
        if self.action == "delete":
            return bool(self.existed)
        return (self.after_text or "") != self.before_text


@dataclass(slots=True)
class DumpItPatchPlan:
    root: Path
    patch_path: Path
    strip_level: int
    reverse: bool
    patch_directory: str | None
    files: tuple[DumpItPatchFileResult, ...]
    parse_errors: tuple[str, ...] = ()

    @property
    def total_hunks(self) -> int:
        return sum(len(item.hunk_results) for item in self.files)

    @property
    def failed_hunks(self) -> int:
        return sum(1 for item in self.files for hunk in item.hunk_results if hunk.failed)

    @property
    def failed(self) -> bool:
        return bool(self.parse_errors or self.failed_hunks)

    @property
    def changed_files(self) -> int:
        return sum(1 for item in self.files if item.changed)

    def status_summary(self) -> str:
        return (
            f"files={len(self.files)}, hunks={self.total_hunks}, "
            f"changed_files={self.changed_files}, failed_hunks={self.failed_hunks}"
        )


@dataclass(slots=True, frozen=True)
class DumpItPatchApplyPlan:
    root: Path
    strip_level: int
    patch_directory: str | None
    plan: DumpItPatchPlan
    attempts: tuple[str, ...]


@dataclass(slots=True)
class _DumpItPatchTextDocument:
    lines: list[str]
    newline: str
    encoding: str
    final_newline: bool
    before_text: str


def parse_unified_patch(patch_path: Path) -> tuple[UnifiedPatchFile, ...]:
    """Parse a normal unified diff into file/hunk records.

    The parser intentionally supports text hunks only. Binary patch payloads are
    rejected by the DumpIt engine and remain Git engine territory.
    """
    text = read_text_safely(patch_path)
    raw_lines = text.splitlines()
    files: list[UnifiedPatchFile] = []
    current_old_path: str | None = None
    current_new_path: str | None = None
    current_hunks: list[UnifiedPatchHunk] = []
    i = 0

    def flush_file() -> None:
        nonlocal current_old_path, current_new_path, current_hunks
        if current_old_path is not None and current_new_path is not None:
            files.append(
                UnifiedPatchFile(
                    old_path=current_old_path,
                    new_path=current_new_path,
                    hunks=tuple(current_hunks),
                )
            )
        current_old_path = None
        current_new_path = None
        current_hunks = []

    while i < len(raw_lines):
        line = raw_lines[i]
        if line.startswith("GIT binary patch") or line.startswith("Binary files "):
            raise ValueError("DumpIt apply supports text unified diff hunks only; use Git apply for binary patches.")

        if line.startswith("--- "):
            if i + 1 < len(raw_lines) and raw_lines[i + 1].startswith("+++ "):
                flush_file()
                current_old_path = _normalize_patch_raw_path(line[4:].strip())
                current_new_path = _normalize_patch_raw_path(raw_lines[i + 1][4:].strip())
                i += 2
                continue

        if current_old_path is not None and current_new_path is not None and line.startswith("@@ "):
            match = DUMPIT_PATCH_HUNK_RE.match(line)
            if not match:
                raise ValueError(f"Unsupported hunk header: {line}")

            old_count = int(match.group("old_count") or 1)
            new_count = int(match.group("new_count") or 1)
            old_seen = 0
            new_seen = 0
            i += 1
            hunk_lines: list[str] = []

            # Parse by the line counts declared in the @@ header rather than by
            # delimiter heuristics. Git accepts a physically empty line inside a
            # hunk as an empty context line (despite the canonical unified-diff
            # spelling being a single " " prefix). Supporting that representation
            # is required for compatibility with patches Git can apply.
            while i < len(raw_lines):
                hunk_line = raw_lines[i]

                # The no-newline marker belongs to the preceding hunk line but
                # consumes neither the old nor the new side count. It may appear
                # after the declared counts have just been satisfied.
                if hunk_line.startswith("\\ No newline at end of file"):
                    hunk_lines.append(hunk_line)
                    i += 1
                    continue

                if old_seen == old_count and new_seen == new_count:
                    break

                if not hunk_line:
                    # Git-compatible leniency: an unprefixed physical blank can
                    # only be inferred safely as context when both sides still
                    # require a line. Never guess an empty addition/removal.
                    if old_seen < old_count and new_seen < new_count:
                        hunk_lines.append(" ")
                        old_seen += 1
                        new_seen += 1
                        i += 1
                        continue
                    raise ValueError(
                        "Malformed unified diff hunk: physical blank line cannot "
                        "satisfy only one side of the declared line counts "
                        f"(old={old_seen}/{old_count}, new={new_seen}/{new_count})"
                    )

                prefix = hunk_line[0]
                if prefix not in {" ", "-", "+"}:
                    raise ValueError(
                        "Malformed unified diff hunk: encountered a non-hunk line "
                        "before the declared line counts were satisfied "
                        f"(old={old_seen}/{old_count}, new={new_seen}/{new_count}): {hunk_line}"
                    )

                old_inc = 1 if prefix in {" ", "-"} else 0
                new_inc = 1 if prefix in {" ", "+"} else 0
                if old_seen + old_inc > old_count or new_seen + new_inc > new_count:
                    raise ValueError(
                        "Malformed unified diff hunk: hunk content exceeds declared "
                        "line counts "
                        f"(old={old_seen + old_inc}/{old_count}, new={new_seen + new_inc}/{new_count})"
                    )

                hunk_lines.append(hunk_line)
                old_seen += old_inc
                new_seen += new_inc
                i += 1

            if old_seen != old_count or new_seen != new_count:
                raise ValueError(
                    "Malformed unified diff hunk: declared line counts were not "
                    "satisfied "
                    f"(old={old_seen}/{old_count}, new={new_seen}/{new_count})"
                )

            current_hunks.append(
                UnifiedPatchHunk(
                    old_start=int(match.group("old_start") or 0),
                    old_count=old_count,
                    new_start=int(match.group("new_start") or 0),
                    new_count=new_count,
                    section=(match.group("section") or "").strip(),
                    lines=tuple(hunk_lines),
                )
            )
            continue

        i += 1

    flush_file()
    if not files:
        raise ValueError("No text file hunks were found in this patch.")
    return tuple(files)


def _hunk_old_lines(hunk: UnifiedPatchHunk) -> list[str]:
    return [line[1:] for line in hunk.lines if line and line[0] in {" ", "-"}]


def _hunk_new_lines(hunk: UnifiedPatchHunk) -> list[str]:
    return [line[1:] for line in hunk.lines if line and line[0] in {" ", "+"}]


def _effective_hunk_blocks(hunk: UnifiedPatchHunk, *, reverse: bool) -> tuple[int, list[str], list[str]]:
    if reverse:
        return int(hunk.new_start), _hunk_new_lines(hunk), _hunk_old_lines(hunk)
    return int(hunk.old_start), _hunk_old_lines(hunk), _hunk_new_lines(hunk)


def _effective_hunk_lines(hunk: UnifiedPatchHunk, *, reverse: bool) -> tuple[str, ...]:
    if not reverse:
        return tuple(hunk.lines)
    out: list[str] = []
    for line in hunk.lines:
        if line.startswith("+"):
            out.append("-" + line[1:])
        elif line.startswith("-"):
            out.append("+" + line[1:])
        else:
            out.append(line)
    return tuple(out)


def _effective_patch_paths(patch_file: UnifiedPatchFile, *, reverse: bool) -> tuple[str, str, str, bool, bool]:
    effective_old = patch_file.new_path if reverse else patch_file.old_path
    effective_new = patch_file.old_path if reverse else patch_file.new_path
    target_raw = effective_new if _normalize_patch_raw_path(effective_new) != "/dev/null" else effective_old
    is_create = _normalize_patch_raw_path(effective_old) == "/dev/null"
    is_delete = _normalize_patch_raw_path(effective_new) == "/dev/null"
    return effective_old, effective_new, target_raw, bool(is_create), bool(is_delete)


def _read_dumpit_patch_text_document(path: Path, *, default_newline: str | None = None) -> _DumpItPatchTextDocument:
    raw = path.read_bytes()
    encoding = "utf-8"
    text = ""
    candidates = ("utf-8-sig", "utf-8", "cp1252") if raw.startswith(b"\xef\xbb\xbf") else ("utf-8", "cp1252")
    for candidate in candidates:
        try:
            text = raw.decode(candidate)
            encoding = candidate
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("utf-8", errors="replace")
        encoding = "utf-8"

    crlf_count = raw.count(b"\r\n")
    lf_count = raw.count(b"\n")
    newline = "\r\n" if crlf_count and crlf_count >= max(1, lf_count - crlf_count) else (default_newline or "\n")
    final_newline = text.endswith(("\n", "\r"))
    return _DumpItPatchTextDocument(
        lines=text.splitlines(),
        newline=newline,
        encoding=encoding,
        final_newline=final_newline,
        before_text=text,
    )


def _new_dumpit_patch_text_document(*, default_newline: str | None = None) -> _DumpItPatchTextDocument:
    return _DumpItPatchTextDocument(
        lines=[],
        newline=default_newline or os.linesep or "\n",
        encoding="utf-8",
        final_newline=True,
        before_text="",
    )


def _render_dumpit_patch_lines(lines: list[str], *, newline: str, final_newline: bool) -> str:
    if not lines:
        return newline if final_newline else ""
    text = newline.join(lines)
    if final_newline:
        text += newline
    return text


def _normalize_dumpit_match_line(line: str) -> str:
    """Normalize only whitespace that is irrelevant to hunk identity.

    Newline differences are already removed by ``splitlines()`` while loading
    the target and the patch. Matching additionally ignores trailing spaces
    and tabs without weakening leading indentation or internal whitespace.
    """
    return str(line).rstrip(" \t")


def _normalized_dumpit_match_block(block: list[str]) -> list[str]:
    return [_normalize_dumpit_match_line(line) for line in block]


def _find_exact_block(lines: list[str], block: list[str]) -> list[int]:
    if not block:
        return []
    size = len(block)
    if size > len(lines):
        return []
    normalized_block = _normalized_dumpit_match_block(block)
    out: list[int] = []
    for idx in range(0, len(lines) - size + 1):
        candidate = lines[idx:idx + size]
        if candidate == block or _normalized_dumpit_match_block(candidate) == normalized_block:
            out.append(idx)
    return out


def _match_block_at_line(lines: list[str], start_line: int, block: list[str]) -> int | None:
    idx = max(0, int(start_line or 1) - 1)
    if not block:
        if idx <= len(lines):
            return idx
        return None
    if idx + len(block) > len(lines):
        return None
    candidate = lines[idx:idx + len(block)]
    if candidate == block:
        return idx
    if _normalized_dumpit_match_block(candidate) == _normalized_dumpit_match_block(block):
        return idx
    return None


def _dumpit_patch_newline_label(newline: str) -> str:
    if newline == "\r\n":
        return "CRLF"
    if newline == "\r":
        return "CR"
    return "LF"


def _dumpit_patch_best_candidate(lines: list[str], block: list[str]) -> tuple[int | None, float]:
    if not block or not lines:
        return None, 0.0
    size = len(block)
    normalized_block = _normalized_dumpit_match_block(block)
    starts = range(0, max(1, len(lines) - size + 1))
    best_idx: int | None = None
    best_score = -1.0
    for idx in starts:
        candidate = lines[idx:idx + size]
        normalized_candidate = _normalized_dumpit_match_block(candidate)
        score = difflib.SequenceMatcher(None, normalized_block, normalized_candidate).ratio()
        if score > best_score:
            best_idx = idx
            best_score = score
    if best_idx is None:
        return None, 0.0
    return best_idx, max(0.0, best_score)


def _dumpit_patch_block_excerpt(block: list[str], *, head: bool) -> str:
    sample = block[:3] if head else block[-3:]
    return repr(sample)


def _dumpit_patch_not_found_detail(
    *,
    lines: list[str],
    start_line: int,
    old_block: list[str],
    newline: str,
    encoding: str,
) -> str:
    best_idx, similarity = _dumpit_patch_best_candidate(lines, old_block)
    candidate_text = "none" if best_idx is None else str(best_idx + 1)
    if best_idx is None:
        candidate: list[str] = []
    else:
        candidate = lines[best_idx:best_idx + len(old_block)]
    bom = "yes" if str(encoding).lower().endswith("-sig") else "no"
    mismatch = "no_candidate" if best_idx is None else "text_different"
    return (
        "neither old block nor new block was found; "
        f"expected_start={max(1, int(start_line or 1))}; "
        f"newline={_dumpit_patch_newline_label(newline)}; "
        f"encoding={encoding}; bom={bom}; "
        f"old_head={_dumpit_patch_block_excerpt(old_block, head=True)}; "
        f"old_tail={_dumpit_patch_block_excerpt(old_block, head=False)}; "
        f"best_candidate_start={candidate_text}; similarity={similarity:.3f}; "
        f"candidate_head={_dumpit_patch_block_excerpt(candidate, head=True)}; "
        f"candidate_tail={_dumpit_patch_block_excerpt(candidate, head=False)}; "
        f"mismatch={mismatch}"
    )


def _trim_single_trailing_empty_context(old_block: list[str], new_block: list[str]) -> tuple[list[str], list[str]] | None:
    """Return EOF-safe blocks when a patch carries one empty context line past EOF.

    Unified diffs may contain a trailing empty context line represented as a
    single space in the patch.  If the target file ends immediately before that
    synthetic context line, strict matching is allowed to fail even though the
    intended hunk is exact.  This helper only trims one paired empty context
    line from OLD and NEW; it does not ignore whitespace or partial context.
    """
    if not old_block or not new_block:
        return None
    if old_block[-1] != "" or new_block[-1] != "":
        return None
    return list(old_block[:-1]), list(new_block[:-1])


def _find_unique_eof_context_block(lines: list[str], block: list[str]) -> int | None:
    matches = _find_exact_block(lines, block)
    if len(matches) != 1:
        return None
    idx = matches[0]
    if idx + len(block) != len(lines):
        return None
    return idx


DUMPIT_PATCH_CONTEXT_REMOVED_MIN_SIMILARITY = 0.95
DUMPIT_PATCH_CONTEXT_BLOCK_MIN_SIMILARITY = 0.92
DUMPIT_PATCH_FUZZY_MIN_LINE_SIMILARITY = 0.90
DUMPIT_PATCH_FUZZY_MIN_BLOCK_SIMILARITY = 0.95
DUMPIT_PATCH_FUZZY_RADIUS = 80
DUMPIT_PATCH_FUZZY_MIN_BLOCK_LINES = 3


def _dumpit_patch_line_similarity(expected: str, actual: str) -> float:
    expected_norm = _normalize_dumpit_match_line(expected)
    actual_norm = _normalize_dumpit_match_line(actual)
    if expected_norm == actual_norm:
        return 1.0
    return difflib.SequenceMatcher(None, expected_norm, actual_norm).ratio()


def _dumpit_patch_is_minor_line_drift(
    expected: str,
    actual: str,
    *,
    min_similarity: float,
) -> bool:
    """Allow typo-scale drift, not alternate wording with similar long context.

    Character similarity alone is unsafe on long prose because inserting an
    entire semantic clause can still yield a very high ratio. The fallback is
    therefore limited to at most four changed characters across at most two
    edit regions after trailing-whitespace normalization.
    """
    expected_norm = _normalize_dumpit_match_line(expected)
    actual_norm = _normalize_dumpit_match_line(actual)
    if expected_norm == actual_norm:
        return True
    matcher = difflib.SequenceMatcher(None, expected_norm, actual_norm)
    if matcher.ratio() < min_similarity:
        return False
    changed_regions = 0
    changed_chars = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        changed_regions += 1
        changed_chars += (i2 - i1) + (j2 - j1)
    return changed_regions <= 2 and changed_chars <= 4


def _dumpit_patch_old_line_roles(hunk_lines: tuple[str, ...]) -> list[str]:
    roles: list[str] = []
    for line in hunk_lines:
        if not line or line.startswith("\\ No newline at end of file"):
            continue
        if line[0] == " ":
            roles.append("context")
        elif line[0] == "-":
            roles.append("removed")
    return roles


def _dumpit_patch_apply_hunk_to_candidate(
    candidate: list[str],
    hunk_lines: tuple[str, ...],
) -> list[str] | None:
    """Apply one effective hunk while preserving matched target context lines.

    Fuzzy matching is allowed to identify a candidate, but context text from the
    patch must not overwrite harmless target-side drift. Removed lines are
    consumed, added lines come from the patch, and unchanged context is copied
    from the actual target candidate.
    """
    out: list[str] = []
    old_idx = 0
    for line in hunk_lines:
        if not line or line.startswith("\\ No newline at end of file"):
            continue
        prefix = line[0]
        if prefix == " ":
            if old_idx >= len(candidate):
                return None
            out.append(candidate[old_idx])
            old_idx += 1
        elif prefix == "-":
            if old_idx >= len(candidate):
                return None
            old_idx += 1
        elif prefix == "+":
            out.append(line[1:])
    if old_idx != len(candidate):
        return None
    return out


def _dumpit_patch_context_fuzzy_candidates(
    lines: list[str],
    old_block: list[str],
    hunk_lines: tuple[str, ...],
) -> list[tuple[int, float]]:
    """Find candidates anchored by exact unchanged context and mild removed-line drift.

    This intentionally does not support insertion-only hunks: if no removed
    lines exist, content between context anchors may represent a real conflict
    and must not be overwritten or duplicated automatically.
    """
    size = len(old_block)
    roles = _dumpit_patch_old_line_roles(hunk_lines)
    if size < 2 or len(roles) != size:
        return []
    context_offsets = [idx for idx, role in enumerate(roles) if role == "context"]
    removed_offsets = [idx for idx, role in enumerate(roles) if role == "removed"]
    if not context_offsets or not removed_offsets or size > len(lines):
        return []

    normalized_old = _normalized_dumpit_match_block(old_block)
    out: list[tuple[int, float]] = []
    for idx in range(0, len(lines) - size + 1):
        candidate = lines[idx:idx + size]
        normalized_candidate = _normalized_dumpit_match_block(candidate)
        if any(normalized_candidate[offset] != normalized_old[offset] for offset in context_offsets):
            continue
        removed_scores = [
            _dumpit_patch_line_similarity(old_block[offset], candidate[offset])
            for offset in removed_offsets
        ]
        if not removed_scores or min(removed_scores) < DUMPIT_PATCH_CONTEXT_REMOVED_MIN_SIMILARITY:
            continue
        if any(
            not _dumpit_patch_is_minor_line_drift(
                old_block[offset],
                candidate[offset],
                min_similarity=DUMPIT_PATCH_CONTEXT_REMOVED_MIN_SIMILARITY,
            )
            for offset in removed_offsets
        ):
            continue
        all_scores = [
            _dumpit_patch_line_similarity(expected, actual)
            for expected, actual in zip(old_block, candidate)
        ]
        score = sum(all_scores) / len(all_scores)
        if score < DUMPIT_PATCH_CONTEXT_BLOCK_MIN_SIMILARITY:
            continue
        if all(value == 1.0 for value in all_scores):
            continue
        out.append((idx, score))
    return out


def _dumpit_patch_positional_fuzzy_candidates(
    lines: list[str],
    old_block: list[str],
    *,
    start_line: int,
) -> list[tuple[int, float]]:
    """Find high-confidence fixed-size candidates near the hunk coordinate.

    Positional fuzzy matching is deliberately narrow: blocks must contain at
    least three old-side lines, at least half of them must still match exactly,
    every line must remain highly similar, and the candidate must live within a
    bounded window around the original hunk coordinate.
    """
    size = len(old_block)
    if size < DUMPIT_PATCH_FUZZY_MIN_BLOCK_LINES or size > len(lines):
        return []
    expected_idx = max(0, int(start_line or 1) - 1)
    first = max(0, expected_idx - DUMPIT_PATCH_FUZZY_RADIUS)
    last = min(len(lines) - size, expected_idx + DUMPIT_PATCH_FUZZY_RADIUS)
    if last < first:
        return []

    required_exact = (size + 1) // 2
    normalized_old = _normalized_dumpit_match_block(old_block)
    out: list[tuple[int, float]] = []
    for idx in range(first, last + 1):
        candidate = lines[idx:idx + size]
        normalized_candidate = _normalized_dumpit_match_block(candidate)
        exact_count = sum(
            1 for expected, actual in zip(normalized_old, normalized_candidate) if expected == actual
        )
        if exact_count < required_exact:
            continue
        scores = [
            _dumpit_patch_line_similarity(expected, actual)
            for expected, actual in zip(old_block, candidate)
        ]
        if min(scores) < DUMPIT_PATCH_FUZZY_MIN_LINE_SIMILARITY:
            continue
        if any(
            normalized_old[offset] != normalized_candidate[offset]
            and not _dumpit_patch_is_minor_line_drift(
                old_block[offset],
                candidate[offset],
                min_similarity=DUMPIT_PATCH_FUZZY_MIN_LINE_SIMILARITY,
            )
            for offset in range(size)
        ):
            continue
        score = sum(scores) / len(scores)
        if score < DUMPIT_PATCH_FUZZY_MIN_BLOCK_SIMILARITY:
            continue
        if all(value == 1.0 for value in scores):
            continue
        out.append((idx, score))
    return out


def _resolve_dumpit_safe_fuzzy_fallback(
    *,
    rel_path: str,
    hunk_index: int,
    lines: list[str],
    start_line: int,
    old_block: list[str],
    hunk_lines: tuple[str, ...],
) -> tuple[DumpItPatchHunkResult, list[str]] | None:
    context_candidates = _dumpit_patch_context_fuzzy_candidates(lines, old_block, hunk_lines)
    if len(context_candidates) > 1:
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS,
                detail=f"safe context fallback matched {len(context_candidates)} candidates",
            ),
            lines,
        )
    if len(context_candidates) == 1:
        idx, score = context_candidates[0]
        replacement = _dumpit_patch_apply_hunk_to_candidate(
            lines[idx:idx + len(old_block)],
            hunk_lines,
        )
        if replacement is not None:
            updated = list(lines)
            updated[idx:idx + len(old_block)] = replacement
            return (
                DumpItPatchHunkResult(
                    file_path=rel_path,
                    hunk_index=hunk_index,
                    status=DUMPIT_PATCH_STATUS_APPLICABLE_CONTEXT_FUZZY,
                    line_no=idx + 1,
                    detail=(
                        "unique context-anchored fallback; "
                        f"similarity={score:.3f}; removed_line_min={DUMPIT_PATCH_CONTEXT_REMOVED_MIN_SIMILARITY:.2f}"
                    ),
                ),
                updated,
            )

    positional_candidates = _dumpit_patch_positional_fuzzy_candidates(
        lines,
        old_block,
        start_line=start_line,
    )
    if len(positional_candidates) > 1:
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS,
                detail=(
                    f"safe positional fuzzy fallback matched {len(positional_candidates)} candidates "
                    f"within +/-{DUMPIT_PATCH_FUZZY_RADIUS} lines"
                ),
            ),
            lines,
        )
    if len(positional_candidates) == 1:
        idx, score = positional_candidates[0]
        replacement = _dumpit_patch_apply_hunk_to_candidate(
            lines[idx:idx + len(old_block)],
            hunk_lines,
        )
        if replacement is not None:
            updated = list(lines)
            updated[idx:idx + len(old_block)] = replacement
            return (
                DumpItPatchHunkResult(
                    file_path=rel_path,
                    hunk_index=hunk_index,
                    status=DUMPIT_PATCH_STATUS_APPLICABLE_FUZZY_POSITIONAL,
                    line_no=idx + 1,
                    detail=(
                        "unique bounded positional fuzzy fallback; "
                        f"similarity={score:.3f}; radius={DUMPIT_PATCH_FUZZY_RADIUS}"
                    ),
                ),
                updated,
            )
    return None


def _already_applied_by_contained_old_block(
    *,
    rel_path: str,
    hunk_index: int,
    lines: list[str],
    old_block: list[str],
    new_block: list[str],
) -> DumpItPatchHunkResult | None:
    """Detect idempotent insertion hunks where NEW contains OLD as context.

    A normal insertion hunk often has OLD as the unchanged suffix/prefix of NEW.
    After the patch has already been applied, the OLD block is still present
    inside the NEW block.  If the engine searches OLD before NEW, it can keep
    inserting the same new block forever.

    This is still strict textual matching: the NEW block must exist exactly once
    and the matched OLD block must be wholly contained in that NEW match.
    """
    if not old_block or not new_block:
        return None
    if len(new_block) <= len(old_block):
        return None
    new_matches = _find_exact_block(lines, new_block)
    if len(new_matches) != 1:
        return None
    new_idx = int(new_matches[0])
    new_end = new_idx + len(new_block)
    old_matches = _find_exact_block(lines, old_block)
    for old_idx in old_matches:
        old_end = int(old_idx) + len(old_block)
        if new_idx <= int(old_idx) and old_end <= new_end:
            return DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_ALREADY_APPLIED,
                line_no=new_idx + 1,
                detail="new block already present once and contains the old context block",
            )
    return None


def _resolve_dumpit_hunk(
    *,
    rel_path: str,
    hunk_index: int,
    lines: list[str],
    start_line: int,
    old_block: list[str],
    new_block: list[str],
    hunk_lines: tuple[str, ...] = (),
    allow_empty_exact: bool = True,
    allow_fuzzy_fallback: bool = True,
    adjusted_from_line: int | None = None,
    target_newline: str = "\n",
    target_encoding: str = "utf-8",
) -> tuple[DumpItPatchHunkResult, list[str]]:
    contained_already_applied = _already_applied_by_contained_old_block(
        rel_path=rel_path,
        hunk_index=hunk_index,
        lines=lines,
        old_block=old_block,
        new_block=new_block,
    )
    if contained_already_applied is not None:
        return contained_already_applied, lines

    exact_idx = _match_block_at_line(lines, start_line, old_block)
    if exact_idx is not None and (old_block or allow_empty_exact):
        updated = list(lines)
        updated[exact_idx:exact_idx + len(old_block)] = new_block
        adjusted = adjusted_from_line is not None and int(adjusted_from_line) != int(start_line)
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_APPLICABLE_EXACT_OFFSET if adjusted else DUMPIT_PATCH_STATUS_APPLICABLE_EXACT,
                line_no=exact_idx + 1,
                detail=(
                    f"old block matched at adjusted patch line {start_line} from original {adjusted_from_line}"
                    if adjusted
                    else "old block matched at patch line"
                ),
            ),
            updated,
        )

    old_matches = _find_exact_block(lines, old_block)
    if len(old_matches) == 1:
        idx = old_matches[0]
        updated = list(lines)
        updated[idx:idx + len(old_block)] = new_block
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_APPLICABLE_RELOCATED,
                line_no=idx + 1,
                detail="old block found once away from patch line",
            ),
            updated,
        )
    if len(old_matches) > 1:
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS,
                detail=f"old block matched {len(old_matches)} times",
            ),
            lines,
        )

    new_matches = _find_exact_block(lines, new_block)
    if len(new_matches) == 1:
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_ALREADY_APPLIED,
                line_no=new_matches[0] + 1,
                detail="new block already present once",
            ),
            lines,
        )
    if len(new_matches) > 1:
        return (
            DumpItPatchHunkResult(
                file_path=rel_path,
                hunk_index=hunk_index,
                status=DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS,
                detail=f"new block matched {len(new_matches)} times",
            ),
            lines,
        )

    eof_blocks = _trim_single_trailing_empty_context(old_block, new_block)
    if eof_blocks is not None:
        eof_old_block, eof_new_block = eof_blocks
        eof_contained_already_applied = _already_applied_by_contained_old_block(
            rel_path=rel_path,
            hunk_index=hunk_index,
            lines=lines,
            old_block=eof_old_block,
            new_block=eof_new_block,
        )
        if eof_contained_already_applied is not None:
            return eof_contained_already_applied, lines

        eof_exact_idx = _match_block_at_line(lines, start_line, eof_old_block)
        if eof_exact_idx is not None and eof_exact_idx + len(eof_old_block) == len(lines):
            updated = list(lines)
            updated[eof_exact_idx:eof_exact_idx + len(eof_old_block)] = eof_new_block
            adjusted = adjusted_from_line is not None and int(adjusted_from_line) != int(start_line)
            return (
                DumpItPatchHunkResult(
                    file_path=rel_path,
                    hunk_index=hunk_index,
                    status=(
                        DUMPIT_PATCH_STATUS_APPLICABLE_EXACT_OFFSET_EOF_CONTEXT
                        if adjusted
                        else DUMPIT_PATCH_STATUS_APPLICABLE_EXACT_EOF_CONTEXT
                    ),
                    line_no=eof_exact_idx + 1,
                    detail=(
                        f"old block matched at adjusted EOF patch line {start_line} from original {adjusted_from_line} after trimming one trailing empty context line"
                        if adjusted
                        else "old block matched at EOF after trimming one trailing empty context line"
                    ),
                ),
                updated,
            )

        eof_old_idx = _find_unique_eof_context_block(lines, eof_old_block)
        if eof_old_idx is not None:
            updated = list(lines)
            updated[eof_old_idx:eof_old_idx + len(eof_old_block)] = eof_new_block
            return (
                DumpItPatchHunkResult(
                    file_path=rel_path,
                    hunk_index=hunk_index,
                    status=DUMPIT_PATCH_STATUS_APPLICABLE_RELOCATED_EOF_CONTEXT,
                    line_no=eof_old_idx + 1,
                    detail="old block found once at EOF after trimming one trailing empty context line",
                ),
                updated,
            )

        eof_new_idx = _find_unique_eof_context_block(lines, eof_new_block)
        if eof_new_idx is not None:
            return (
                DumpItPatchHunkResult(
                    file_path=rel_path,
                    hunk_index=hunk_index,
                    status=DUMPIT_PATCH_STATUS_ALREADY_APPLIED,
                    line_no=eof_new_idx + 1,
                    detail="new block already present at EOF after trimming one trailing empty context line",
                ),
                lines,
            )

    if allow_fuzzy_fallback and hunk_lines and old_block:
        fuzzy_result = _resolve_dumpit_safe_fuzzy_fallback(
            rel_path=rel_path,
            hunk_index=hunk_index,
            lines=lines,
            start_line=start_line,
            old_block=old_block,
            hunk_lines=hunk_lines,
        )
        if fuzzy_result is not None:
            return fuzzy_result

    return (
        DumpItPatchHunkResult(
            file_path=rel_path,
            hunk_index=hunk_index,
            status=DUMPIT_PATCH_STATUS_FAILED_NOT_FOUND,
            detail=_dumpit_patch_not_found_detail(
                lines=lines,
                start_line=start_line,
                old_block=old_block,
                newline=target_newline,
                encoding=target_encoding,
            ),
        ),
        lines,
    )


def build_dumpit_patch_plan(
    *,
    root: Path,
    patch_path: Path,
    strip_level: int,
    reverse: bool,
    patch_directory: str | None = None,
) -> DumpItPatchPlan:
    resolve_patch_target_mapping(
        root=root,
        patch_path=patch_path,
        strip_level=strip_level,
        reverse=reverse,
        patch_directory=patch_directory,
    )
    patch_files = parse_unified_patch(patch_path)
    results: list[DumpItPatchFileResult] = []
    parse_errors: list[str] = []
    patch_directory = _normalize_patch_directory(patch_directory)

    for patch_file in patch_files:
        _effective_old, _effective_new, target_raw, is_create, is_delete = _effective_patch_paths(patch_file, reverse=reverse)
        rel = _strip_patch_path(target_raw, strip_level)
        if rel:
            rel = _prepend_patch_directory(rel, patch_directory)
        if not rel:
            parse_errors.append(f"Invalid patch target path: {target_raw}")
            continue

        target_path = _patch_rel_path(root, rel)
        existed = False
        doc: _DumpItPatchTextDocument
        file_hunk_results: list[DumpItPatchHunkResult] = []

        try:
            existed = target_path.exists() and target_path.is_file()
        except OSError:
            existed = False

        if existed:
            if is_probably_binary(target_path):
                file_hunk_results.append(
                    DumpItPatchHunkResult(
                        file_path=rel,
                        hunk_index=0,
                        status=DUMPIT_PATCH_STATUS_FAILED_NOT_FOUND,
                        detail="target file is binary; use Git apply",
                    )
                )
                results.append(
                    DumpItPatchFileResult(
                        rel_path=rel,
                        target_path=target_path,
                        existed=True,
                        encoding="utf-8",
                        newline="\n",
                        final_newline=True,
                        before_text="",
                        after_text="",
                        hunk_results=tuple(file_hunk_results),
                        action="modify",
                    )
                )
                continue
            doc = _read_dumpit_patch_text_document(target_path)
        elif is_create:
            doc = _new_dumpit_patch_text_document()
        elif is_delete:
            for hunk_index, _hunk in enumerate(patch_file.hunks, start=1):
                file_hunk_results.append(
                    DumpItPatchHunkResult(
                        file_path=rel,
                        hunk_index=hunk_index,
                        status=DUMPIT_PATCH_STATUS_ALREADY_APPLIED,
                        detail="target file is already absent",
                    )
                )
            results.append(
                DumpItPatchFileResult(
                    rel_path=rel,
                    target_path=target_path,
                    existed=False,
                    encoding="utf-8",
                    newline="\n",
                    final_newline=True,
                    before_text="",
                    after_text=None,
                    hunk_results=tuple(file_hunk_results),
                    action="delete",
                )
            )
            continue
        else:
            for hunk_index, _hunk in enumerate(patch_file.hunks, start=1):
                file_hunk_results.append(
                    DumpItPatchHunkResult(
                        file_path=rel,
                        hunk_index=hunk_index,
                        status=DUMPIT_PATCH_STATUS_FAILED_FILE_MISSING,
                        detail="target file is missing",
                    )
                )
            results.append(
                DumpItPatchFileResult(
                    rel_path=rel,
                    target_path=target_path,
                    existed=False,
                    encoding="utf-8",
                    newline="\n",
                    final_newline=True,
                    before_text="",
                    after_text="",
                    hunk_results=tuple(file_hunk_results),
                    action="modify",
                )
            )
            continue

        current_lines = list(doc.lines)
        if is_create and existed:
            # A create-file patch must not insert into an unrelated existing file.
            # It is valid only if the resulting NEW block is already present.
            for hunk_index, hunk in enumerate(patch_file.hunks, start=1):
                _start_line, _old_block, new_block = _effective_hunk_blocks(hunk, reverse=reverse)
                new_matches = _find_exact_block(current_lines, new_block)
                if len(new_matches) == 1:
                    file_hunk_results.append(
                        DumpItPatchHunkResult(
                            file_path=rel,
                            hunk_index=hunk_index,
                            status=DUMPIT_PATCH_STATUS_ALREADY_APPLIED,
                            line_no=new_matches[0] + 1,
                            detail="create patch target already contains new block",
                        )
                    )
                elif len(new_matches) > 1:
                    file_hunk_results.append(
                        DumpItPatchHunkResult(
                            file_path=rel,
                            hunk_index=hunk_index,
                            status=DUMPIT_PATCH_STATUS_FAILED_AMBIGUOUS,
                            detail=f"new block matched {len(new_matches)} times in existing create target",
                        )
                    )
                else:
                    file_hunk_results.append(
                        DumpItPatchHunkResult(
                            file_path=rel,
                            hunk_index=hunk_index,
                            status=DUMPIT_PATCH_STATUS_FAILED_NOT_FOUND,
                            detail="create patch target exists but new block was not found",
                        )
                    )
            after_text = doc.before_text
        else:
            line_offset = 0
            for hunk_index, hunk in enumerate(patch_file.hunks, start=1):
                start_line, old_block, new_block = _effective_hunk_blocks(hunk, reverse=reverse)
                effective_hunk_lines = _effective_hunk_lines(hunk, reverse=reverse)
                adjusted_start_line = max(1, int(start_line or 1) + int(line_offset))
                result, updated_lines = _resolve_dumpit_hunk(
                    rel_path=rel,
                    hunk_index=hunk_index,
                    lines=current_lines,
                    start_line=adjusted_start_line,
                    old_block=old_block,
                    new_block=new_block,
                    hunk_lines=effective_hunk_lines,
                    allow_empty_exact=bool(is_create or not existed),
                    allow_fuzzy_fallback=bool(existed and not is_create and not is_delete),
                    adjusted_from_line=start_line if adjusted_start_line != int(start_line or 1) else None,
                    target_newline=doc.newline,
                    target_encoding=doc.encoding,
                )
                file_hunk_results.append(result)
                if not result.failed:
                    if result.status != DUMPIT_PATCH_STATUS_ALREADY_APPLIED:
                        current_lines = updated_lines
                    line_offset += len(new_block) - len(old_block)

            after_text = None if is_delete and not any(item.failed for item in file_hunk_results) else _render_dumpit_patch_lines(
                current_lines,
                newline=doc.newline,
                final_newline=doc.final_newline,
            )

        action = "delete" if is_delete else ("create" if is_create else "modify")
        results.append(
            DumpItPatchFileResult(
                rel_path=rel,
                target_path=target_path,
                existed=bool(existed),
                encoding=doc.encoding,
                newline=doc.newline,
                final_newline=doc.final_newline,
                before_text=doc.before_text,
                after_text=after_text,
                hunk_results=tuple(file_hunk_results),
                action=action,
            )
        )

    return DumpItPatchPlan(
        root=root,
        patch_path=patch_path,
        strip_level=strip_level,
        reverse=bool(reverse),
        patch_directory=patch_directory,
        files=tuple(results),
        parse_errors=tuple(parse_errors),
    )


def _dumpit_patch_plan_failure_detail(plan: DumpItPatchPlan, max_items: int = 5) -> str:
    details: list[str] = []
    details.extend(plan.parse_errors[:max_items])
    for file_result in plan.files:
        for hunk in file_result.hunk_results:
            if hunk.failed:
                line_text = f" line={hunk.line_no}" if hunk.line_no is not None else ""
                details.append(f"{file_result.rel_path} hunk {hunk.hunk_index}: {hunk.status}{line_text} {hunk.detail}".strip())
                if len(details) >= max_items:
                    break
        if len(details) >= max_items:
            break
    if not details:
        return "no failure detail"
    suffix = "" if len(details) < max_items else " ..."
    return "; ".join(details) + suffix


def detect_dumpit_apply_plan(
    *,
    profile_root: Path,
    patch_path: Path,
    preferred_strip_level: int,
    reverse: bool,
) -> DumpItPatchApplyPlan:
    attempts: list[str] = []
    raw_paths = collect_patch_raw_paths(patch_path)
    target_specs = _collect_patch_target_specs(patch_path, reverse=reverse)

    roots = _candidate_patch_roots(profile_root)
    levels = _candidate_strip_levels(preferred_strip_level, raw_paths)
    ranked: list[tuple[int, int, int, int, Path, int, str | None]] = []
    for root_index, root in enumerate(roots):
        directories = _candidate_patch_directories(root, profile_root)
        for dir_index, patch_directory in enumerate(directories):
            for level_index, strip_level in enumerate(levels):
                if not _strip_level_possible(raw_paths, strip_level):
                    continue
                try:
                    resolve_patch_target_mapping(
                        root=root,
                        patch_path=patch_path,
                        strip_level=strip_level,
                        reverse=reverse,
                        patch_directory=patch_directory,
                        reject_existing_creates=True,
                        containment_root=profile_root,
                    )
                except Exception as exc:
                    directory_text = f" --directory={patch_directory}" if patch_directory else ""
                    attempts.append(f"INVALID cwd={root}{directory_text} -p{strip_level}: {exc}")
                    continue
                score = _score_patch_candidate(
                    root=root,
                    strip_level=strip_level,
                    patch_directory=patch_directory,
                    target_specs=target_specs,
                    all_raw_paths=raw_paths,
                    preferred_strip_level=preferred_strip_level,
                )
                ranked.append((-score, root_index, dir_index, level_index, root, strip_level, patch_directory))

    if not ranked:
        detail = "\n".join(attempts[-12:])
        raise RuntimeError(
            "No safe cwd/-p candidate survived patch mapping preflight."
            + ("\nAttempts:\n" + detail if detail else "")
        )

    ranked.sort()
    best_failed_score = -1
    best_failed_plan: DumpItPatchPlan | None = None
    best_failed_root: Path | None = None
    best_failed_strip_level: int | None = None
    best_failed_patch_directory: str | None = None

    for neg_score, _root_index, _dir_index, _level_index, root, strip_level, patch_directory in ranked:
        score = -neg_score
        try:
            plan = build_dumpit_patch_plan(
                root=root,
                patch_path=patch_path,
                strip_level=strip_level,
                reverse=reverse,
                patch_directory=patch_directory,
            )
        except Exception as exc:
            directory_text = f" --directory={patch_directory}" if patch_directory else ""
            attempts.append(f"FAIL cwd={root}{directory_text} -p{strip_level} score={score}: {exc}")
            continue

        marker = "OK" if not plan.failed else "FAIL"
        directory_text = f" --directory={patch_directory}" if patch_directory else ""
        detail = plan.status_summary() if not plan.failed else _dumpit_patch_plan_failure_detail(plan)
        attempts.append(f"{marker} cwd={root}{directory_text} -p{strip_level} score={score}: {detail}")
        if not plan.failed:
            return DumpItPatchApplyPlan(
                root=root,
                strip_level=strip_level,
                patch_directory=_normalize_patch_directory(patch_directory),
                plan=plan,
                attempts=tuple(attempts),
            )
        if score > best_failed_score:
            best_failed_score = score
            best_failed_plan = plan
            best_failed_root = root
            best_failed_strip_level = strip_level
            best_failed_patch_directory = _normalize_patch_directory(patch_directory)

    detail = "\n".join(attempts[-12:])
    if best_failed_plan is not None and best_failed_root is not None and best_failed_strip_level is not None:
        raise RuntimeError(
            "DumpIt apply resolved patch paths, but one or more hunks failed. "
            f"Best candidate: cwd={best_failed_root}"
            f"{(' --directory=' + best_failed_patch_directory) if best_failed_patch_directory else ''} "
            f"-p{best_failed_strip_level} score={best_failed_score}. "
            f"Failure: {_dumpit_patch_plan_failure_detail(best_failed_plan, 8)}"
            + ("\nAttempts:\n" + detail if detail else "")
        )

    raise RuntimeError("No valid DumpIt apply cwd/-p combination found." + ("\nAttempts:\n" + detail if detail else ""))


@dataclass(slots=True, frozen=True)
class PatchOperationResolution:
    engine: str
    patch_path: Path
    patch_sha256: str
    requested_root: Path
    requested_strip_level: int
    reverse: bool
    auto_detect: bool
    root: Path
    strip_level: int
    patch_directory: str | None
    mapping: tuple[PatchTargetMapping, ...]
    attempts: tuple[str, ...]

    @property
    def differs_from_requested(self) -> bool:
        return (
            self.root.resolve() != self.requested_root.resolve()
            or self.strip_level != self.requested_strip_level
            or bool(self.patch_directory)
        )


def _patch_sha256(patch_path: Path) -> str:
    return _hash_file_for_patch_state(patch_path)


def _patch_receipt_dir() -> Path:
    return get_config_path().parent / "patch_receipts"


def _patch_receipt_path(*, requested_root: Path, patch_sha256: str, engine: str) -> Path:
    identity = f"{requested_root.resolve()}|{patch_sha256}|{engine}".encode("utf-8", errors="surrogatepass")
    key = hashlib.sha256(identity).hexdigest()
    return _patch_receipt_dir() / f"{key}.json"


def _snapshot_resolved_mapping_state(mapping: tuple[PatchTargetMapping, ...]) -> dict[str, dict[str, object]]:
    state: dict[str, dict[str, object]] = {}
    for item in mapping:
        path = item.target_path
        try:
            if path.is_file():
                stat = path.stat()
                state[item.rel_path] = {
                    "kind": "file",
                    "size": int(stat.st_size),
                    "sha256": _hash_file_for_patch_state(path),
                }
            elif path.exists():
                state[item.rel_path] = {"kind": "other", "size": 0, "sha256": ""}
            else:
                state[item.rel_path] = {"kind": "missing", "size": 0, "sha256": ""}
        except OSError as exc:
            state[item.rel_path] = {"kind": "error", "size": 0, "sha256": str(exc)}
    return state


def _snapshot_patch_resolution_state(
    *,
    root: Path,
    patch_path: Path,
    strip_level: int,
    patch_directory: str | None,
    containment_root: Path,
) -> dict[str, dict[str, object]]:
    root_resolved = root.resolve()
    containment_resolved = containment_root.resolve()
    rel_paths = _collect_patch_preview_rel_paths(patch_path, strip_level, patch_directory)
    state: dict[str, dict[str, object]] = {}
    for rel in rel_paths:
        path = _patch_rel_path(root_resolved, rel).resolve(strict=False)
        try:
            path.relative_to(root_resolved)
            path.relative_to(containment_resolved)
        except ValueError as exc:
            raise ValueError(f"patch state path escapes selected target: {rel} -> {path}") from exc
        try:
            if path.is_file():
                stat = path.stat()
                state[rel] = {
                    "kind": "file",
                    "size": int(stat.st_size),
                    "sha256": _hash_file_for_patch_state(path),
                }
            elif path.exists():
                state[rel] = {"kind": "other", "size": 0, "sha256": ""}
            else:
                state[rel] = {"kind": "missing", "size": 0, "sha256": ""}
        except OSError as exc:
            state[rel] = {"kind": "error", "size": 0, "sha256": str(exc)}
    return state


def _save_patch_apply_receipt(
    resolution: PatchOperationResolution,
    *,
    pre_state: dict[str, dict[str, object]],
    post_state: dict[str, dict[str, object]],
) -> Path:
    receipt_path = _patch_receipt_path(
        requested_root=resolution.requested_root,
        patch_sha256=resolution.patch_sha256,
        engine=resolution.engine,
    )
    ensure_parent_dir(receipt_path)
    payload = {
        "version": 1,
        "apply_id": hashlib.sha256(
            f"{datetime.now().isoformat()}|{resolution.patch_sha256}|{resolution.requested_root}".encode("utf-8")
        ).hexdigest()[:20],
        "applied_at": datetime.now().isoformat(timespec="seconds"),
        "patch_sha256": resolution.patch_sha256,
        "engine": resolution.engine,
        "requested_target": str(resolution.requested_root),
        "requested_strip": resolution.requested_strip_level,
        "resolved_cwd": str(resolution.root),
        "resolved_directory": resolution.patch_directory,
        "resolved_strip": resolution.strip_level,
        "mapping": [
            {
                "patch_path": item.raw_path,
                "action": item.action,
                "relative_target": item.rel_path,
                "absolute_target": str(item.target_path),
            }
            for item in resolution.mapping
        ],
        "pre_state": pre_state,
        "post_state": post_state,
    }
    receipt_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return receipt_path


def _load_patch_apply_receipt(*, requested_root: Path, patch_sha256: str, engine: str) -> tuple[Path, dict[str, object]]:
    receipt_path = _patch_receipt_path(
        requested_root=requested_root,
        patch_sha256=patch_sha256,
        engine=engine,
    )
    if not receipt_path.is_file():
        raise FileNotFoundError(
            "No forward Apply receipt exists for this patch/target/engine. "
            "Reverse with Auto-detect is intentionally disabled without the original resolution. "
            "Turn Auto-detect OFF only if you know the exact cwd and -p mapping."
        )
    data = json.loads(receipt_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or int(data.get("version", 0)) != 1:
        raise ValueError(f"Unsupported or invalid patch receipt: {receipt_path}")
    return receipt_path, data


def _resolution_from_receipt(
    *,
    patch_path: Path,
    requested_root: Path,
    requested_strip_level: int,
    engine: str,
) -> tuple[PatchOperationResolution, Path, dict[str, object]]:
    patch_digest = _patch_sha256(patch_path)
    receipt_path, receipt = _load_patch_apply_receipt(
        requested_root=requested_root,
        patch_sha256=patch_digest,
        engine=engine,
    )
    root = Path(str(receipt["resolved_cwd"])).resolve()
    strip_level = int(receipt["resolved_strip"])
    patch_directory_value = receipt.get("resolved_directory")
    patch_directory = _normalize_patch_directory(str(patch_directory_value)) if patch_directory_value else None
    mapping = resolve_patch_target_mapping(
        root=root,
        patch_path=patch_path,
        strip_level=strip_level,
        reverse=True,
        patch_directory=patch_directory,
        containment_root=requested_root,
    )
    expected_rel = [str(item.get("relative_target", "")) for item in receipt.get("mapping", []) if isinstance(item, dict)]
    actual_rel = [item.rel_path for item in mapping]
    if expected_rel != actual_rel:
        raise RuntimeError(
            "Patch receipt mapping no longer matches this patch. Automatic Reverse refused."
        )
    expected_post = receipt.get("post_state")
    current_state = _snapshot_patch_resolution_state(
        root=root,
        patch_path=patch_path,
        strip_level=strip_level,
        patch_directory=patch_directory,
        containment_root=requested_root,
    )
    if expected_post != current_state:
        raise RuntimeError(
            "Current filesystem does not match the recorded post-Apply state. "
            "Automatic Reverse refused to avoid reversing a drifted tree."
        )
    return (
        PatchOperationResolution(
            engine=engine,
            patch_path=patch_path,
            patch_sha256=patch_digest,
            requested_root=requested_root,
            requested_strip_level=requested_strip_level,
            reverse=True,
            auto_detect=True,
            root=root,
            strip_level=strip_level,
            patch_directory=patch_directory,
            mapping=mapping,
            attempts=(f"RECEIPT {receipt_path}: reused forward resolution",),
        ),
        receipt_path,
        receipt,
    )


def dumpit_patch_plan_to_diff(plan: DumpItPatchPlan) -> DumpDiffResult:
    before_files: dict[str, str] = {}
    after_files: dict[str, str] = {}
    for file_result in plan.files:
        if file_result.existed:
            before_files[file_result.rel_path] = file_result.before_text
        if file_result.after_text is not None:
            after_files[file_result.rel_path] = file_result.after_text
    before = DumpSnapshot(
        source=plan.root / f"__dumpit_apply_before__{plan.patch_path.name}",
        files=before_files,
    )
    after = DumpSnapshot(
        source=plan.root / f"__dumpit_apply_after__{plan.patch_path.name}",
        files=after_files,
    )
    return compare_dump_snapshots(before, after)


def _write_dumpit_patch_text(path: Path, text: str, *, encoding: str) -> None:
    # Important on Windows: the text is already rendered with the target file
    # newline convention.  Using the default text newline translation would turn
    # rendered CRLF (\r\n) into CRCRLF (\r\r\n), which appears as blank
    # lines inserted after every physical line.
    with path.open("w", encoding=encoding, newline="") as handle:
        handle.write(text)


def execute_dumpit_patch_plan(plan: DumpItPatchPlan) -> tuple[int, int]:
    if plan.failed:
        raise RuntimeError(
            "DumpIt apply is transactional: no files were written because the plan has failed hunks. "
            f"{_dumpit_patch_plan_failure_detail(plan, 8)}"
        )

    written = 0
    deleted = 0
    for file_result in plan.files:
        if not file_result.changed:
            continue
        if file_result.action == "delete" and file_result.after_text is None:
            if file_result.target_path.exists() and file_result.target_path.is_file():
                file_result.target_path.unlink()
                deleted += 1
            continue
        ensure_parent_dir(file_result.target_path)
        text = file_result.after_text or ""
        _write_dumpit_patch_text(file_result.target_path, text, encoding=file_result.encoding)
        written += 1
    return written, deleted


def enable_windows_file_drop(widget: tk.Widget, callback: Callable[[list[str]], None]) -> object | None:
    """Enable best-effort Windows Explorer file drop for a Tk widget/window.

    Tkinter has no portable native file drop. This uses WM_DROPFILES on Windows only.
    It is optional and safely returns None if unavailable.
    """
    if not platform.system().lower().startswith("win"):
        return None

    try:
        import ctypes
        from ctypes import wintypes

        widget.update_idletasks()
        hwnd = widget.winfo_id()
        if not hwnd:
            return None

        WM_DROPFILES = 0x0233
        GWL_WNDPROC = -4
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32

        if ctypes.sizeof(ctypes.c_void_p) == 8:
            SetWindowLongPtr = user32.SetWindowLongPtrW
            SetWindowLongPtr.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            SetWindowLongPtr.restype = ctypes.c_void_p
            CallWindowProc = user32.CallWindowProcW
            CallWindowProc.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            CallWindowProc.restype = LRESULT
        else:
            SetWindowLongPtr = user32.SetWindowLongW
            SetWindowLongPtr.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            SetWindowLongPtr.restype = ctypes.c_void_p
            CallWindowProc = user32.CallWindowProcW
            CallWindowProc.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            CallWindowProc.restype = LRESULT

        shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
        shell32.DragAcceptFiles.restype = None
        shell32.DragQueryFileW.argtypes = [wintypes.HANDLE, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
        shell32.DragQueryFileW.restype = wintypes.UINT
        shell32.DragFinish.argtypes = [wintypes.HANDLE]
        shell32.DragFinish.restype = None

        old_proc = ctypes.c_void_p()

        def _wndproc(hwnd_, msg, wparam, lparam):
            if msg == WM_DROPFILES:
                paths: list[str] = []
                try:
                    count = shell32.DragQueryFileW(wparam, 0xFFFFFFFF, None, 0)
                    for i in range(count):
                        length = shell32.DragQueryFileW(wparam, i, None, 0)
                        buf = ctypes.create_unicode_buffer(length + 1)
                        shell32.DragQueryFileW(wparam, i, buf, length + 1)
                        if buf.value:
                            paths.append(buf.value)
                finally:
                    shell32.DragFinish(wparam)
                if paths:
                    widget.after(0, lambda ps=paths: callback(ps))
                return 0
            return CallWindowProc(old_proc.value, hwnd_, msg, wparam, lparam)

        new_proc = WNDPROC(_wndproc)
        old = SetWindowLongPtr(hwnd, GWL_WNDPROC, ctypes.cast(new_proc, ctypes.c_void_p))
        if not old:
            return None
        old_proc.value = old
        shell32.DragAcceptFiles(hwnd, True)
        return {"hwnd": hwnd, "old_proc": old_proc, "new_proc": new_proc}
    except Exception:
        return None


def parse_csv_list(s: str) -> list[str]:
    return [x.strip() for x in s.split(",") if x.strip()]


def normalize_patterns(patterns: list[str]) -> list[str]:
    out: list[str] = []
    for p in patterns:
        p = p.strip()
        if not p:
            continue
        if p.startswith(".") and "*" not in p and "/" not in p and "\\" not in p:
            out.append(f"*{p.lower()}")
        else:
            out.append(p.lower())
    return out



def normalize_ui_path(p: str) -> str:
    """Normalize a path string for the current OS (fixes Tk forward slashes on Windows)."""
    p = (p or "").strip()
    if not p:
        return p
    return os.path.normpath(p)


def canon_path(p: Path) -> str:
    """Canonical path string for comparisons (case-insensitive on Windows)."""
    return os.path.normcase(os.path.normpath(str(p)))


def rel_posix(root: Path, file_path: Path) -> str:
    return file_path.relative_to(root).as_posix()


def should_skip_by_dir(rel_path: Path, exclude_dirs: set[str]) -> bool:
    return any(part.lower() in exclude_dirs for part in rel_path.parts)


def is_probably_binary(p: Path) -> bool:
    try:
        with p.open("rb") as f:
            chunk = f.read(8192)
        return b"\x00" in chunk
    except Exception:
        return True


def read_text_safely(p: Path) -> str:
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return p.read_text(encoding=enc)
        except UnicodeDecodeError:
            pass
    return p.read_text(encoding="utf-8", errors="replace")


def matches_any(rel_path_posix: str, name: str, patterns: list[str]) -> bool:
    rp = rel_path_posix.lower()
    nm = name.lower()
    for pat in patterns:
        if ("/" in pat) or ("\\" in pat):
            if fnmatch.fnmatch(rp, pat.replace("\\", "/")):
                return True
        else:
            if fnmatch.fnmatch(nm, pat):
                return True
    return False


def collect_files(
    root: Path,
    exclude_dirs: set[str],
    patterns: list[str],
    skip_binary: bool,
    exclude_files: Optional[Set[str]] = None,
    *,
    observer: xrt.ExportObserver | None = None,
) -> list[Path]:
    files: list[Path] = []
    exclude_files = exclude_files or set()
    observer = observer or xrt.ExportObserver()
    visited = 0
    for p in root.rglob("*"):
        visited += 1
        if visited % 256 == 0:
            observer.progress("source_discovery", visited, None, "entries", str(p))
        else:
            observer.checkpoint()
        if p.is_dir():
            continue

        # Avoid including the output file itself (can cause huge/infinite-looking exports)
        if exclude_files and canon_path(p) in exclude_files:
            continue
        rel = p.relative_to(root)
        if should_skip_by_dir(rel, exclude_dirs):
            continue

        rp = rel.as_posix()
        if not matches_any(rp, p.name, patterns):
            continue

        if skip_binary and is_probably_binary(p):
            continue

        files.append(p)

    observer.checkpoint()
    files.sort(key=lambda x: str(x).lower())
    return files


def strip_output_timestamp_from_stem(stem: str) -> str:
    cold_match = COLD_TIMESTAMP_LEVEL_RE.match(stem or "")
    if cold_match:
        return f"{cold_match.group('base')}_{cold_match.group('level').upper()}"
    match = TIMESTAMP_STEM_RE.match(stem or "")
    if match:
        return match.group("base")
    return stem


def build_default_output(root: Path, add_ts: bool = False) -> Path:
    path = root / f"{root.name}.txt"
    if add_ts:
        return add_timestamp_to_output_path(path)
    return path


def get_output_base_path(path: Path) -> Path:
    envelope = _dump_envelope_suffix(path)
    plain = _without_compression_suffix(path)
    stem = strip_output_timestamp_from_stem(plain.stem)
    return _with_envelope_suffix(plain.with_name(f"{stem}{plain.suffix}"), envelope)


def add_timestamp_to_output_path(path: Path, now: datetime | None = None) -> Path:
    base = get_output_base_path(path)
    envelope = _dump_envelope_suffix(base)
    plain = _without_compression_suffix(base)
    ts = (now or datetime.now()).strftime(TIMESTAMP_FORMAT)
    return _with_envelope_suffix(plain.with_name(f"{plain.stem}_{ts}{plain.suffix}"), envelope)


def apply_export_format_output_suffix(path: Path, export_format: str) -> Path:
    normalized = normalize_export_format(export_format, strict=True)
    if normalized == EXPORT_FORMAT_STANDARD:
        return path

    envelope = _dump_envelope_suffix(path)
    if envelope:
        return _with_envelope_suffix(
            apply_export_format_output_suffix(_without_compression_suffix(path), normalized), envelope
        )

    match = TIMESTAMP_STEM_RE.match(path.stem or "")
    if match:
        base_stem = match.group("base")
        timestamp_suffix = path.stem[len(base_stem):]
    else:
        base_stem = path.stem
        timestamp_suffix = ""

    if base_stem.lower().endswith(LLM_OUTPUT_SUFFIX.lower()):
        return path
    return path.with_name(f"{base_stem}{LLM_OUTPUT_SUFFIX}{timestamp_suffix}{path.suffix}")


def resolve_export_output_path(
    root: Path,
    raw_output_file: str,
    add_timestamp: bool,
    export_format: str = DEFAULT_EXPORT_FORMAT,
    compression: str = DEFAULT_EXPORT_COMPRESSION,
    cold_keep_extension: bool = False,
) -> Path:
    raw_output_file = normalize_ui_path(raw_output_file or "")
    base_path = Path(raw_output_file).resolve() if raw_output_file else build_default_output(root, False)
    previous_cold_output = _dump_envelope_suffix(base_path) == ".cold"
    base_path = _without_compression_suffix(base_path)
    if compression == EXPORT_COMPRESSION_COLD or previous_cold_output:
        # Strip the previous COLD level even when switching to ZIP/plain output.
        # Otherwise a reused *_LLM_L5.txt.cold name acquires a second _LLM.
        stem = base_path.stem
        match = COLD_TIMESTAMP_LEVEL_RE.match(stem) or COLD_LEVEL_TIMESTAMP_RE.match(stem)
        if match:
            stem = f"{match.group('base')}_{match.group('ts')}"
        else:
            match = COLD_LEVEL_SUFFIX_RE.match(stem)
            if match:
                stem = match.group('base')
        base_path = base_path.with_name(f"{stem}{base_path.suffix}")
    base_path = apply_export_format_output_suffix(base_path, export_format)
    if add_timestamp:
        base_path = add_timestamp_to_output_path(base_path)
    if compression == EXPORT_COMPRESSION_COLD and cold_keep_extension:
        return base_path
    return apply_export_compression_suffix(base_path, compression)


def resolve_cold_readable_export(
    root: Path,
    raw_output_file: str,
    add_timestamp: bool,
    export_format: str,
    compression: str,
    cold_keep_extension: bool = False,
    cold_ascii: bool = False,
) -> tuple[Path, str, str, bool]:
    """ASCII preserves the entered name; binary COLD appends .cold."""
    if compression == EXPORT_COMPRESSION_COLD:
        raw = normalize_ui_path(raw_output_file or "")
        path = Path(raw).resolve() if raw else build_default_output(root, False)
        if add_timestamp:
            path = add_timestamp_to_output_path(path)
        if cold_ascii:
            return path, export_format, EXPORT_COMPRESSION_COLD, False
        if path.suffix.lower() != ".cold":
            path = path.with_name(path.name + ".cold")
        return path, export_format, EXPORT_COMPRESSION_COLD, False
    return (
        resolve_export_output_path(root, raw_output_file, add_timestamp,
                                   export_format, compression),
        export_format, compression, False,
    )


def timestamped_output_regex(base_path: Path) -> re.Pattern[str]:
    base = get_output_base_path(base_path)
    plain = _without_compression_suffix(base)
    suffix = plain.suffix + _dump_envelope_suffix(base)
    level_match = COLD_LEVEL_SUFFIX_RE.match(plain.stem) if _dump_envelope_suffix(base) == ".cold" else None
    if level_match:
        return re.compile(
            r"^" + re.escape(level_match.group('base'))
            + r"_(?P<ts>\d{4}-\d{2}-\d{2}_\d{6})_"
            + re.escape(level_match.group('level')) + re.escape(suffix) + r"$",
            re.IGNORECASE,
        )
    return re.compile(
        r"^"
        + re.escape(plain.stem)
        + r"_(?P<ts>\d{4}-\d{2}-\d{2}_\d{6})"
        + re.escape(suffix)
        + r"$"
    )


def collect_timestamped_output_files(path: Path) -> list[Path]:
    base = get_output_base_path(path)
    regex = timestamped_output_regex(base)
    try:
        children = list(base.parent.iterdir())
    except OSError:
        return []

    files: list[Path] = []
    for child in children:
        try:
            if child.is_file() and regex.match(child.name):
                files.append(child)
        except OSError:
            continue
    return files


def _output_format_variant_bases(out_path: Path) -> tuple[Path, Path]:
    base = _without_compression_suffix(get_output_base_path(out_path))
    if base.stem.lower().endswith(LLM_OUTPUT_SUFFIX.lower()):
        other_stem = base.stem[:-len(LLM_OUTPUT_SUFFIX)]
    else:
        other_stem = f"{base.stem}{LLM_OUTPUT_SUFFIX}"
    other = base.with_name(f"{other_stem}{base.suffix}")
    return base, other


def build_output_exclude_files(out_path: Path, add_timestamp: bool) -> set[str]:
    base, other_base = _output_format_variant_bases(out_path)
    # Exclude plain, ZIP, legacy XZ, Readable and COLD outputs, including
    # Standard/LLM siblings, so switching modes never self-includes an export.
    variants = tuple(
        _with_envelope_suffix(path, envelope)
        for path in (base, other_base)
        for envelope in ("", ".zip", ".xz", ".cold")
    )
    exclude_files = {canon_path(out_path)} | {canon_path(path) for path in variants}
    for path in variants:
        if _dump_envelope_suffix(path) == ".cold":
            exclude_files.add(canon_path(cold_decoder_sidecar_path(path)))
    if add_timestamp:
        for candidate_base in variants:
            for path in collect_timestamped_output_files(candidate_base):
                exclude_files.add(canon_path(path))
                if _dump_envelope_suffix(path) == ".cold":
                    exclude_files.add(canon_path(cold_decoder_sidecar_path(path)))
    return exclude_files


def parse_timestamp_keep_old_value(raw: str, default: str = DEFAULT_TIMESTAMP_KEEP_OLD) -> int:
    value = (raw or "").strip()
    if not value:
        value = default
    try:
        parsed = int(value)
    except ValueError:
        raise ValueError("Max old timestamped exports to keep must be an integer.") from None
    if parsed < 0:
        raise ValueError("Max old timestamped exports to keep must be 0 or greater.")
    return parsed


def cleanup_old_timestamped_outputs(out_path: Path, keep_old_count: int) -> tuple[int, int]:
    keep_old_count = max(0, int(keep_old_count))
    regex = timestamped_output_regex(out_path)
    candidates: list[tuple[str, int, Path]] = []

    for path in collect_timestamped_output_files(out_path):
        match = regex.match(path.name)
        if not match:
            continue
        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            mtime_ns = 0
        candidates.append((match.group("ts"), mtime_ns, path))

    # Keep the newest export plus N older timestamped exports.
    candidates.sort(key=lambda item: (item[0], item[1], item[2].name.lower()), reverse=True)
    keep_total = keep_old_count + 1
    deleted = 0
    failed = 0
    for _ts, _mtime_ns, path in candidates[keep_total:]:
        try:
            path.unlink()
            deleted += 1
        except OSError:
            failed += 1
            continue
        if _dump_envelope_suffix(path) == ".cold":
            try:
                cold_decoder_sidecar_path(path).unlink(missing_ok=True)
            except OSError:
                failed += 1
    return deleted, failed


@dataclass(slots=True)
class ExportFileEntry:
    path: Path
    rel_path: str
    header_path: str
    text: str
    line_count: int
    modified_at: str
    stable_id: str = ""
    extension: str = ""
    byte_count: int = 0
    content_sha256: str = ""


def build_export_file_stable_id(rel_path: str) -> str:
    normalized = str(rel_path or "").replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"F-{digest}"


def build_export_text_metadata(text: str) -> tuple[int, str]:
    payload = text.encode("utf-8")
    return len(payload), hashlib.sha256(payload).hexdigest()


def format_file_mtime(p: Path) -> str:
    try:
        return datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "unknown"


def count_lines(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def collect_export_entries(
    root: Path,
    exclude_dirs: set[str],
    patterns: list[str],
    skip_binary: bool,
    header_full_path: bool,
    exclude_files: Optional[Set[str]] = None,
    *,
    observer: xrt.ExportObserver | None = None,
) -> tuple[list[ExportFileEntry], int]:
    observer = observer or xrt.ExportObserver()
    observer.phase_started("source_discovery", unit_name="entries")
    files = collect_files(
        root, exclude_dirs, patterns, skip_binary, exclude_files=exclude_files,
        observer=observer,
    )
    observer.phase_completed("source_discovery", len(files), len(files), "files")
    observer.phase_started("source_loading", len(files), "files")
    entries: list[ExportFileEntry] = []
    skipped = 0

    for index, p in enumerate(files, 1):
        observer.checkpoint()
        try:
            text = read_text_safely(p)
        except Exception:
            skipped += 1
            observer.progress("source_loading", index, len(files), "files", str(p))
            continue

        rel_path = rel_posix(root, p)
        header_path = str(p) if header_full_path else rel_path
        byte_count, content_sha256 = build_export_text_metadata(text)
        entries.append(
            ExportFileEntry(
                path=p,
                rel_path=rel_path,
                header_path=header_path,
                text=text,
                line_count=count_lines(text),
                modified_at=format_file_mtime(p),
                stable_id=build_export_file_stable_id(rel_path),
                extension=p.suffix.lower(),
                byte_count=byte_count,
                content_sha256=content_sha256,
            )
        )
        if index % 32 == 0 or index == len(files):
            observer.progress("source_loading", index, len(files), "files", rel_path)

    observer.set_metric("source_file_count", len(files))
    observer.set_metric("source_text_bytes", sum(entry.byte_count for entry in entries))
    observer.phase_completed("source_loading", len(files), len(files), "files")
    return entries, skipped


def build_project_tree(entries: list[ExportFileEntry]) -> str:
    tree: dict[str, dict] = {}

    for entry in entries:
        parts = entry.rel_path.split("/")
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part + "/", {})
        node[parts[-1]] = entry

    lines: list[str] = []

    def walk(node: dict[str, dict | ExportFileEntry], depth: int) -> None:
        names = sorted(node.keys(), key=lambda name: (0 if name.endswith("/") else 1, name.lower()))
        for name in names:
            value = node[name]
            indent = "  " * depth
            if isinstance(value, ExportFileEntry):
                lines.append(
                    f"{indent}{name} [lines: {value.line_count} | modified: {value.modified_at}]"
                )
            else:
                lines.append(f"{indent}{name}")
                walk(value, depth + 1)

    walk(tree, 0)
    return "\n".join(lines)


def build_llm_project_tree(entries: list[ExportFileEntry]) -> str:
    tree: dict[str, dict] = {}

    for entry in entries:
        parts = entry.rel_path.split("/")
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part + "/", {})
        node[parts[-1]] = entry

    lines: list[str] = []

    def walk(node: dict[str, dict | ExportFileEntry], depth: int) -> None:
        names = sorted(node.keys(), key=lambda name: (0 if name.endswith("/") else 1, name.lower()))
        for name in names:
            value = node[name]
            indent = "  " * depth
            if isinstance(value, ExportFileEntry):
                lines.append(
                    f"{indent}{name} [{value.stable_id} | {value.line_count} lines | {value.byte_count} bytes]"
                )
            else:
                lines.append(f"{indent}{name}")
                walk(value, depth + 1)

    walk(tree, 0)
    return "\n".join(lines)


def render_export_text(
    root: Path,
    out_path: Path,
    profile_name: str,
    entries: list[ExportFileEntry],
) -> str:
    parts: list[str] = []
    timestamp_utc = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    project_tree = build_project_tree(entries)

    parts.append("===== DUMPIT EXPORT =====\n")
    parts.append(f"timestamp_utc: {timestamp_utc}\n")
    parts.append(f"root: {root}\n")
    parts.append(f"output: {out_path}\n")
    parts.append(f"profile: {profile_name}\n")
    parts.append(f"files_included: {len(entries)}\n")
    parts.append("\n")

    parts.append("===== PROJECT TREE =====\n")
    if project_tree:
        parts.append(project_tree)
        parts.append("\n")
    else:
        parts.append("[[NO FILES INCLUDED]]\n")
    parts.append("\n")

    for entry in entries:
        parts.append(
            f"===== FILE: {entry.header_path} | lines={entry.line_count} | modified={entry.modified_at} =====\n"
        )
        parts.append(entry.text)
        if not parts[-1].endswith("\n"):
            parts.append("\n")
        parts.append("\n")

    return "".join(parts)


def build_llm_file_index(entries: list[ExportFileEntry]) -> str:
    lines: list[str] = []
    for entry in entries:
        lines.append(
            f"{entry.stable_id} | {entry.rel_path} | ext={entry.extension} | "
            f"bytes={entry.byte_count} | lines={entry.line_count} | sha256={entry.content_sha256}"
        )
    return "\n".join(lines)


def render_llm_export_text(
    root: Path,
    out_path: Path,
    profile_name: str,
    entries: list[ExportFileEntry],
) -> str:
    parts: list[str] = []
    timestamp_utc = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    project_tree = build_llm_project_tree(entries)
    file_index = build_llm_file_index(entries)

    parts.append("===== DUMPIT EXPORT =====\n")
    parts.append("format_version: 2\n")
    parts.append("export_format: llm\n")
    parts.append(f"timestamp_utc: {timestamp_utc}\n")
    parts.append(f"root: {root}\n")
    parts.append(f"output: {out_path}\n")
    parts.append(f"profile: {profile_name}\n")
    parts.append(f"files_included: {len(entries)}\n")
    parts.append("\n")

    parts.append("===== PROJECT TREE =====\n")
    if project_tree:
        parts.append(project_tree)
        parts.append("\n")
    else:
        parts.append("[[NO FILES INCLUDED]]\n")
    parts.append("\n")

    parts.append("===== FILE INDEX =====\n")
    if file_index:
        parts.append(file_index)
        parts.append("\n")
    else:
        parts.append("[[NO FILES INCLUDED]]\n")
    parts.append("\n")

    for entry in entries:
        parts.append(
            f"===== FILE: {entry.header_path} | lines={entry.line_count} | "
            f"id={entry.stable_id} | bytes={entry.byte_count} | sha256={entry.content_sha256} | "
            f"modified={entry.modified_at} =====\n"
        )
        parts.append(entry.text)
        if not parts[-1].endswith("\n"):
            parts.append("\n")
        parts.append("\n")

    return "".join(parts)


def export_to_file(
    root: Path,
    out_path: Path,
    exclude_dirs: set[str],
    patterns: list[str],
    skip_binary: bool,
    header_full_path: bool,
    profile_name: str = "Default",
    exclude_files: Optional[Set[str]] = None,
    export_format: str = DEFAULT_EXPORT_FORMAT,
    compression: str = DEFAULT_EXPORT_COMPRESSION,
    zip_level: int = int(DEFAULT_ZIP_LEVEL),
    cold_keep_extension: bool = False,
    cold_ascii: bool = False,
    *,
    progress_callback: Callable[[xrt.ExportProgressEvent], None] | None = None,
    cancel_token: threading.Event | None = None,
    performance_metrics: xrt.ExportMetrics | None = None,
    observer: xrt.ExportObserver | None = None,
) -> tuple[int, int]:
    if observer is not None and any(
        value is not None for value in (progress_callback, cancel_token, performance_metrics)
    ):
        raise ValueError("Pass either observer or individual progress controls, not both")
    if observer is None:
        observer = xrt.ExportObserver(
            callback=progress_callback,
            cancel_token=cancel_token,
            metrics=performance_metrics,
        )
    observer.checkpoint()
    compression = normalize_export_compression(compression, strict=True)
    level = normalize_zip_level(zip_level, strict=compression == EXPORT_COMPRESSION_ZIP)
    expected_suffix = {
        EXPORT_COMPRESSION_ZIP: ".zip",
        EXPORT_COMPRESSION_COLD: ".cold",
    }.get(compression, "")
    actual_suffix = _dump_envelope_suffix(out_path)
    if compression != EXPORT_COMPRESSION_COLD and actual_suffix != expected_suffix:
        # Plain readable TXT follows the supplied filename without forced suffix.
        if compression != EXPORT_COMPRESSION_NONE:
            raise ValueError("Export output extension must match selected compression mode.")
    if exclude_files is None:
        exclude_files = {canon_path(out_path)}
    else:
        exclude_files = set(exclude_files)
        exclude_files.add(canon_path(out_path))
    if compression in (EXPORT_COMPRESSION_DUMP, EXPORT_COMPRESSION_COLD):
        # Original bytes preserve encoding and byte-identical round-trip.
        observer.phase_started("source_discovery", unit_name="entries")
        paths = collect_files(
            root, exclude_dirs, patterns, skip_binary,
            exclude_files=exclude_files, observer=observer,
        )
        observer.phase_completed("source_discovery", len(paths), len(paths), "files")
        observer.phase_started("source_loading", len(paths), "files")
        # COLD streams captured file identities. Readable/1 retains its
        # established resident encoding path.
        stream_cold = compression == EXPORT_COMPRESSION_COLD
        content_by_path: dict[str, object] = {}
        with observer.measure("source_read_ns"):
            for index, path in enumerate(paths, 1):
                observer.checkpoint()
                rel_path = rel_posix(root, path)
                if stream_cold:
                    from dumpit_tool.cold_payloads import FilePayload
                    content_by_path[rel_path] = FilePayload(path, observer=observer)
                else:
                    content_by_path[rel_path] = path.read_bytes()
                if index % 32 == 0 or index == len(paths):
                    observer.progress("source_loading", index, len(paths), "files", rel_path)
        observer.set_metric("source_file_count", len(content_by_path))
        observer.set_metric("source_total_bytes", sum(
            len(data) if isinstance(data, bytes) else data.stat().st_size
            if isinstance(data, Path) else data.size
            for data in content_by_path.values()
        ))
        observer.phase_completed("source_loading", len(paths), len(paths), "files")
        if compression == EXPORT_COMPRESSION_COLD:
            _write_cold_dump_atomic(out_path, content_by_path, observer=observer,
                                    ascii_compressed=cold_ascii)
        else:
            with observer.measure("readable_encoding_ns"):
                encoded = encode_readable(content_by_path)
            _write_readable_dump_atomic(out_path, encoded, observer=observer)
        return len(content_by_path), 0

    entries, skipped = collect_export_entries(
        root=root,
        exclude_dirs=exclude_dirs,
        patterns=patterns,
        skip_binary=skip_binary,
        header_full_path=header_full_path,
        exclude_files=exclude_files,
        observer=observer,
    )

    normalized_export_format = normalize_export_format(export_format, strict=True)
    observer.checkpoint()
    with observer.measure("render_ns"):
        if normalized_export_format == "standard":
            content = render_export_text(
                root=root,
                out_path=out_path,
                profile_name=profile_name,
                entries=entries,
            )
        elif normalized_export_format == "llm":
            content = render_llm_export_text(
                root=root,
                out_path=out_path,
                profile_name=profile_name,
                entries=entries,
            )
    observer.checkpoint()
    if compression == EXPORT_COMPRESSION_ZIP:
        _write_zip_dump_atomic(out_path, content, level, observer=observer)
    else:
        _write_text_dump_atomic(out_path, content, observer=observer)
    return (len(entries), skipped)


def build_zip2ascii_job(archive_path: Path, out_path: Path) -> xrt.ExportJob:
    """Capture all Zip2Ascii inputs before starting the worker thread."""
    source = Path(archive_path).resolve()
    output = Path(out_path).resolve()
    if not source.is_file():
        raise ValueError(f"Archive path is not a file: {source}")
    if canon_path(source) == canon_path(output):
        raise ValueError("Input archive and ASCII output must be different files")
    return xrt.ExportJob(
        job_id=uuid.uuid4().hex,
        project_root=source.parent,
        output_path=output,
        profile_name="Zip2Ascii",
        include_patterns=("*",),
        exclude_dirs=frozenset(),
        exclude_files=frozenset({canon_path(output)}),
        skip_binary=False,
        header_full_path=False,
        export_format=EXPORT_FORMAT_STANDARD,
        compression=EXPORT_COMPRESSION_COLD,
        zip_level=int(DEFAULT_ZIP_LEVEL),
        add_timestamp=False,
        keep_old=0,
        keep_original_extension=False,
        cold_ascii=True,
        archive_path=source,
    )


def _execute_export_job(
    job: xrt.ExportJob, observer: xrt.ExportObserver,
) -> xrt.ExportResult:
    """Execute one immutable job without accessing Tk or other UI state."""
    if getattr(job, "archive_path", None) is None:
        included, skipped = export_to_file(
            root=job.project_root,
            out_path=job.output_path,
            exclude_dirs=set(job.exclude_dirs),
            patterns=list(job.include_patterns),
            skip_binary=job.skip_binary,
            header_full_path=job.header_full_path,
            profile_name=job.profile_name,
            exclude_files=set(job.exclude_files),
            export_format=job.export_format,
            compression=job.compression,
            zip_level=job.zip_level,
            cold_ascii=job.cold_ascii,
            observer=observer,
        )
    else:
        included, skipped = convert_archive_to_ascii(
            job.archive_path, job.output_path, observer=observer,
        )
    # Publication has committed at this point. Cancellation cannot revoke it,
    # and post-commit retention cleanup therefore remains mandatory.
    deleted_old = 0
    failed_delete = 0
    if job.add_timestamp:
        try:
            deleted_old, failed_delete = cleanup_old_timestamped_outputs(
                job.output_path, job.keep_old,
            )
        except Exception as exc:
            failed_delete += 1
            observer.set_metric("post_commit_cleanup_errors", 1)
            observer.emit("PHASE_PROGRESS", "cleanup", message=str(exc))
    return xrt.ExportResult(
        included=included,
        skipped=skipped,
        output_path=job.output_path,
        deleted_old=deleted_old,
        failed_delete=failed_delete,
    )


def sanitize_profile_name(name: str) -> str:
    name = (name or "").strip()
    name = name.replace("\n", " ").replace("\r", " ").strip()
    # evita caratteri “problematici” per sezioni ini
    for bad in [":", "[", "]"]:
        name = name.replace(bad, "-")
    return name


DUMP_FILE_HEADER_PREFIX = "===== FILE: "
DUMP_FILE_HEADER_SUFFIX = " ====="
DUMP_ROOT_PREFIX = "root:"
WINDOWS_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")


class SpooledDumpFiles(Mapping[str, str]):
    """Lazy UTF-8 views over verified temporary payloads."""

    def __init__(self, records: Mapping[str, Path]) -> None:
        self._records = dict(records)

    def __getitem__(self, path: str) -> str:
        return self._records[path].read_bytes().decode("utf-8", errors="strict")

    def __iter__(self):
        return iter(self._records)

    def __len__(self) -> int:
        return len(self._records)


@dataclass(slots=True)
class DumpSnapshot:
    source: Path
    files: Mapping[str, str]
    identities: Mapping[str, tuple[int, str]] | None = None
    temporary: object | None = None

    def close(self) -> None:
        if self.temporary is not None:
            self.temporary.cleanup()
            self.temporary = None

    def __del__(self) -> None:
        self.close()


@dataclass(slots=True, frozen=True)
class DumpImportEntry:
    source_header_path: str
    rel_path: str
    target_path: Path
    text: str | None  # None only for non-UTF-8 COLD payloads preserved in raw_bytes
    exists: bool
    action: str
    raw_bytes: bytes | None = None  # Resident payloads within the explicit budget
    spooled_path: Path | None = None  # Verified temporary payload outside the RAM budget


@dataclass(slots=True, frozen=True)
class DumpImportSkippedEntry:
    source_header_path: str
    reason: str


@dataclass(slots=True)
class DumpImportPlan:
    dump_path: Path
    target_root: Path
    source_root: str
    entries: tuple[DumpImportEntry, ...]
    skipped: tuple[DumpImportSkippedEntry, ...]
    temporary: object | None = None

    def close(self) -> None:
        if self.temporary is not None:
            self.temporary.cleanup()
            self.temporary = None

    def __del__(self) -> None:
        self.close()

    @property
    def create_count(self) -> int:
        return sum(1 for entry in self.entries if entry.action == "create")

    @property
    def overwrite_count(self) -> int:
        return sum(1 for entry in self.entries if entry.action == "overwrite")

    @property
    def skip_existing_count(self) -> int:
        return sum(1 for entry in self.entries if entry.action == "skip_existing")

    @property
    def write_count(self) -> int:
        return self.create_count + self.overwrite_count

    @property
    def total_count(self) -> int:
        return len(self.entries) + len(self.skipped)


@dataclass(slots=True, frozen=True)
class DumpImportResult:
    created: int
    overwritten: int
    skipped_existing: int
    skipped_invalid: int
    backed_up: int
    backup_root: Path | None

    @property
    def written(self) -> int:
        return int(self.created) + int(self.overwritten)


@dataclass(slots=True)
class DumpDiffResult:
    old: DumpSnapshot
    new: DumpSnapshot
    added: list[str]
    removed: list[str]
    modified: list[str]
    unchanged: list[str]

    def close(self) -> None:
        self.old.close()
        self.new.close()

    @property
    def changed_count(self) -> int:
        return len(self.added) + len(self.removed) + len(self.modified)


def _extract_dump_file_header(line: str) -> Optional[str]:
    raw = line.rstrip("\n").rstrip("\r")
    if not (raw.startswith(DUMP_FILE_HEADER_PREFIX) and raw.endswith(DUMP_FILE_HEADER_SUFFIX)):
        return None

    inner = raw[len(DUMP_FILE_HEADER_PREFIX):-len(DUMP_FILE_HEADER_SUFFIX)]
    # Current DumpIt headers are: path | lines=N | modified=...
    # Older dumps are: path
    for marker in (" | lines=", " | modified="):
        if marker in inner:
            inner = inner.split(marker, 1)[0]
            break
    inner = inner.strip()
    return inner or None


def parse_dump_text(source: Path, text: str) -> DumpSnapshot:
    if text.startswith(DUMP_READABLE_MAGIC.decode("ascii")):
        decoded = decode_readable(text.encode("utf-8"))
        return DumpSnapshot(source=source, files={path: data.decode("utf-8")
                                                  for path, data in decoded.items()})
    files: dict[str, str] = {}
    current_path: str | None = None
    current_lines: list[str] = []

    def flush_current() -> None:
        nonlocal current_path, current_lines
        if current_path is None:
            return
        # DumpIt writes one blank separator line after every file. Remove that separator.
        if current_lines and current_lines[-1] == "\n":
            current_lines = current_lines[:-1]
        files[current_path] = "".join(current_lines)
        current_lines = []

    for line in text.splitlines(keepends=True):
        header_path = _extract_dump_file_header(line)
        if header_path is not None:
            flush_current()
            current_path = header_path
            current_lines = []
        elif current_path is not None:
            current_lines.append(line)

    flush_current()

    if not files:
        raise ValueError(f"No DumpIt file sections found in: {source}")
    return DumpSnapshot(source=source, files=files)



def extract_dump_root_from_text(text: str) -> str:
    for line in text.splitlines():
        raw = line.strip()
        if raw.startswith(DUMP_ROOT_PREFIX):
            return raw[len(DUMP_ROOT_PREFIX):].strip()
        if raw.startswith(DUMP_FILE_HEADER_PREFIX):
            break
    return ""


def _normalize_dump_path_string(raw: str) -> str:
    value = str(raw or "").strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value.replace("\\", "/").strip()


def _is_absolute_dump_path(raw: str) -> bool:
    value = _normalize_dump_path_string(raw)
    return bool(
        value.startswith("/")
        or value.startswith("//")
        or value.startswith("\\")
        or WINDOWS_DRIVE_PATH_RE.match(value)
    )


def _dump_header_path_to_relative(header_path: str, dump_root: str) -> tuple[str | None, str]:
    raw = _normalize_dump_path_string(header_path)
    root = _normalize_dump_path_string(dump_root).rstrip("/")

    if root:
        raw_cmp = raw.lower()
        root_cmp = root.lower()
        if raw_cmp == root_cmp:
            return None, "header path points to dump root, not to a file"
        if raw_cmp.startswith(root_cmp + "/"):
            raw = raw[len(root):].lstrip("/")

    if _is_absolute_dump_path(raw):
        return None, "absolute path is outside or not relative to dump root"

    while raw.startswith("./"):
        raw = raw[2:]

    parts = [part for part in raw.split("/") if part not in {"", "."}]
    if not parts:
        return None, "empty relative path"
    if any(part == ".." for part in parts):
        return None, "path traversal is not allowed"
    if any("\x00" in part for part in parts):
        return None, "path contains NUL byte"
    if any(":" in part for part in parts):
        return None, "path contains unsupported ':' character"

    return "/".join(parts), ""


def build_dump_import_plan(
    *,
    dump_path: Path,
    target_root: Path,
    overwrite_existing: bool,
) -> DumpImportPlan:
    readable_files = _read_readable_files(dump_path)
    opened_cold = _open_verified_cold_stream(dump_path) if readable_files is None else None
    temporary = None
    import_items: list[tuple[str, str | None, bytes | None, Path | None]] = []
    if opened_cold is not None:
        stream, reader = opened_cold
        source_root = ""
        try:
            temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold-import-")
            resident_remaining = COLD_STREAM_RESIDENT_BYTES
            with stream:
                for header_path, size, sha256 in reader.files():
                    if size <= resident_remaining:
                        data = _materialize_cold_payload(
                            reader, header_path, size, sha256,
                        )
                        assert data is not None
                        resident_remaining -= size
                        try:
                            content: str | None = data.decode("utf-8", errors="strict")
                        except UnicodeDecodeError:
                            content = None
                        import_items.append((header_path, content, data, None))
                    else:
                        spooled = Path(temporary.name) / f"payload-{len(import_items)}.bin"
                        with spooled.open("wb") as output:
                            _materialize_cold_payload(
                                reader, header_path, size, sha256, output,
                            )
                        import_items.append((header_path, None, None, spooled))
        except BaseException:
            if temporary is not None:
                temporary.cleanup()
            raise
    elif readable_files is not None:
        source_root = ""
        import_items = [
            (path, data.decode("utf-8"), data, None)
            for path, data in readable_files.items()
        ]
    else:
        dump_text = read_dump_text(dump_path)
        snapshot = parse_dump_text(dump_path, dump_text)
        source_root = extract_dump_root_from_text(dump_text)
        import_items = [
            (path, content, None, None) for path, content in snapshot.files.items()
        ]

    entries: list[DumpImportEntry] = []
    skipped: list[DumpImportSkippedEntry] = []
    seen_rel_paths: set[str] = set()

    for header_path, content, raw_bytes, spooled_path in import_items:
        rel_path, reason = _dump_header_path_to_relative(header_path, source_root)
        if not rel_path:
            skipped.append(DumpImportSkippedEntry(source_header_path=header_path, reason=reason or "invalid path"))
            continue

        rel_key = rel_path.lower()
        if rel_key in seen_rel_paths:
            skipped.append(DumpImportSkippedEntry(source_header_path=header_path, reason=f"duplicate dump path after normalization: {rel_path}"))
            continue
        seen_rel_paths.add(rel_key)

        target_path = target_root.joinpath(*rel_path.split("/"))
        try:
            exists = target_path.exists()
            if exists and target_path.is_dir():
                skipped.append(DumpImportSkippedEntry(source_header_path=header_path, reason=f"target path is an existing directory: {rel_path}"))
                continue
        except OSError as exc:
            skipped.append(DumpImportSkippedEntry(source_header_path=header_path, reason=f"target path cannot be checked: {exc}"))
            continue

        action = "create"
        if exists:
            action = "overwrite" if overwrite_existing else "skip_existing"

        entries.append(
            DumpImportEntry(
                source_header_path=header_path,
                rel_path=rel_path,
                target_path=target_path,
                text=content,
                exists=bool(exists),
                action=action,
                raw_bytes=raw_bytes,
                spooled_path=spooled_path,
            )
        )

    return DumpImportPlan(
        dump_path=dump_path,
        target_root=target_root,
        source_root=source_root,
        entries=tuple(entries),
        skipped=tuple(skipped),
        temporary=temporary,
    )


def execute_dump_import_plan(
    plan: DumpImportPlan,
    *,
    overwrite_existing: bool,
    backup_overwritten: bool,
) -> DumpImportResult:
    created = 0
    overwritten = 0
    skipped_existing = 0
    backed_up = 0
    backup_root: Path | None = None

    if any(
        entry.action != "skip_existing" and entry.raw_bytes is None
        and entry.text is None and entry.spooled_path is None
        for entry in plan.entries
    ):
        raise ValueError("Import entry has neither resident nor spooled payload.")

    if backup_overwritten and any(entry.action == "overwrite" for entry in plan.entries):
        backup_root = plan.target_root / ".dumpit_import_backup" / datetime.now().strftime("%Y%m%d_%H%M%S")

    for entry in plan.entries:
        if entry.action == "skip_existing":
            skipped_existing += 1
            continue

        exists = entry.target_path.exists()
        if exists and not overwrite_existing:
            skipped_existing += 1
            continue
        if exists and entry.target_path.is_dir():
            continue

        if exists and backup_root is not None:
            backup_path = backup_root.joinpath(*entry.rel_path.split("/"))
            ensure_parent_dir(backup_path)
            shutil.copy2(entry.target_path, backup_path)
            backed_up += 1

        ensure_parent_dir(entry.target_path)
        if entry.spooled_path is not None:
            temporary_target: Path | None = None
            try:
                with entry.spooled_path.open("rb") as source, tempfile.NamedTemporaryFile(
                    mode="wb", dir=entry.target_path.parent,
                    prefix=f".{entry.target_path.name}.", suffix=".tmp", delete=False,
                ) as output:
                    temporary_target = Path(output.name)
                    shutil.copyfileobj(source, output, COLD_STREAM_COPY_BYTES)
                os.replace(temporary_target, entry.target_path)
            finally:
                if temporary_target is not None:
                    temporary_target.unlink(missing_ok=True)
        elif entry.raw_bytes is not None:
            entry.target_path.write_bytes(entry.raw_bytes)
        else:
            entry.target_path.write_text(entry.text, encoding="utf-8")
        if exists:
            overwritten += 1
        else:
            created += 1

    return DumpImportResult(
        created=created,
        overwritten=overwritten,
        skipped_existing=skipped_existing,
        skipped_invalid=len(plan.skipped),
        backed_up=backed_up,
        backup_root=backup_root,
    )


def compare_dump_snapshots(old: DumpSnapshot, new: DumpSnapshot) -> DumpDiffResult:
    old_paths = set(old.files)
    new_paths = set(new.files)
    added = sorted(new_paths - old_paths, key=str.lower)
    removed = sorted(old_paths - new_paths, key=str.lower)
    common = sorted(old_paths & new_paths, key=str.lower)
    if old.identities is not None and new.identities is not None:
        modified = [p for p in common if old.identities[p] != new.identities[p]]
        unchanged = [p for p in common if old.identities[p] == new.identities[p]]
    else:
        modified = [p for p in common if old.files[p] != new.files[p]]
        unchanged = [p for p in common if old.files[p] == new.files[p]]
    return DumpDiffResult(old=old, new=new, added=added, removed=removed, modified=modified, unchanged=unchanged)


def _load_dump_snapshot(path: Path) -> DumpSnapshot:
    opened_cold = _open_verified_cold_stream(path)
    if opened_cold is None:
        return parse_dump_text(path, read_dump_text(path))
    stream, reader = opened_cold
    temporary = tempfile.TemporaryDirectory(prefix="dumpit-cold-diff-")
    try:
        records: dict[str, Path] = {}
        identities: dict[str, tuple[int, str]] = {}
        with stream:
            for name, size, sha256 in reader.files():
                spooled = Path(temporary.name) / f"payload-{len(records)}.bin"
                with spooled.open("wb") as output:
                    _materialize_cold_payload(reader, name, size, sha256, output)
                _validate_spooled_utf8(spooled, name)
                records[name] = spooled
                identities[name] = (size, sha256)
        return DumpSnapshot(
            source=path, files=SpooledDumpFiles(records),
            identities=identities, temporary=temporary,
        )
    except BaseException:
        temporary.cleanup()
        raise


def load_dump_diff(old_path: Path, new_path: Path) -> DumpDiffResult:
    old = _load_dump_snapshot(old_path)
    try:
        new = _load_dump_snapshot(new_path)
    except BaseException:
        old.close()
        raise
    return compare_dump_snapshots(old, new)


def _split_patch_lines(text: str) -> list[str]:
    # Dump exports normalize file boundaries; patch output is therefore line-normalized.
    return text.splitlines()


def _unified_patch_chunk(old_text: str, new_text: str, fromfile: str, tofile: str) -> str:
    lines = difflib.unified_diff(
        _split_patch_lines(old_text),
        _split_patch_lines(new_text),
        fromfile=fromfile,
        tofile=tofile,
        lineterm="",
    )
    chunk = "\n".join(lines)
    return (chunk + "\n") if chunk else ""


def build_unified_patch(diff: DumpDiffResult) -> str:
    chunks: list[str] = []
    for path in diff.removed:
        chunks.append(_unified_patch_chunk(diff.old.files[path], "", f"a/{path}", "/dev/null"))

    for path in diff.added:
        chunks.append(_unified_patch_chunk("", diff.new.files[path], "/dev/null", f"b/{path}"))

    for path in diff.modified:
        chunks.append(_unified_patch_chunk(diff.old.files[path], diff.new.files[path], f"a/{path}", f"b/{path}"))

    chunks = [chunk for chunk in chunks if chunk]
    return "\n".join(chunks) if chunks else "# DumpIt delta: no differences found.\n"


def build_delta_text(diff: DumpDiffResult) -> str:
    parts: list[str] = []
    parts.append("===== DUMPIT DELTA =====\n")
    parts.append(f"created_utc: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
    parts.append(f"old_dump: {diff.old.source}\n")
    parts.append(f"new_dump: {diff.new.source}\n")
    parts.append(f"added: {len(diff.added)}\n")
    parts.append(f"removed: {len(diff.removed)}\n")
    parts.append(f"modified: {len(diff.modified)}\n")
    parts.append(f"unchanged: {len(diff.unchanged)}\n\n")

    if not diff.changed_count:
        parts.append("No differences found.\n")
        return "".join(parts)

    if diff.added:
        parts.append("===== ADDED FILES =====\n")
        for path in diff.added:
            parts.append(f"+ {path}\n")
        parts.append("\n")

    if diff.removed:
        parts.append("===== REMOVED FILES =====\n")
        for path in diff.removed:
            parts.append(f"- {path}\n")
        parts.append("\n")

    if diff.modified:
        parts.append("===== MODIFIED FILES =====\n")
        for path in diff.modified:
            parts.append(f"* {path}\n")
        parts.append("\n")

    if diff.added:
        for path in diff.added:
            parts.append(f"===== ADDED FILE: {path} =====\n")
            parts.append(diff.new.files[path])
            if not parts[-1].endswith("\n"):
                parts.append("\n")
            parts.append("\n")

    if diff.removed:
        for path in diff.removed:
            parts.append(f"===== REMOVED FILE: {path} =====\n")
            parts.append(diff.old.files[path])
            if not parts[-1].endswith("\n"):
                parts.append("\n")
            parts.append("\n")

    if diff.modified:
        parts.append("===== UNIFIED DIFF =====\n")
        parts.append(build_unified_patch(diff))
        if not parts[-1].endswith("\n"):
            parts.append("\n")

    return "".join(parts)


def _diff_anchor(path: str) -> str:
    return "file-" + hashlib.sha1(path.encode("utf-8", errors="replace")).hexdigest()[:16]


def _html_escape(text: str) -> str:
    return html_lib.escape(text, quote=False)


DIFF_HTML_CONTEXT_LINES = 3
DIFF_HTML_COLGROUP = (
    "<colgroup>"
    "<col class='col-ln'><col class='col-code'>"
    "<col class='col-ln'><col class='col-code'>"
    "</colgroup>"
)


def _render_html_skip_row(old_gap: int, new_gap: int) -> str:
    hidden = max(0, int(old_gap), int(new_gap))
    label = f"… {hidden} unchanged line{'s' if hidden != 1 else ''} hidden …"
    return (
        "<tr class='skip'>"
        "<td class='skip-code' colspan='4'>"
        f"{_html_escape(label)}"
        "</td></tr>"
    )


def _render_html_diff_rows(
    old_lines: list[str],
    new_lines: list[str],
    *,
    old_base: int = 0,
    new_base: int = 0,
) -> list[str]:
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    rows: list[str] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        old_count = i2 - i1
        new_count = j2 - j1
        row_count = max(old_count, new_count)
        css = {
            "equal": "eq",
            "delete": "del",
            "insert": "ins",
            "replace": "chg",
        }.get(tag, "chg")

        for offset in range(row_count):
            old_index = i1 + offset
            new_index = j1 + offset
            has_old = old_index < i2
            has_new = new_index < j2
            old_no = str(old_base + old_index + 1) if has_old else ""
            new_no = str(new_base + new_index + 1) if has_new else ""
            old_line = _html_escape(old_lines[old_index]) if has_old else ""
            new_line = _html_escape(new_lines[new_index]) if has_new else ""
            rows.append(
                "<tr class='{css}'>"
                "<td class='ln'>{old_no}</td><td class='code old'>{old_line}</td>"
                "<td class='ln'>{new_no}</td><td class='code new'>{new_line}</td>"
                "</tr>".format(css=css, old_no=old_no, old_line=old_line, new_no=new_no, new_line=new_line)
            )

    return rows


def _collect_diff_hunk_ranges(old_lines: list[str], new_lines: list[str], *, context_lines: int) -> list[tuple[int, int, int, int]]:
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    ranges: list[tuple[int, int, int, int]] = []
    context = max(0, int(context_lines))

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        old_start = max(0, i1 - context)
        old_end = min(len(old_lines), i2 + context)
        new_start = max(0, j1 - context)
        new_end = min(len(new_lines), j2 + context)
        if ranges and old_start <= ranges[-1][1] and new_start <= ranges[-1][3]:
            prev_old_start, prev_old_end, prev_new_start, prev_new_end = ranges[-1]
            ranges[-1] = (
                prev_old_start,
                max(prev_old_end, old_end),
                prev_new_start,
                max(prev_new_end, new_end),
            )
        else:
            ranges.append((old_start, old_end, new_start, new_end))

    return ranges


def _render_html_diff_table(old_text: str, new_text: str) -> str:
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    ranges = _collect_diff_hunk_ranges(old_lines, new_lines, context_lines=DIFF_HTML_CONTEXT_LINES)
    rows: list[str] = []

    if not ranges:
        rows.append("<tr class='eq'><td></td><td class='code'>No line differences.</td><td></td><td></td></tr>")
        return "<table class='diff-table'>" + DIFF_HTML_COLGROUP + "<tbody>" + "\n".join(rows) + "</tbody></table>"

    previous_old_end = 0
    previous_new_end = 0
    for old_start, old_end, new_start, new_end in ranges:
        hidden_old = max(0, old_start - previous_old_end)
        hidden_new = max(0, new_start - previous_new_end)
        if hidden_old or hidden_new:
            rows.append(_render_html_skip_row(hidden_old, hidden_new))
        rows.extend(
            _render_html_diff_rows(
                old_lines[old_start:old_end],
                new_lines[new_start:new_end],
                old_base=old_start,
                new_base=new_start,
            )
        )
        previous_old_end = old_end
        previous_new_end = new_end

    hidden_old = max(0, len(old_lines) - previous_old_end)
    hidden_new = max(0, len(new_lines) - previous_new_end)
    if hidden_old or hidden_new:
        rows.append(_render_html_skip_row(hidden_old, hidden_new))

    return "<table class='diff-table'>" + DIFF_HTML_COLGROUP + "<tbody>" + "\n".join(rows) + "</tbody></table>"


def _render_file_block(diff: DumpDiffResult, status: str, path: str) -> str:
    safe_path = _html_escape(path)
    anchor = _diff_anchor(path)
    badge_class = status.lower()

    if status == "ADDED":
        table = _render_html_diff_table("", diff.new.files[path])
    elif status == "REMOVED":
        table = _render_html_diff_table(diff.old.files[path], "")
    else:
        table = _render_html_diff_table(diff.old.files[path], diff.new.files[path])

    return f"""
<section id="{anchor}" class="file-block" data-path="{html_lib.escape(path.lower())}" data-status="{badge_class}">
  <div class="file-head">
    <span class="badge {badge_class}">{status}</span>
    <h2>{safe_path}</h2>
  </div>
  {table}
</section>
"""


def build_delta_html(diff: DumpDiffResult) -> str:
    changed: list[tuple[str, str]] = []
    changed.extend(("ADDED", p) for p in diff.added)
    changed.extend(("REMOVED", p) for p in diff.removed)
    changed.extend(("MODIFIED", p) for p in diff.modified)

    nav_items = []
    for status, path in changed:
        nav_items.append(
            f"<a class='nav-item {status.lower()}' href='#{_diff_anchor(path)}' data-path='{html_lib.escape(path.lower())}' data-status='{status.lower()}'>"
            f"<span>{status[0]}</span>{_html_escape(path)}</a>"
        )

    if changed:
        body = "\n".join(_render_file_block(diff, status, path) for status, path in changed)
    else:
        body = "<section class='empty'>No differences found.</section>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DumpIt Diff</title>
<style>
:root {{
  --bg: #0b1020;
  --panel: #111827;
  --panel-2: #172033;
  --text: #e5e7eb;
  --muted: #9ca3af;
  --border: #263244;
  --add: #00e676;
  --add-bg: #c8ffd9;
  --del: #ff1744;
  --del-bg: #ffc7d2;
  --chg: #ffd60a;
  --chg-bg: #fff0a3;
  --blank-bg: #0f172a;
  --change-text: #050505;
  --eq: #111827;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 system-ui, -apple-system, Segoe UI, sans-serif; }}
header {{ position: sticky; top: 0; z-index: 3; display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 16px 22px; background: rgba(11,16,32,.92); border-bottom: 1px solid var(--border); backdrop-filter: blur(10px); }}
h1 {{ margin: 0; font-size: 18px; font-weight: 700; }}
.meta {{ color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 60vw; }}
.header-right {{ display: flex; align-items: stretch; justify-content: flex-end; gap: 12px; flex-wrap: wrap; }}
.summary {{ display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }}
.card {{ padding: 7px 10px; border: 1px solid var(--border); border-radius: 10px; background: var(--panel); min-width: 86px; text-align: center; }}
.card b {{ display: block; font-size: 18px; }}
.change-controls {{ display: flex; align-items: center; justify-content: flex-end; gap: 10px; flex-wrap: nowrap; }}
.change-stack {{ display: flex; flex-direction: column; gap: 6px; align-items: stretch; }}
.change-btn {{ min-width: 136px; border: 1px solid var(--border); border-radius: 9px; padding: 7px 10px; background: var(--panel); color: var(--text); font: 12px/1.2 system-ui, -apple-system, Segoe UI, sans-serif; cursor: pointer; text-align: center; }}
.change-btn:hover:not(:disabled) {{ background: var(--panel-2); border-color: #3b82f6; }}
.change-btn:disabled {{ opacity: .45; cursor: default; }}
.change-counter {{ min-width: 62px; color: var(--muted); font-size: 12px; text-align: right; white-space: nowrap; align-self: center; }}
.layout {{ display: grid; grid-template-columns: 320px minmax(0, 1fr); min-height: calc(100vh - 82px); }}
aside {{ position: sticky; top: 82px; align-self: start; height: calc(100vh - 82px); overflow: auto; padding: 14px; border-right: 1px solid var(--border); background: var(--panel); }}
.search {{ width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); background: #0b1020; color: var(--text); outline: none; margin-bottom: 12px; }}
.nav-item {{ display: grid; grid-template-columns: 24px 1fr; gap: 8px; align-items: center; padding: 8px 9px; margin: 4px 0; border: 1px solid transparent; border-radius: 10px; color: var(--text); text-decoration: none; word-break: break-all; }}
.nav-item:hover {{ border-color: var(--border); background: var(--panel-2); }}
.nav-item span {{ display: inline-flex; width: 22px; height: 22px; border-radius: 7px; align-items: center; justify-content: center; font-size: 11px; font-weight: 800; }}
.nav-item.added span, .badge.added {{ background: var(--add); color: #050505; }}
.nav-item.removed span, .badge.removed {{ background: var(--del); color: #050505; }}
.nav-item.modified span, .badge.modified {{ background: var(--chg); color: #050505; }}
main {{ padding: 18px 42px 18px 18px; overflow: hidden; }}
.diff-map {{ position: fixed; right: 12px; top: 96px; bottom: 16px; width: 20px; z-index: 20; border: 1px solid var(--border); border-radius: 999px; background: rgba(17,24,39,.88); box-shadow: 0 10px 35px rgba(0,0,0,.35); overflow: hidden; }}
.diff-map-marker {{ position: absolute; left: 3px; right: 3px; min-height: 5px; border-radius: 999px; cursor: pointer; opacity: .95; border: 1px solid rgba(0,0,0,.35); }}
.diff-map-marker:hover {{ left: 1px; right: 1px; opacity: 1; }}
.diff-map-marker.added {{ background: var(--add); }}
.diff-map-marker.removed {{ background: var(--del); }}
.diff-map-marker.modified {{ background: var(--chg); }}
.diff-map-marker.active {{ outline: 2px solid #ffffff; outline-offset: 1px; }}
.file-block {{ margin: 0 0 18px; border: 1px solid var(--border); border-radius: 16px; overflow: hidden; background: var(--panel); box-shadow: 0 12px 40px rgba(0,0,0,.25); }}
.file-head {{ display: flex; align-items: center; gap: 10px; padding: 12px 14px; background: var(--panel-2); border-bottom: 1px solid var(--border); }}
.file-head h2 {{ margin: 0; font-size: 14px; font-weight: 650; word-break: break-all; }}
.badge {{ display: inline-flex; align-items: center; border-radius: 999px; padding: 4px 9px; font-size: 11px; font-weight: 800; letter-spacing: .04em; }}
.diff-table {{ width: 100%; border-collapse: collapse; table-layout: fixed; font: 12px/1.35 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
.diff-table col.col-ln {{ width: 56px; }}
.diff-table col.col-code {{ width: calc((100% - 112px) / 2); }}
.diff-table td {{ border-bottom: 1px solid rgba(255,255,255,.04); vertical-align: top; }}
tr.skip .skip-code {{ padding: 7px 10px; color: var(--muted); text-align: center; background: #0b1020; font-style: italic; }}
.ln {{ padding: 3px 8px; color: var(--muted); text-align: right; user-select: none; background: rgba(0,0,0,.16); }}
.code {{ padding: 3px 10px; white-space: pre-wrap; word-break: break-word; }}
tr.eq .code {{ background: var(--eq); color: #d1d5db; }}
tr.ins .new {{ background: var(--add-bg); color: var(--change-text); font-weight: 700; }}
tr.ins .old {{ background: var(--blank-bg); color: #64748b; }}
tr.del .old {{ background: var(--del-bg); color: var(--change-text); font-weight: 700; }}
tr.del .new {{ background: var(--blank-bg); color: #64748b; }}
tr.chg .old {{ background: var(--del-bg); color: var(--change-text); font-weight: 700; }}
tr.chg .new {{ background: var(--chg-bg); color: var(--change-text); font-weight: 700; }}
tr.ins .ln, tr.del .ln, tr.chg .ln {{ color: #111827; font-weight: 800; }}
tr.ins .ln {{ background: var(--add-bg); }}
tr.del .ln {{ background: var(--del-bg); }}
tr.chg .ln {{ background: var(--chg-bg); }}
tr.active-change td {{ box-shadow: inset 0 0 0 2px rgba(255,255,255,.92); }}
.empty {{ padding: 40px; border: 1px solid var(--border); border-radius: 16px; background: var(--panel); color: var(--muted); }}
@media (max-width: 900px) {{ .layout {{ grid-template-columns: 1fr; }} aside {{ position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--border); }} main {{ padding-right: 18px; }} .diff-map {{ display: none; }} header {{ align-items: flex-start; flex-direction: column; }} .header-right {{ align-items: flex-start; width: 100%; gap: 10px; }} .summary {{ justify-content: flex-start; }} .change-controls {{ justify-content: flex-start; flex-wrap: wrap; }} .change-counter {{ min-width: 0; text-align: left; }} .meta {{ max-width: 100%; }} }}
</style>
</head>
<body>
<header>
  <div>
    <h1>DumpIt Diff</h1>
    <div class="meta">Old: {_html_escape(str(diff.old.source))}<br>New: {_html_escape(str(diff.new.source))}</div>
  </div>
  <div class="header-right">
    <div class="summary">
      <div class="card"><b>{len(diff.added)}</b>added</div>
      <div class="card"><b>{len(diff.removed)}</b>removed</div>
      <div class="card"><b>{len(diff.modified)}</b>modified</div>
      <div class="card"><b>{len(diff.unchanged)}</b>unchanged</div>
    </div>
    <div class="change-controls" aria-label="Change navigation">
      <div class="change-stack">
        <button id="prev-change" class="change-btn" type="button">↑ Previous change</button>
        <button id="next-change" class="change-btn" type="button">↓ Next change</button>
      </div>
      <span id="change-counter" class="change-counter">0 / 0</span>
    </div>
  </div>
</header>
<div class="layout">
  <aside>
    <input id="filter" class="search" placeholder="Filter files..." autofocus>
    <nav id="nav">{''.join(nav_items) if nav_items else '<div class="meta">No changed files.</div>'}</nav>
  </aside>
  <main id="content">{body}</main>
</div>
<div id="diff-map" class="diff-map" title="Diff map"></div>
<script>
const filter = document.getElementById('filter');
const diffMap = document.getElementById('diff-map');
const prevChangeButton = document.getElementById('prev-change');
const nextChangeButton = document.getElementById('next-change');
const changeCounter = document.getElementById('change-counter');
let changeGroups = [];
let activeChangeIndex = -1;

function visibleFileBlocks() {{
  return Array.from(document.querySelectorAll('.file-block')).filter(el => el.style.display !== 'none');
}}

function renderDiffMap() {{
  if (!diffMap) return;
  diffMap.innerHTML = '';
  const blocks = visibleFileBlocks();
  const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
  blocks.forEach(block => {{
    const marker = document.createElement('button');
    marker.type = 'button';
    marker.className = `diff-map-marker ${{block.dataset.status || ''}}`;
    marker.title = block.dataset.path || '';
    const topPct = Math.max(0, Math.min(98, (block.offsetTop / maxScroll) * 100));
    const heightPct = Math.max(1.2, Math.min(18, (block.offsetHeight / document.documentElement.scrollHeight) * 100));
    marker.style.top = `${{topPct}}%`;
    marker.style.height = `${{heightPct}}%`;
    marker.addEventListener('click', () => block.scrollIntoView({{ behavior: 'smooth', block: 'start' }}));
    diffMap.appendChild(marker);
  }});
  updateActiveDiffMarker();
}}

function updateActiveDiffMarker() {{
  if (!diffMap) return;
  const blocks = visibleFileBlocks();
  const y = window.scrollY + 120;
  let activeIndex = -1;
  for (let i = 0; i < blocks.length; i++) {{
    if (blocks[i].offsetTop <= y) activeIndex = i;
  }}
  Array.from(diffMap.children).forEach((marker, i) => marker.classList.toggle('active', i === activeIndex));
}}

function rowDocumentTop(row) {{
  return row.getBoundingClientRect().top + window.scrollY;
}}

function clearActiveChange() {{
  document.querySelectorAll('tr.active-change').forEach(row => row.classList.remove('active-change'));
}}

function updateChangeNavState() {{
  const count = changeGroups.length;
  if (prevChangeButton) prevChangeButton.disabled = count === 0;
  if (nextChangeButton) nextChangeButton.disabled = count === 0;
  if (changeCounter) changeCounter.textContent = activeChangeIndex >= 0 ? `${{activeChangeIndex + 1}} / ${{count}}` : `0 / ${{count}}`;
}}

function buildChangeGroups() {{
  clearActiveChange();
  const rows = Array.from(document.querySelectorAll('tr.ins, tr.del, tr.chg')).filter(row => {{
    const block = row.closest('.file-block');
    return block && block.style.display !== 'none';
  }});
  const groups = [];
  let current = [];
  let lastRow = null;
  let lastBlock = null;

  rows.forEach(row => {{
    const block = row.closest('.file-block');
    const sameBlock = block === lastBlock;
    const adjacent = lastRow && lastRow.nextElementSibling === row;
    if (!sameBlock || !adjacent) {{
      if (current.length) groups.push(current);
      current = [];
    }}
    current.push(row);
    lastRow = row;
    lastBlock = block;
  }});
  if (current.length) groups.push(current);

  changeGroups = groups;
  activeChangeIndex = -1;
  updateChangeNavState();
}}

function visibleChangeIndexFromViewport(direction) {{
  if (!changeGroups.length) return -1;
  const y = window.scrollY + 130;
  if (direction > 0) {{
    const nextIndex = changeGroups.findIndex(group => rowDocumentTop(group[0]) > y);
    return nextIndex >= 0 ? nextIndex : 0;
  }}
  for (let i = changeGroups.length - 1; i >= 0; i--) {{
    if (rowDocumentTop(changeGroups[i][0]) < y - 4) return i;
  }}
  return changeGroups.length - 1;
}}

function setActiveChange(index, scrollIntoView) {{
  if (!changeGroups.length) return;
  clearActiveChange();
  activeChangeIndex = Math.max(0, Math.min(changeGroups.length - 1, index));
  const group = changeGroups[activeChangeIndex];
  group.forEach(row => row.classList.add('active-change'));
  updateChangeNavState();
  if (scrollIntoView) {{
    group[0].scrollIntoView({{ behavior: 'smooth', block: 'center' }});
  }}
}}

function goToChange(direction) {{
  if (!changeGroups.length) return;
  const base = activeChangeIndex >= 0 ? activeChangeIndex : visibleChangeIndexFromViewport(direction);
  const nextIndex = activeChangeIndex >= 0
    ? (base + direction + changeGroups.length) % changeGroups.length
    : base;
  setActiveChange(nextIndex, true);
}}

filter.addEventListener('input', () => {{
  const q = filter.value.trim().toLowerCase();
  document.querySelectorAll('.nav-item, .file-block').forEach(el => {{
    const path = el.dataset.path || '';
    el.style.display = path.includes(q) ? '' : 'none';
  }});
  buildChangeGroups();
  renderDiffMap();
}});

if (prevChangeButton) prevChangeButton.addEventListener('click', () => goToChange(-1));
if (nextChangeButton) nextChangeButton.addEventListener('click', () => goToChange(1));
document.addEventListener('keydown', event => {{
  const target = event.target;
  const editing = target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(String(target.tagName || '').toUpperCase());
  if (editing) return;
  if (event.key === 'n' || event.key === 'N') {{
    event.preventDefault();
    goToChange(1);
  }} else if (event.key === 'p' || event.key === 'P') {{
    event.preventDefault();
    goToChange(-1);
  }}
}});

window.addEventListener('load', () => {{ buildChangeGroups(); renderDiffMap(); }});
window.addEventListener('resize', renderDiffMap);
window.addEventListener('scroll', updateActiveDiffMarker, {{ passive: true }});
</script>
</body>
</html>
"""



class DumpItApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DumpIt — Source Exporter")
        self._dark_mode_enabled = True
        self._theme_colors = {
            "bg": "#080C20", "panel": "#10172B", "panel_2": "#192B40",
            "fg": "#E8EEFC", "muted": "#98A9C6", "border": "#405574",
            "entry_bg": "#0B1226", "button_bg": "#142038",
            "button_active": "#233A55", "tab_bg": "#10172B",
            "accent": "#00DCE9", "select_bg": "#204561", "select_fg": "#FFFFFF",
            "magenta": "#ED39D1",
        }
        self._configure_tk_theme()

        # Base compact size
        self.geometry("980x520")
        self.minsize(800, 465)

        # State base
        self.project_dir = tk.StringVar(value=str(get_default_project_dir()))
        self.include_patterns = tk.StringVar(value=DEFAULT_INCLUDE)
        self.exclude_dirs = tk.StringVar(value=DEFAULT_EXCLUDE_DIRS)
        self.add_timestamp = tk.BooleanVar(value=False)
        self.timestamp_keep_old = tk.StringVar(value=DEFAULT_TIMESTAMP_KEEP_OLD)
        self.skip_binary = tk.BooleanVar(value=True)
        self.header_full_path = tk.BooleanVar(value=False)
        self.export_format = tk.StringVar(value=DEFAULT_EXPORT_FORMAT)
        self.export_compression = tk.StringVar(value=DEFAULT_EXPORT_COMPRESSION)
        self.cold_ascii = tk.BooleanVar(value=False)
        self.zip_level = tk.StringVar(value=DEFAULT_ZIP_LEVEL)
        self.output_file = tk.StringVar(value="")

        # Profiles
        self.profile_name = tk.StringVar(value="Default")
        self._loading_ui = False
        self._cp = configparser.ConfigParser()
        self.config_path = get_config_path()
        self._active_profile = "Default"
        self._open_profiles: list[str] = []
        self._geometry_ready = False
        self._collapsed_workspace_sections: set[str] = set()
        self._workspace_section_layout: dict[str, dict] = {}
        self._workspace_section_widgets: dict[str, tuple[ttk.Label, ttk.LabelFrame]] = {}
        self._auto_save_after_id: str | None = None
        self._auto_save_trace_tokens: list[tuple[tk.Variable, str]] = []
        self._tab_drag: dict[str, object] | None = None

        # Import settings (per profile)
        self.import_dump_file = tk.StringVar(value="")
        self.import_target_dir = tk.StringVar(value="")
        self.import_overwrite = tk.BooleanVar(value=True)
        self.import_backup = tk.BooleanVar(value=True)
        self._last_import_plan: DumpImportPlan | None = None

        # Asynchronous export runtime. Dummy applications used by legacy tests
        # do not set this flag and retain the original synchronous methods.
        self._export_async_enabled = True
        self._export_runtime: xrt.ExportJobRuntime | None = None
        self._export_runtime_after_id: str | None = None
        self._export_operation = ""
        self._export_watch_generation: int | None = None
        self._export_ui_closing = False
        self._batch_current_name = ""
        self._batch_cancel_requested = False
        self._batch_active = False
        self._watch_export_pending = False

        # Watch settings (per profile)
        self.watch_poll_ms = tk.StringVar(value="1500")
        self.watch_quiet_ms = tk.StringVar(value="1200")
        self.watch_export_on_start = tk.BooleanVar(value=True)

        # Watch runtime state
        self._watch_generation = 0
        self._watch_running = False
        self._watch_after_id: str | None = None
        self._watch_pending_export_id: str | None = None
        self._watch_export_in_progress = False
        self._watch_profile_name = ""
        self._watch_snapshot: dict[str, tuple[int, int]] = {}
        self._watch_root: Path | None = None
        self._watch_out_path: Path | None = None
        self._watch_patterns: list[str] = []
        self._watch_exclude_dirs: set[str] = set()
        self._watch_skip_binary = True
        self._watch_header_full_path = False
        self._watch_add_timestamp = False
        self._watch_timestamp_keep_old = parse_timestamp_keep_old_value(DEFAULT_TIMESTAMP_KEEP_OLD)
        self._watch_poll_interval_ms = 1500
        self._watch_quiet_period_ms = 1200
        self._watch_last_change_summary = "No changes detected yet."
        self._watch_last_export_summary = "No automatic export yet."

        # Diff state
        self.diff_old_file = tk.StringVar(value="")
        self.diff_new_file = tk.StringVar(value="")
        self.diff_output_file = tk.StringVar(value="")
        self.diff_output_format = tk.StringVar(value="patch")

        # Apply Patch state
        self.patch_file = tk.StringVar(value="")
        # One authoritative directory for both operations.
        self.patch_target_dir = self.project_dir
        self.patch_strip_level = tk.StringVar(value="1")
        self.patch_reverse = tk.BooleanVar(value=False)
        self.patch_backup = tk.BooleanVar(value=True)
        self.patch_auto_detect = tk.BooleanVar(value=True)
        self.patch_engine = tk.StringVar(value="dumpit")
        self._patch_drop_ref = None
        self._apply_patch_status_text = "No patch checked."
        self._apply_patch_log_key = ""
        self._apply_patch_log_lines: list[str] = []
        self._apply_patch_resolution: PatchOperationResolution | None = None
        self._apply_patch_reverse_receipt_path: Path | None = None
        self._apply_patch_reverse_receipt: dict[str, object] | None = None

        self._load_app_icon()
        self._build_ui()
        self._apply_non_ttk_widget_theme()
        self.patch_target_dir.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self.patch_file.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self.patch_strip_level.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self.patch_reverse.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self.patch_auto_detect.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self.patch_backup.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self.patch_engine.trace_add("write", lambda *_args: self._on_apply_patch_selection_changed())
        self._cleanup_diff_temp_html(log=True)
        self.after(250, self._enable_patch_file_drop)

        self._loading_config = True
        self._load_config()
        self._restore_workspace_section_state()
        self._loading_config = False
        self._install_auto_save_traces()
        self._ensure_output_default()
        if not self.import_target_dir.get().strip():
            self.import_target_dir.set(normalize_ui_path(self.project_dir.get()))

        self.after(0, self._apply_dynamic_min_size)

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_tk_theme(self) -> None:
        """Apply a Tk/ttk theme that follows the OS app dark-mode setting."""
        colors = getattr(self, "_theme_colors", LIGHT_THEME_COLORS)
        try:
            self.configure(bg=colors["bg"])
        except Exception:
            pass

        # Tk classic widgets inherit these defaults. ttk widgets are styled below.
        for pattern, value in (
            ("*Background", colors["bg"]),
            ("*Foreground", colors["fg"]),
            ("*Entry.Background", colors["entry_bg"]),
            ("*Entry.Foreground", colors["fg"]),
            ("*Text.Background", colors["entry_bg"]),
            ("*Text.Foreground", colors["fg"]),
            ("*Listbox.Background", colors["entry_bg"]),
            ("*Listbox.Foreground", colors["fg"]),
            ("*selectBackground", colors["select_bg"]),
            ("*selectForeground", colors["select_fg"]),
        ):
            try:
                self.option_add(pattern, value)
            except Exception:
                pass

        style = ttk.Style(self)
        self._ttk_style = style
        try:
            style.configure("TButton", padding=(5, 2))
            style.configure("TEntry", padding=(3, 1))
            style.configure("TCombobox", padding=(3, 1))
            style.configure("TCheckbutton", padding=(3, 1))
            style.configure("TRadiobutton", padding=(3, 1))
            style.configure("TNotebook.Tab", padding=(7, 3))
        except tk.TclError:
            pass

        if not getattr(self, "_dark_mode_enabled", False):
            return

        try:
            if "clam" in style.theme_names():
                style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=colors["bg"], foreground=colors["fg"], fieldbackground=colors["entry_bg"])
        style.configure("TFrame", background=colors["bg"])
        style.configure("TLabel", background=colors["bg"], foreground=colors["fg"])
        style.configure("TLabelframe", background=colors["bg"], foreground=colors["fg"], bordercolor=colors["border"], relief="solid")
        style.configure("TLabelframe.Label", background=colors["bg"], foreground=colors["fg"])
        style.configure("TButton", background=colors["button_bg"], foreground=colors["fg"],
                        bordercolor=colors["border"], lightcolor=colors["border"],
                        darkcolor=colors["border"], focusthickness=1, focuscolor=colors["accent"])
        style.configure("TMenubutton", background=colors["button_bg"], foreground=colors["fg"],
                        bordercolor=colors["border"], lightcolor=colors["border"],
                        darkcolor=colors["border"], arrowcolor=colors["accent"], padding=(7, 3))
        style.map(
            "TButton",
            background=[("active", colors["button_active"]), ("pressed", colors["button_active"]), ("disabled", colors["panel"])],
            foreground=[("disabled", colors["muted"])],
        )
        style.configure("TEntry", fieldbackground=colors["entry_bg"], foreground=colors["fg"], insertcolor=colors["fg"], bordercolor=colors["border"], lightcolor=colors["border"], darkcolor=colors["border"])
        style.map(
            "TEntry",
            fieldbackground=[("disabled", colors["panel"]), ("readonly", colors["entry_bg"])],
            foreground=[("disabled", colors["muted"])],
        )
        style.configure("TCombobox", fieldbackground=colors["entry_bg"], background=colors["button_bg"], foreground=colors["fg"], arrowcolor=colors["fg"], bordercolor=colors["border"])
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", colors["entry_bg"]), ("disabled", colors["panel"])],
            selectbackground=[("readonly", colors["entry_bg"])],
            selectforeground=[("readonly", colors["fg"])],
            foreground=[("disabled", colors["muted"])],
        )
        style.configure("TCheckbutton", background=colors["bg"], foreground=colors["fg"],
                        indicatorcolor=colors["entry_bg"], indicatorforeground=colors["bg"],
                        indicatorbackground=colors["border"])
        style.map(
            "TCheckbutton",
            background=[("active", colors["bg"]), ("disabled", colors["bg"])],
            foreground=[("disabled", colors["muted"])],
            indicatorcolor=[("selected", colors["accent"]), ("!selected", colors["entry_bg"])],
        )
        style.configure("TRadiobutton", background=colors["bg"], foreground=colors["fg"])
        style.map(
            "TRadiobutton",
            background=[("active", colors["bg"]), ("disabled", colors["bg"])],
            foreground=[("disabled", colors["muted"])],
        )
        style.configure("TNotebook", background=colors["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=colors["tab_bg"], foreground=colors["muted"], padding=(7, 3), bordercolor=colors["border"])
        style.map(
            "TNotebook.Tab",
            background=[("selected", colors["panel_2"]), ("active", colors["button_active"])],
            foreground=[("selected", colors["fg"]), ("active", colors["fg"])],
        )
        for name, accent in (("Export", colors["accent"]), ("Patch", colors["magenta"])):
            style.configure(f"{name}.TLabelframe", bordercolor=accent,
                            background=colors["bg"], relief="solid", borderwidth=1)
            style.configure(f"{name}.TLabelframe.Label", foreground=accent,
                            background=colors["bg"], font=("Segoe UI", 11, "bold"))
            style.configure(f"{name}.TButton", background=accent, foreground=colors["bg"],
                            bordercolor=accent, lightcolor=accent, darkcolor=accent,
                            padding=(18, 8), font=("Segoe UI", 10, "bold"))
            style.map(f"{name}.TButton",
                      background=[("pressed", "#A9F5F7" if name == "Export" else "#F5A3E8"),
                                  ("active", "#A9F5F7" if name == "Export" else "#F5A3E8")],
                      foreground=[("active", colors["bg"]), ("pressed", colors["bg"])])
        style.configure("ActiveProfile.TButton", foreground=colors["accent"],
                        background=colors["panel_2"], bordercolor=colors["accent"],
                        padding=(10, 5))
        style.configure("Profile.TButton", foreground=colors["muted"], padding=(10, 5))
        style.configure("ProfileClose.TButton", padding=(4, 5))
        style.configure("Status.TLabel", foreground=colors["accent"])
        for style_name in ("Vertical.TScrollbar", "Horizontal.TScrollbar", "TScrollbar"):
            style.configure(style_name, background=colors["button_bg"], troughcolor=colors["panel"], bordercolor=colors["border"], arrowcolor=colors["fg"])
            style.map(style_name, background=[("active", colors["button_active"])])

    def _apply_non_ttk_widget_theme(self) -> None:
        if not getattr(self, "_dark_mode_enabled", False):
            return
        colors = getattr(self, "_theme_colors", DARK_THEME_COLORS)

        if hasattr(self, "log"):
            try:
                self.log.configure(
                    background=colors["entry_bg"],
                    foreground=colors["fg"],
                    insertbackground=colors["fg"],
                    selectbackground=colors["select_bg"],
                    selectforeground=colors["select_fg"],
                    highlightbackground=colors["border"],
                    highlightcolor=colors["accent"],
                    borderwidth=1,
                    relief="solid",
                )
            except Exception:
                pass

        if hasattr(self, "batch_canvas"):
            try:
                self.batch_canvas.configure(
                    background=colors["bg"],
                    highlightbackground=colors["border"],
                    highlightcolor=colors["accent"],
                )
            except Exception:
                pass

    def _apply_dynamic_min_size(self) -> None:
        # Height is derived from the sections currently visible. Users may resize
        # horizontally, but do not carry a fixed minimum height from expanded mode.
        self.update_idletasks()
        saved = self._cp.get(SECTION_APP, APP_WINDOW_SIZE_KEY, fallback="")
        match = re.fullmatch(r"(\d+)x(\d+)", saved.strip())
        width = int(match.group(1)) if match else self.winfo_width()
        self.resizable(True, False)
        self._fit_workspace_height(width)
        self._geometry_ready = True

    def _fit_workspace_height(self, width: int | None = None) -> None:
        self.update_idletasks()
        req_w = max(800, self.winfo_reqwidth() + 12)
        req_h = max(180, self.winfo_reqheight() + 16)
        current_width = self.winfo_width() if width is None else width
        # Changing only WxH preserves the window's current screen position.
        self.minsize(req_w, req_h)
        self.geometry(f"{max(current_width, req_w)}x{req_h}")

    def _load_app_icon(self) -> None:
        self._app_icon = None
        self._header_icon = None
        # PyInstaller extracts --add-data assets beside __file__ in the bundle.
        candidates = [Path(__file__).resolve().parent / "dumpit.png"]
        if getattr(sys, "frozen", False):
            candidates.append(Path(sys.executable).resolve().parent / "dumpit.png")
        for path in candidates:
            if not path.is_file():
                continue
            try:
                self._app_icon = tk.PhotoImage(file=str(path))
                self.iconphoto(True, self._app_icon)
                step = max(1, (max(self._app_icon.width(), self._app_icon.height()) + 39) // 40)
                self._header_icon = self._app_icon.subsample(step, step)
                break
            except tk.TclError:
                continue

    # ---------- UI ----------
    def _build_ui(self) -> None:
        root = ttk.Frame(self, padding=(12, 8))
        root.pack(fill="both", expand=True)
        self._build_profile_bar(root)

        workspace = ttk.Frame(root)
        workspace.pack(fill="both", expand=True, pady=(6, 0))

        project = ttk.LabelFrame(workspace, text="PROJECT FOLDER", padding=(8, 5))
        project.pack(fill="x", pady=(0, 7))
        ttk.Entry(project, textvariable=self.project_dir).pack(side="left", fill="x", expand=True)
        ttk.Button(project, text="Browse…", command=self._browse_project).pack(side="left", padx=(6, 0))

        self.tab_export = ttk.Frame(workspace)
        self.tab_export.pack(fill="x", pady=(0, 7))
        self._build_export_tab(self.tab_export, {})

        self.tab_apply_patch = ttk.Frame(workspace)
        self.tab_apply_patch.pack(fill="x", pady=(0, 7))
        self._build_apply_patch_tab(self.tab_apply_patch, {})

        # Retain legacy controllers and their widgets, but do not mount them in
        # the visible layout. Existing profile/config fields remain compatible.
        legacy = ttk.Frame(root)
        self.tab_import = ttk.Frame(legacy)
        self.tab_watch = ttk.Frame(legacy)
        self.tab_batch = ttk.Frame(legacy)
        self.tab_diff = ttk.Frame(legacy)
        pad = {"padx": 4, "pady": 2}
        self._build_import_tab(self.tab_import, pad)
        self._build_watch_tab(self.tab_watch, pad)
        self._build_batch_tab(self.tab_batch, pad)
        self._build_diff_tab(self.tab_diff, pad)

        # Retain complete diagnostics without reserving any visible screen space.
        self.log = tk.Text(root, height=3, wrap="word", state="disabled")
        # Status objects remain available to internal controllers, but are not
        # mounted: the bottom status strip is intentionally removed.
        self.lbl_status = ttk.Label(root, text="READY", style="Status.TLabel")
        self.lbl_cfg = ttk.Label(root, text="")
        self._set_watch_status("Stopped")

    def _build_profile_bar(self, parent: ttk.Frame) -> None:
        bar = ttk.Frame(parent)
        bar.pack(fill="x", pady=(0, 7))
        ttk.Label(bar, text="DUMP", font=("Segoe UI", 21, "bold")).pack(side="left")
        ttk.Label(bar, text="IT", foreground=self._theme_colors["magenta"],
                  font=("Segoe UI", 21, "bold")).pack(side="left")
        ttk.Label(bar, text="Source Exporter", foreground=self._theme_colors["accent"],
                  font=("Segoe UI", 11)).pack(side="left", padx=12)
        ttk.Button(bar, text="Save", command=self._save_config).pack(side="right")
        ttk.Button(bar, text="Log", command=self._show_diagnostics).pack(side="right", padx=(0, 6))
        ttk.Button(bar, text="Reconstruct", command=self._show_reconstruct_dialog).pack(
            side="right", padx=(0, 6),
        )
        # Right-side packing is reversed visually: this places Zip2Ascii immediately
        # to the left of Reconstruct without changing the existing commands.
        self._zip2ascii_button = ttk.Button(
            bar, text="Zip2Ascii", command=self._zip2ascii,
        )
        self._zip2ascii_button.pack(side="right", padx=(0, 6))
        tabs = ttk.Frame(parent)
        tabs.pack(fill="x")
        self._tabs_canvas = tk.Canvas(tabs, height=34, highlightthickness=0,
                                      background=self._theme_colors["bg"])
        self._tabs_canvas.pack(side="top", fill="x", expand=True)
        self._tabs_scroll = ttk.Scrollbar(tabs, orient="horizontal", command=self._tabs_canvas.xview)
        self._tabs_canvas.configure(xscrollcommand=self._tabs_scroll.set)
        self._tabs_frame = ttk.Frame(self._tabs_canvas)
        self._tabs_window = self._tabs_canvas.create_window((0, 0), window=self._tabs_frame, anchor="nw")
        self._tabs_frame.bind("<Configure>", self._layout_profile_tabs)
        self._tabs_canvas.bind("<Configure>", self._layout_profile_tabs)

    def _layout_profile_tabs(self, _event=None) -> None:
        canvas = self._tabs_canvas
        frame = self._tabs_frame
        width = frame.winfo_reqwidth()
        height = max(34, frame.winfo_reqheight())
        canvas.configure(height=height, scrollregion=(0, 0, width, height))
        if width > canvas.winfo_width():
            if not self._tabs_scroll.winfo_manager():
                self._tabs_scroll.pack(side="bottom", fill="x")
        elif self._tabs_scroll.winfo_manager():
            self._tabs_scroll.pack_forget()

    def _render_profile_tabs(self) -> None:
        for widget in self._tabs_frame.winfo_children():
            widget.destroy()
        active_widget = None
        for name in self._open_profiles:
            group = ttk.Frame(self._tabs_frame)
            group.pack(side="left", padx=(0, 3))
            active = name == self._active_profile
            tab_button = ttk.Button(group, text=name, style="ActiveProfile.TButton" if active else "Profile.TButton",
                                    command=lambda n=name: self._activate_profile_tab(n))
            tab_button.pack(side="left")
            actions = ttk.Menubutton(group, text="▾", style="ProfileClose.TButton", width=2)
            actions.pack(side="left")
            menu_for_profile = tk.Menu(actions, tearoff=False)
            menu_for_profile.add_command(label="Rename profile…", command=lambda n=name: self._run_profile_action(n, "rename"))
            menu_for_profile.add_command(label="Close tab", command=lambda n=name: self._close_profile_tab(n))
            menu_for_profile.add_separator()
            menu_for_profile.add_command(
                label="Delete profile…",
                command=lambda n=name: self.after(1, lambda: self._run_profile_action(n, "delete")),
            )
            try:
                menu_for_profile.entryconfigure("Delete profile…", foreground=self._theme_colors["magenta"],
                                                activeforeground=self._theme_colors["fg"],
                                                activebackground=self._theme_colors["magenta"])
            except tk.TclError:
                pass
            actions.configure(menu=menu_for_profile)
            self._bind_profile_tab_drag(group, tab_button, name)
            if active:
                active_widget = group

        self._add_profile_button = ttk.Menubutton(self._tabs_frame, text="+", width=3)
        self._add_profile_button.pack(side="left", padx=(3, 0))
        menu = tk.Menu(self._add_profile_button, tearoff=False)
        closed = [name for name in self._get_profile_names() if name not in self._open_profiles]
        for name in closed:
            menu.add_command(label=name, command=lambda n=name: self._activate_profile_tab(n))
        if closed:
            menu.add_separator()
        menu.add_command(label="New profile…", command=self._profile_new)
        self._add_profile_button.configure(menu=menu)
        self._add_profile_menu = menu
        self.lbl_cfg.configure(text=f"Profile: {self._active_profile}")
        self._tabs_frame.update_idletasks()
        self._layout_profile_tabs()
        if active_widget is not None:
            total = max(1, self._tabs_frame.winfo_reqwidth())
            left = active_widget.winfo_x()
            right = left + active_widget.winfo_width()
            visible_left = self._tabs_canvas.canvasx(0)
            visible_right = visible_left + self._tabs_canvas.winfo_width()
            if left < visible_left:
                self._tabs_canvas.xview_moveto(left / total)
            elif right > visible_right:
                self._tabs_canvas.xview_moveto(max(0, right - self._tabs_canvas.winfo_width()) / total)

    def _run_profile_action(self, name: str, action: str) -> None:
        # A tab menu always targets its own profile, not whichever tab was active.
        if name != self._active_profile and not self._activate_profile_tab(name):
            return
        operations = {
            "rename": self._profile_rename,
            "delete": self._profile_delete,
        }
        operations[action]()

    def _bind_profile_tab_drag(self, group: ttk.Frame, tab_button: ttk.Button, name: str) -> None:
        tab_button.bind("<ButtonPress-1>", lambda e, n=name: self._on_profile_tab_press(e, n), add="+")
        tab_button.bind("<ButtonRelease-1>", self._on_profile_tab_release, add="+")

    def _on_profile_tab_press(self, event: tk.Event, name: str) -> None:
        self._tab_drag = {
            "name": name,
            "start_x_root": event.x_root,
        }

    def _on_profile_tab_release(self, event: tk.Event) -> None:
        state = self._tab_drag
        self._tab_drag = None
        if not state:
            return
        name = str(state.get("name") or "")
        start_x_root = int(state.get("start_x_root") or 0)
        if not name or abs(event.x_root - start_x_root) < 12:
            return
        target = self._tab_drop_index_from_screen(event.x_root)
        if target is None:
            return
        try:
            current = self._open_profiles.index(name)
        except ValueError:
            return
        if target > current:
            target -= 1
        target = max(0, min(target, len(self._open_profiles) - 1))
        if target == current:
            return
        self._open_profiles.pop(current)
        self._open_profiles.insert(target, name)
        self._render_profile_tabs()
        self._save_config(silent=True)
        self._log(f"Reordered tabs: {', '.join(self._open_profiles)}")

    def _tab_drop_index_from_screen(self, x_root: int) -> int | None:
        if not hasattr(self, "_tabs_canvas"):
            return None
        canvas_left = self._tabs_canvas.winfo_rootx()
        x = self._tabs_canvas.canvasx(x_root - canvas_left)
        tab_groups = [w for w in self._tabs_frame.winfo_children() if w is not getattr(self, "_add_profile_button", None)]
        if not tab_groups:
            return 0
        for idx, widget in enumerate(tab_groups):
            midpoint = widget.winfo_x() + (widget.winfo_width() / 2)
            if x < midpoint:
                return idx
        return len(tab_groups)

    def _install_auto_save_traces(self) -> None:
        variables = [
            self.project_dir,
            self.include_patterns,
            self.exclude_dirs,
            self.add_timestamp,
            self.timestamp_keep_old,
            self.skip_binary,
            self.header_full_path,
            self.export_format,
            self.export_compression,
            self.cold_ascii,
            self.zip_level,
            self.output_file,
            self.import_dump_file,
            self.import_target_dir,
            self.import_overwrite,
            self.import_backup,
            self.watch_poll_ms,
            self.watch_quiet_ms,
            self.watch_export_on_start,
            self.diff_old_file,
            self.diff_new_file,
            self.diff_output_file,
            self.diff_output_format,
            self.patch_file,
            self.patch_strip_level,
            self.patch_reverse,
            self.patch_backup,
            self.patch_auto_detect,
            self.patch_engine,
        ]
        for variable, token in self._auto_save_trace_tokens:
            try:
                variable.trace_remove("write", token)
            except Exception:
                pass
        self._auto_save_trace_tokens.clear()
        for variable in variables:
            token = variable.trace_add("write", lambda *_args: self._request_auto_save())
            self._auto_save_trace_tokens.append((variable, token))

    def _request_auto_save(self) -> None:
        if self._loading_ui or getattr(self, "_loading_config", False):
            return
        if self._auto_save_after_id is not None:
            try:
                self.after_cancel(self._auto_save_after_id)
            except Exception:
                pass
        self._auto_save_after_id = self.after(350, self._flush_auto_save)

    def _flush_auto_save(self) -> None:
        self._auto_save_after_id = None
        if self._loading_ui or getattr(self, "_loading_config", False):
            return
        self._save_config(silent=True)

    def _restore_profile_tabs(self, active: str) -> None:
        names = {name.casefold(): name for name in self._get_profile_names()}
        raw = self._cp[SECTION_APP].get(APP_OPEN_PROFILES_KEY, "")
        try:
            stored = json.loads(raw)
        except (ValueError, TypeError):
            stored = []
        self._open_profiles = []
        for name in stored if isinstance(stored, list) else []:
            canonical = names.get(name.casefold()) if isinstance(name, str) else None
            if canonical is not None and canonical not in self._open_profiles:
                self._open_profiles.append(canonical)
        if active not in self._open_profiles:
            self._open_profiles.append(active)
        self._render_profile_tabs()

    def _activate_profile_tab(self, name: str) -> bool:
        if self._loading_ui or name not in self._get_profile_names():
            return False
        old = self._active_profile
        if name == old:
            return True
        # Store the outgoing fields under the outgoing profile, before touching
        # profile_name or any shared UI variables.
        try:
            self._write_ui_to_profile(old)
        except Exception as exc:
            messagebox.showerror("Profile", str(exc))
            return False
        self.profile_name.set(name)
        self._active_profile = name
        try:
            self._apply_profile_to_ui(name)
        except Exception as exc:
            self.profile_name.set(old)
            self._active_profile = old
            self._apply_profile_to_ui(old)
            messagebox.showerror("Profile", str(exc))
            return False
        if name not in self._open_profiles:
            self._open_profiles.append(name)
        self._render_profile_tabs()
        if self._save_config(silent=True):
            self._set_workspace_status("READY")
        self._log(f"Switched profile: {name}")
        return True

    def _close_profile_tab(self, name: str) -> None:
        if name not in self._open_profiles:
            return
        if len(self._open_profiles) == 1:
            messagebox.showinfo("Profiles", "Keep at least one profile tab open.")
            return
        if name == self._active_profile:
            index = self._open_profiles.index(name)
            neighbor = self._open_profiles[index - 1] if index else self._open_profiles[1]
            if not self._activate_profile_tab(neighbor):
                return
        self._open_profiles.remove(name)
        self._render_profile_tabs()
        self._save_config(silent=True)

    def _set_workspace_status(self, text: str, error: bool = False) -> None:
        label = vars(self).get("lbl_status")
        if label is not None:
            label.configure(text=text, foreground=self._theme_colors["magenta" if error else "accent"])

    def _show_diagnostics(self) -> None:
        window = tk.Toplevel(self)
        window.title("DumpIt — Diagnostics")
        window.transient(self)
        window.geometry("760x420")
        window.configure(bg=self._theme_colors["bg"])
        panel = ttk.Frame(window, padding=8)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text=self.lbl_apply_patch_target.cget("text"),
                  justify="left", wraplength=700).pack(fill="x", pady=(0, 6))
        body = ttk.Frame(panel)
        body.pack(fill="both", expand=True)
        text = tk.Text(body, wrap="word", background=self._theme_colors["entry_bg"],
                       foreground=self._theme_colors["fg"])
        scrollbar = ttk.Scrollbar(body, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        text.insert("1.0", self.log.get("1.0", "end-1c"))
        text.configure(state="disabled")
        text.see("end")
        actions = ttk.Frame(panel)
        actions.pack(fill="x", pady=(6, 0), side="bottom", before=body)
        ttk.Button(actions, text="Copy full log", command=self._copy_full_log_to_clipboard).pack(side="left")
        ttk.Button(actions, text="Copy current patch log",
                   command=self._copy_current_apply_patch_log_to_clipboard).pack(side="left", padx=5)
        ttk.Button(actions, text="Close", command=window.destroy).pack(side="right")
        # A diagnostic snapshot and its copy commands must refer to the same selection.
        window.wait_visibility()
        window.grab_set()

    def _reconstruct_target_for_active_profile(self) -> str:
        names = self._get_profile_names()
        active = self._active_profile.strip()
        if not names or not active:
            return ""
        if active.casefold() not in {name.casefold() for name in names}:
            return ""
        return normalize_ui_path(self.project_dir.get())

    def _show_reconstruct_dialog(self) -> None:
        self.import_target_dir.set(self._reconstruct_target_for_active_profile())
        window = tk.Toplevel(self)
        window.title("DumpIt: Reconstruct Dump")
        window.transient(self)
        window.geometry("900x480")
        window.minsize(760, 400)
        window.configure(bg=self._theme_colors["bg"])
        panel = ttk.Frame(window, padding=8)
        panel.pack(fill="both", expand=True)
        actions = ttk.Frame(panel)
        actions.pack(fill="x", side="bottom", pady=(6, 0))
        ttk.Button(actions, text="Close", command=window.destroy).pack(side="right")
        self._build_import_tab(panel, {"padx": 4, "pady": 2})
        window.wait_visibility()
        window.grab_set()

    def _build_export_tab(self, parent: ttk.Frame, pad: dict) -> None:
        title = ttk.Label(parent, text="▾ EXPORT", style="Export.TLabelframe.Label", cursor="hand2")
        title.pack(fill="x")
        source = ttk.LabelFrame(parent, text="", style="Export.TLabelframe", padding=(8, 5))
        source.pack(fill="x", **pad)
        title.bind("<Button-1>", lambda _event: self._toggle_workspace_section("export", title, source))
        self._workspace_section_widgets["export"] = (title, source)
        source.columnconfigure(1, weight=1)
        row_pad = {"padx": 3, "pady": 3}
        ttk.Label(source, text="Include patterns").grid(row=0, column=0, sticky="w", **row_pad)
        ttk.Entry(source, textvariable=self.include_patterns).grid(row=0, column=1, columnspan=2, sticky="ew", **row_pad)
        ttk.Label(source, text="Exclude folders").grid(row=1, column=0, sticky="w", **row_pad)
        ttk.Entry(source, textvariable=self.exclude_dirs).grid(row=1, column=1, columnspan=2, sticky="ew", **row_pad)
        ttk.Label(source, text="Output file").grid(row=2, column=0, sticky="w", **row_pad)
        ttk.Entry(source, textvariable=self.output_file).grid(row=2, column=1, sticky="ew", **row_pad)
        ttk.Button(source, text="Choose…", command=self._choose_output).grid(row=2, column=2, sticky="e", **row_pad)
        ttk.Separator(source).grid(row=3, column=0, columnspan=3, sticky="ew", pady=(4, 5))

        bottom = ttk.Frame(source)
        bottom.grid(row=4, column=0, columnspan=3, sticky="ew", pady=2)
        selectors = ttk.Frame(bottom)
        selectors.pack(side="left")
        # The Standard/LLM renderer applies only to TXT and ZIP.
        for column, (label, variable, values, width) in enumerate((
            ("Export format", self.export_compression, EXPORT_COMPRESSION_VALUES, 8),
            ("Format", self.export_format, EXPORT_FORMAT_VALUES, 9),
            ("ZIP level", self.zip_level, tuple(str(i) for i in range(10)), 3),
        )):
            holder = ttk.Frame(selectors)
            holder.grid(row=0, column=column, sticky="nw", padx=3)
            ttk.Label(holder, text=label).pack(anchor="w")
            selector = ttk.Combobox(holder, textvariable=variable, values=values,
                                    state="readonly", width=width)
            selector.pack(anchor="w", pady=(2, 0))
            if label == "Format":
                self._export_format_control = holder
            elif label == "ZIP level":
                self._zip_level_control = holder
        self.export_compression.trace_add("write", lambda *_args: self._sync_export_compression_ui())

        options = ttk.Frame(bottom)
        options.pack(side="left", padx=(12, 4))
        ttk.Checkbutton(options, text="Timestamp", variable=self.add_timestamp,
                        command=self._suggest_output_if_default).grid(row=0, column=0, sticky="w")
        ttk.Checkbutton(options, text="Skip binary", variable=self.skip_binary).grid(row=1, column=0, sticky="w")
        keep = ttk.Frame(options)
        keep.grid(row=0, column=1, sticky="w", padx=3)
        ttk.Label(keep, text="Keep old:").pack(side="left")
        ttk.Entry(keep, textvariable=self.timestamp_keep_old, width=5).pack(side="left", padx=3)
        ttk.Checkbutton(options, text="Full path header", variable=self.header_full_path).grid(row=1, column=1, sticky="w")

        self.btn_export = ttk.Button(bottom, text="EXPORT", style="Export.TButton",
                                     command=self._export)
        self.btn_export.pack(side="right", padx=(6, 2))

        self._cold_controls = ttk.Frame(bottom)
        ttk.Checkbutton(
            self._cold_controls, text="ASCII",
            variable=self.cold_ascii,
        ).pack(anchor="w", padx=(3, 4))

        # During export the settings are replaced, not extended: APPLY PATCH
        # retains its position even when the application window has fixed height.
        self._export_settings_widgets = tuple(source.winfo_children())
        progress = ttk.Frame(source, padding=(7, 7))
        progress.grid(row=0, column=0, columnspan=3, rowspan=5, sticky="nsew")
        self._export_progress_panel = progress
        progress.columnconfigure(0, weight=1)

        self._export_phase_label = ttk.Label(progress, text="Preparing export…")
        self._export_phase_label.grid(row=0, column=0, sticky="w", pady=(0, 3))
        self._export_elapsed_label = ttk.Label(progress, text="0.0 s")
        self._export_elapsed_label.grid(row=0, column=1, sticky="e", padx=(10, 0), pady=(0, 3))

        self._export_progress_label = ttk.Label(
            progress, text="", anchor="w", justify="left",
        )
        self._export_progress_label.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        self._export_progress_bar = ttk.Progressbar(
            progress, mode="determinate", maximum=1,
        )
        self._export_progress_bar.grid(row=2, column=0, sticky="ew", pady=(0, 5))
        self.btn_export_cancel = ttk.Button(
            progress, text="Cancel", command=self._cancel_export, state="disabled",
        )
        self.btn_export_cancel.grid(row=2, column=1, sticky="e", padx=(10, 0), pady=(0, 5))

        self._export_item_label = ttk.Label(progress, text="", anchor="w", justify="left")
        self._export_item_label.grid(row=3, column=0, columnspan=2, sticky="ew")
        progress.grid_remove()
        self._sync_export_compression_ui()

    def _sync_export_compression_ui(self) -> None:
        compression = self.export_compression.get()
        for name, visible in (
            ("_export_format_control", compression != EXPORT_COMPRESSION_COLD),
            ("_zip_level_control", compression == EXPORT_COMPRESSION_ZIP),
        ):
            holder = getattr(self, name, None)
            if holder is not None:
                if visible:
                    holder.grid()
                else:
                    holder.grid_remove()
        controls = getattr(self, "_cold_controls", None)
        if controls is not None:
            if compression == EXPORT_COMPRESSION_COLD:
                controls.pack(side="left", padx=(10, 4))
            else:
                controls.pack_forget()

    def _toggle_workspace_section(self, section: str, title: ttk.Label, frame: ttk.LabelFrame) -> None:
        self._set_workspace_section_collapsed(section, section not in self._collapsed_workspace_sections)
        self._fit_workspace_height()
        self._save_config(silent=True)

    def _set_workspace_section_collapsed(self, section: str, collapsed: bool) -> None:
        title, frame = self._workspace_section_widgets[section]
        if collapsed:
            if section not in self._collapsed_workspace_sections:
                self._workspace_section_layout[section] = frame.pack_info()
                frame.pack_forget()
                self._collapsed_workspace_sections.add(section)
        elif section in self._collapsed_workspace_sections:
            frame.pack(**self._workspace_section_layout.pop(section))
            self._collapsed_workspace_sections.remove(section)
        title.configure(text=("▸ " if collapsed else "▾ ") +
                        ("EXPORT" if section == "export" else "APPLY PATCH"))

    def _restore_workspace_section_state(self) -> None:
        raw = self._cp.get(SECTION_APP, APP_COLLAPSED_SECTIONS_KEY, fallback="[]")
        try:
            saved = json.loads(raw)
        except (ValueError, TypeError):
            saved = []
        if not isinstance(saved, list):
            return
        for section in ("export", "patch"):
            if section in saved:
                self._set_workspace_section_collapsed(section, True)

    def _log(self, msg: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", msg + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _copy_full_log_to_clipboard(self) -> None:
        if not hasattr(self, "log"):
            return
        text = self.log.get("1.0", "end-1c")
        if not text.strip():
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self._log("Log copied to clipboard.")

    def _current_apply_patch_log_key(self) -> str:
        try:
            patch_value = normalize_ui_path(self.patch_file.get().strip())
        except Exception:
            patch_value = str(self.patch_file.get() or "").strip()
        try:
            target_value = normalize_ui_path(self.patch_target_dir.get().strip())
        except Exception:
            target_value = str(self.patch_target_dir.get() or "").strip()
        return "|".join(
            (
                str(self.profile_name.get() or ""),
                patch_value,
                target_value,
                str(self.patch_strip_level.get() or ""),
                str(bool(self.patch_reverse.get())),
                str(bool(self.patch_auto_detect.get())),
                str(bool(self.patch_backup.get())),
                str(self.patch_engine.get() or "dumpit"),
            )
        )

    def _reset_apply_patch_operation_log(self) -> None:
        self._apply_patch_log_key = self._current_apply_patch_log_key()
        self._apply_patch_log_lines = []

    def _on_apply_patch_selection_changed(self) -> None:
        self._apply_patch_resolution = None
        self._apply_patch_reverse_receipt_path = None
        self._apply_patch_reverse_receipt = None
        self._refresh_apply_patch_target()
        self._reset_apply_patch_operation_log()
        self._set_apply_patch_status("No patch checked.")
        if not vars(self).get("_loading_ui", False):
            self._set_workspace_status("READY")

    def _begin_apply_patch_operation_log(self, operation: str) -> None:
        self._reset_apply_patch_operation_log()
        self._append_apply_patch_log(f"Apply Patch operation: {operation}")
        self._append_apply_patch_log(f"Profile: {self.profile_name.get().strip() or 'Default'}")

    def _append_apply_patch_log(self, msg: str) -> None:
        if not hasattr(self, "_apply_patch_log_lines"):
            self._apply_patch_log_lines = []
        self._apply_patch_log_lines.append(str(msg))
        self._log(msg)

    def _copy_current_apply_patch_log_to_clipboard(self) -> None:
        current_key = self._current_apply_patch_log_key()
        if getattr(self, "_apply_patch_log_key", "") != current_key:
            self._reset_apply_patch_operation_log()

        lines = list(getattr(self, "_apply_patch_log_lines", []) or [])
        patch_value = normalize_ui_path(self.patch_file.get().strip())
        target_value = normalize_ui_path(self.patch_target_dir.get().strip())
        header = [
            "DumpIt Apply Patch log",
            f"copied_at: {datetime.now().isoformat(timespec='seconds')}",
            f"profile: {self.profile_name.get().strip() or 'Default'}",
            f"patch: {patch_value or '—'}",
            f"target: {target_value or '—'}",
            f"strip: -p{self.patch_strip_level.get().strip() or '0'}",
            f"reverse: {bool(self.patch_reverse.get())}",
            f"auto_detect: {bool(self.patch_auto_detect.get())}",
            f"engine: {self._get_patch_engine_label()}",
            "",
        ]
        if lines:
            text = "\n".join(header + lines)
        else:
            text = "\n".join(header + ["No Apply Patch operation has been run for the currently selected patch."])
        self.clipboard_clear()
        self.clipboard_append(text)
        self._log("Apply Patch log copied to clipboard.")

    # ---------- Project / Output ----------
    def _browse_project(self) -> None:
        d = filedialog.askdirectory(title="Select project folder", initialdir=self.project_dir.get() or str(get_default_project_dir()))
        if d:
            self.project_dir.set(normalize_ui_path(d))
            self._suggest_output_if_default()

    def _choose_output(self) -> None:
        root = Path(normalize_ui_path(self.project_dir.get())).resolve()
        initial = build_default_output(root, False)
        f = filedialog.asksaveasfilename(
            title="Choose output file",
            initialdir=str(root),
            initialfile=initial.name,
            defaultextension=".txt",
            filetypes=[("Text file", "*.txt"), ("All files", "*.*")]
        )
        if f:
            self.output_file.set(normalize_ui_path(f))

    def _zip2ascii(self) -> None:
        """Choose an archive and publish a COLD-ASCII dump through Export runtime."""
        if self._export_ui_closing:
            return
        runtime = self._export_runtime
        if ((runtime is not None and runtime.active) or self._batch_active):
            messagebox.showinfo("Zip2Ascii", "Another export is already active.")
            return
        try:
            initialdir = normalize_ui_path(self.project_dir.get()) or str(get_default_project_dir())
            source = filedialog.askopenfilename(
                title="Zip2Ascii: select a compressed archive",
                initialdir=initialdir,
                filetypes=[
                    ("Supported archives",
                     "*.zip *.tar *.tgz *.tar.gz *.tbz2 *.tar.bz2 *.txz *.tar.xz"),
                    ("All files", "*.*"),
                ],
            )
            if not source:
                return
            source_path = Path(normalize_ui_path(source)).resolve()
            target = filedialog.asksaveasfilename(
                title="Zip2Ascii: choose the ASCII COLD output",
                initialdir=str(source_path.parent),
                initialfile=f"{source_path.name}.cold.txt",
                defaultextension=".txt",
                filetypes=[("COLD ASCII text", "*.txt"), ("All files", "*.*")],
            )
            if not target:
                return
            job = build_zip2ascii_job(
                source_path, Path(normalize_ui_path(target)).resolve(),
            )
            self._log(f"Zip2Ascii started: {job.archive_path} -> {job.output_path}")
            self._set_workspace_status("ZIP2ASCII")
            self._start_export_job(job, "zip2ascii")
        except Exception as exc:
            self._set_workspace_status("ZIP2ASCII FAILED", error=True)
            self._log(f"Zip2Ascii failed: {exc}")
            messagebox.showerror("Zip2Ascii", str(exc))

    def _ensure_output_default(self) -> None:
        if not self.output_file.get().strip():
            root = Path(normalize_ui_path(self.project_dir.get())).resolve()
            self.output_file.set(normalize_ui_path(str(build_default_output(root, False))))

    def _suggest_output_if_default(self) -> None:
        try:
            root = Path(normalize_ui_path(self.project_dir.get())).resolve()
            current = self.output_file.get().strip()
            if not current:
                self.output_file.set(normalize_ui_path(str(build_default_output(root, False))))
                return
            curp = Path(current).resolve()
            if curp.parent == root and curp.stem.startswith(root.name):
                self.output_file.set(normalize_ui_path(str(build_default_output(root, False))))
        except Exception:
            pass

    # ---------- Export ----------
    def _preview(self) -> None:
        try:
            root = Path(normalize_ui_path(self.project_dir.get())).resolve()
            if not root.exists():
                messagebox.showerror("Error", "Project folder does not exist.")
                return

            patterns = normalize_patterns(parse_csv_list(self.include_patterns.get()))
            exclude = {x.lower() for x in parse_csv_list(self.exclude_dirs.get())}
            out = normalize_ui_path(self.output_file.get().strip())
            out_path, _, _, _ = resolve_cold_readable_export(
                root,
                out,
                self.add_timestamp.get(),
                normalize_export_format(self.export_format.get(), strict=True),
                normalize_export_compression(
                    vars(self).get("export_compression").get() if vars(self).get("export_compression") is not None else DEFAULT_EXPORT_COMPRESSION,
                    strict=True,
                ),
                cold_ascii=self.cold_ascii.get(),
            )
            exclude_files = build_output_exclude_files(out_path, self.add_timestamp.get())
            files = collect_files(root, exclude, patterns, self.skip_binary.get(), exclude_files=exclude_files)
            self._log(f"Preview: {len(files)} files will be included from: {root}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _export(self) -> None:
        if not getattr(self, "_export_async_enabled", False):
            self._export_synchronous()
            return
        if self._export_ui_closing:
            return
        runtime = self._export_runtime
        if ((runtime is not None and runtime.active) or self._batch_active):
            messagebox.showinfo("Export", "Another export is already active.")
            return
        try:
            job = self._capture_current_export_job()
            self._save_config(silent=True)
            self._set_workspace_status("EXPORTING")
            self._start_export_job(job, "manual")
        except Exception as e:
            self._log(f"Export failed: {e}")
            self._set_workspace_status("EXPORT FAILED", error=True)
            messagebox.showerror("Error", str(e))

    def _export_synchronous(self) -> None:
        try:
            self._set_workspace_status("EXPORTING")
            self._run_export(show_message=True)
            if self.lbl_status.cget("text") != "CONFIG SAVE FAILED":
                self._set_workspace_status("EXPORT COMPLETE")
        except Exception as e:
            self._log(f"Export failed: {e}")
            self._set_workspace_status("EXPORT FAILED", error=True)
            messagebox.showerror("Error", str(e))

    def _capture_current_export_job(self) -> xrt.ExportJob:
        """Capture every worker input before leaving the Tk thread."""
        root = Path(normalize_ui_path(self.project_dir.get())).resolve()
        if not root.exists():
            raise FileNotFoundError("Project folder does not exist.")
        patterns = normalize_patterns(parse_csv_list(self.include_patterns.get()))
        exclude = {x.lower() for x in parse_csv_list(self.exclude_dirs.get())}
        add_timestamp = self.add_timestamp.get()
        keep_old = self._parse_timestamp_keep_old()
        export_format = normalize_export_format(self.export_format.get(), strict=True)
        compression_var = vars(self).get("export_compression")
        level_var = vars(self).get("zip_level")
        compression = normalize_export_compression(
            compression_var.get() if compression_var is not None else DEFAULT_EXPORT_COMPRESSION,
            strict=True,
        )
        zip_level = normalize_zip_level(
            level_var.get() if level_var is not None else DEFAULT_ZIP_LEVEL,
            strict=compression == EXPORT_COMPRESSION_ZIP,
        )
        keep_cold_extension = False
        out_path, export_format, compression, keep_cold_extension = resolve_cold_readable_export(
            root,
            normalize_ui_path(self.output_file.get().strip()),
            add_timestamp,
            export_format,
            compression,
            cold_ascii=self.cold_ascii.get(),
        )
        return xrt.ExportJob(
            job_id=uuid.uuid4().hex,
            project_root=root,
            output_path=out_path,
            profile_name=(self.profile_name.get().strip() or "Default"),
            include_patterns=tuple(patterns),
            exclude_dirs=frozenset(exclude),
            exclude_files=frozenset(build_output_exclude_files(out_path, add_timestamp)),
            skip_binary=self.skip_binary.get(),
            header_full_path=self.header_full_path.get(),
            export_format=export_format,
            compression=compression,
            zip_level=zip_level,
            add_timestamp=add_timestamp,
            keep_old=keep_old,
            keep_original_extension=False,
            cold_ascii=self.cold_ascii.get() if compression == EXPORT_COMPRESSION_COLD else False,
        )

    def _capture_batch_export_job(self, name: str) -> xrt.ExportJob:
        settings = self._read_profile_settings(name)
        root, out_path, patterns, exclude_dirs, skip_binary, header_full_path, add_timestamp, keep_old, export_format = settings
        if not root.exists():
            raise FileNotFoundError(f"Project folder does not exist: {root}")
        compression, zip_level = self._read_profile_compression(name)
        section_name = self._sec_ci(self._profile_section(name)) or self._profile_section(name)
        section = self._cp[section_name]
        return xrt.ExportJob(
            job_id=uuid.uuid4().hex,
            project_root=root,
            output_path=out_path,
            profile_name=name,
            include_patterns=tuple(patterns),
            exclude_dirs=frozenset(exclude_dirs),
            exclude_files=frozenset(build_output_exclude_files(out_path, add_timestamp)),
            skip_binary=skip_binary,
            header_full_path=header_full_path,
            export_format=export_format,
            compression=compression,
            zip_level=zip_level,
            add_timestamp=add_timestamp,
            keep_old=keep_old,
            keep_original_extension=False,
            cold_ascii=(compression == EXPORT_COMPRESSION_COLD and
                        section.getboolean("cold_ascii", fallback=False)),
        )

    def _set_export_progress_visible(self, visible: bool) -> None:
        """Swap the EXPORT settings and progress views in the same grid area."""
        if visible:
            for widget in self._export_settings_widgets:
                if widget.winfo_manager() == "grid":
                    widget.grid_remove()
            self._export_progress_panel.grid()
        else:
            self._export_progress_panel.grid_remove()
            # Restore every field to the same grid cell it had before export.
            for widget in self._export_settings_widgets:
                widget.grid()
        # The window keeps a fixed height; re-fit after the swap so that
        # APPLY PATCH cannot be clipped by a larger progress view.
        if getattr(self, "_geometry_ready", False) and self.state() == "normal":
            self._fit_workspace_height()

    def _start_export_job(self, job: xrt.ExportJob, operation: str) -> xrt.ExportJobRuntime:
        current = self._export_runtime
        if ((current is not None and current.active)
                or (operation != "batch" and self._batch_active)):
            raise RuntimeError("Another export is already active.")
        runtime = xrt.ExportJobRuntime(job, _execute_export_job)
        self._export_runtime = runtime
        self._export_operation = operation
        self._export_watch_generation = (
            self._watch_generation if operation == "watch" else None
        )
        self._set_export_progress_visible(True)
        self._export_phase_label.configure(text="Preparing export…")
        self._export_elapsed_label.configure(text="0.0 s")
        self._export_progress_label.configure(text="Initializing export")
        self._export_item_label.configure(text="")
        self._export_progress_bar.configure(mode="indeterminate")
        self._export_progress_bar.start(10)
        self.btn_export_cancel.configure(state="normal")
        self.btn_export.configure(state="disabled")
        zip2ascii_button = vars(self).get("_zip2ascii_button")
        if operation == "zip2ascii" and zip2ascii_button is not None:
            zip2ascii_button.configure(state="disabled")
        self._set_batch_running(True)
        runtime.start()
        self._export_runtime_after_id = self.after(50, self._poll_export_runtime)
        return runtime

    def _cancel_export(self) -> None:
        runtime = self._export_runtime
        if runtime is None or not runtime.active:
            return
        if self._export_operation == "batch":
            self._batch_cancel_requested = True
            self._batch_queue.clear()
        if runtime.cancel():
            self.btn_export_cancel.configure(state="disabled")
            self._export_phase_label.configure(text="Cancelling…")
            self._export_progress_label.configure(text="Waiting for a safe checkpoint")

    def _poll_export_runtime(self) -> None:
        self._export_runtime_after_id = None
        runtime = self._export_runtime
        if runtime is None:
            return
        for event in runtime.drain_events():
            self._render_export_event(event)
        if runtime.done:
            self._finish_export_runtime(runtime)
            return
        self._export_runtime_after_id = self.after(50, self._poll_export_runtime)

    def _render_export_event(self, event: xrt.ExportProgressEvent) -> None:
        if event.event_type not in {
            "JOB_STARTED", "PHASE_STARTED", "PHASE_PROGRESS", "PHASE_COMPLETED",
            "JOB_COMPLETED", "JOB_CANCELLED", "JOB_FAILED",
        }:
            return
        phase = event.phase.replace("_", " ") or event.event_type.lower()
        self._export_phase_label.configure(text=phase.capitalize())
        self._export_elapsed_label.configure(text=f"{event.elapsed_seconds:.1f} s elapsed")
        if event.completed_units is not None:
            total = str(event.total_units) if event.total_units is not None else "?"
            units = f" {event.unit_name}" if event.unit_name else ""
            detail = f"{event.completed_units:,} / {total}{units}"
        else:
            detail = event.message or "Processing…"
        self._export_progress_label.configure(text=detail)
        current_item = event.current_item or (event.message if event.completed_units is not None else "")
        # Show a stable, readable pathname rather than an ever-growing status line.
        if len(current_item) > 125:
            current_item = "…" + current_item[-124:]
        self._export_item_label.configure(text=current_item)
        if event.total_units and (
            event.completed_units is not None or event.event_type == "PHASE_STARTED"
        ):
            completed = event.completed_units or 0
            self._export_progress_bar.stop()
            self._export_progress_bar.configure(
                mode="determinate", maximum=max(1, event.total_units),
                value=min(completed, event.total_units),
            )

    def _finish_export_runtime(self, runtime: xrt.ExportJobRuntime) -> None:
        if self._export_runtime is not runtime:
            return
        runtime.join()
        for event in runtime.drain_events():
            self._render_export_event(event)
        if self._export_runtime_after_id is not None:
            try:
                self.after_cancel(self._export_runtime_after_id)
            except Exception:
                pass
            self._export_runtime_after_id = None
        operation = self._export_operation
        watch_generation = self._export_watch_generation
        self._export_runtime = None
        self._export_operation = ""
        self._export_watch_generation = None
        self._export_progress_bar.stop()
        # Release the export row before showing any terminal dialog.
        self._set_export_progress_visible(False)
        self.btn_export_cancel.configure(state="disabled")
        self.btn_export.configure(state="normal")
        zip2ascii_button = vars(self).get("_zip2ascii_button")
        if operation == "zip2ascii" and zip2ascii_button is not None:
            zip2ascii_button.configure(state="normal")
        self._set_batch_running(False)
        result = runtime.result
        error = runtime.error
        state = runtime.state

        if operation == "manual":
            self._finish_manual_export(state, result, error)
        elif operation == "batch":
            self._finish_batch_export(state, result, error)
        elif operation == "watch":
            if watch_generation == self._watch_generation:
                self._finish_watch_export(state, result, error)
        elif operation == "zip2ascii":
            self._finish_zip2ascii(state, result, error)

        if (not self._export_ui_closing and self._watch_running
                and self._watch_export_pending and self._export_runtime is None
                and operation == "manual"):
            self._watch_export_pending = False
            self.after(10, self._watch_export_now)

    def _finish_zip2ascii(
        self, state: str, result: xrt.ExportResult | None, error: BaseException | None,
    ) -> None:
        if state == xrt.COMPLETED and result is not None:
            self._log(
                f"Zip2Ascii completed: {result.included} files -> {result.output_path}"
            )
            self._log_metrics(result.metrics)
            self._set_workspace_status("ZIP2ASCII COMPLETE")
            messagebox.showinfo(
                "Zip2Ascii",
                f"ASCII COLD archive created.\nFiles: {result.included}\n"
                f"Output: {result.output_path}",
            )
        elif state == xrt.CANCELLED:
            self._set_workspace_status("ZIP2ASCII CANCELLED")
            self._log("Zip2Ascii cancelled before publication; the previous output was preserved.")
        else:
            self._set_workspace_status("ZIP2ASCII FAILED", error=True)
            self._log(f"Zip2Ascii failed: {error}")
            messagebox.showerror("Zip2Ascii", str(error))

    def _finish_manual_export(
        self, state: str, result: xrt.ExportResult | None, error: BaseException | None,
    ) -> None:
        if state == xrt.COMPLETED and result is not None:
            self._save_config(silent=True)
            cleanup_msg = ""
            if result.deleted_old or result.failed_delete:
                cleanup_msg = (
                    f"; timestamp cleanup deleted {result.deleted_old}, "
                    f"failed {result.failed_delete}"
                )
            self._log(
                f"OK: exported {result.included} files -> {result.output_path} "
                f"(skipped read errors: {result.skipped}{cleanup_msg})"
            )
            self._log_metrics(result.metrics)
            if self.lbl_status.cget("text") != "CONFIG SAVE FAILED":
                self._set_workspace_status("EXPORT COMPLETE")
            extra = ""
            if result.deleted_old or result.failed_delete:
                extra = (
                    f"\nOld timestamped exports deleted: {result.deleted_old}"
                    f"\nOld timestamped exports failed to delete: {result.failed_delete}"
                )
            messagebox.showinfo(
                "Done",
                f"Export completed.\nIncluded: {result.included}\n"
                f"Skipped read errors: {result.skipped}{extra}\nOutput: {result.output_path}",
            )
        elif state == xrt.CANCELLED:
            self._set_workspace_status("EXPORT CANCELLED")
            self._log("Export cancelled before publication; the previous output was preserved.")
        else:
            self._set_workspace_status("EXPORT FAILED", error=True)
            self._log(f"Export failed: {error}")
            messagebox.showerror("Error", str(error))

    def _log_metrics(self, metrics: dict[str, object] | None) -> None:
        if not metrics:
            return
        total_ns = int(metrics.get("total_ns", 0))
        phases = [
            (name, int(value)) for name, value in metrics.items()
            if name.endswith("_ns") and name != "total_ns" and isinstance(value, (int, float))
        ]
        phases.sort(key=lambda item: item[1], reverse=True)
        dominant = ", ".join(
            f"{name[:-3]}={value / 1_000_000_000:.2f}s" for name, value in phases[:4]
        )
        self._log(f"Export metrics: total={total_ns / 1_000_000_000:.2f}s" +
                  (f"; {dominant}" if dominant else ""))

    # ---------- Profiles / Config ----------
    def _sec_ci(self, wanted: str) -> Optional[str]:
        """Return the actual section name matching wanted (case-insensitive), if any."""
        w = wanted.lower()
        for sec in self._cp.sections():
            if sec.lower() == w:
                return sec
        return None

    def _normalize_config(self) -> None:
        """Repair legacy configs: section name case, duplicated profile sections, etc."""
        # Normalize APP section casing: 'App' -> 'app'
        existing_app = self._sec_ci(SECTION_APP)
        if existing_app and existing_app != SECTION_APP:
            if SECTION_APP not in self._cp:
                self._cp[SECTION_APP] = {}
            # merge: canonical wins
            for k, v in self._cp[existing_app].items():
                if k not in self._cp[SECTION_APP]:
                    self._cp[SECTION_APP][k] = v
            self._cp.remove_section(existing_app)

        # Deduplicate profile sections that differ only by case/prefix casing
        groups: dict[str, list[str]] = {}
        for sec in list(self._cp.sections()):
            if sec.lower().startswith(PROFILE_PREFIX):
                prof = sec[len(PROFILE_PREFIX):].strip()
                key = prof.lower()
                groups.setdefault(key, []).append(sec)

        for _key, secs in groups.items():
            if len(secs) <= 1:
                continue
            # prefer canonical prefix 'profile:' if present
            primary = None
            for s in secs:
                if s.startswith(PROFILE_PREFIX):
                    primary = s
                    break
            if primary is None:
                primary = secs[0]

            for s in secs:
                if s == primary:
                    continue
                # merge: primary wins on conflicts
                for k, v in self._cp[s].items():
                    if k not in self._cp[primary]:
                        self._cp[primary][k] = v
                self._cp.remove_section(s)

    def _profile_section(self, name: str) -> str:
        return f"{PROFILE_PREFIX}{name}"

    def _get_profile_names(self) -> list[str]:
        # unique (case-insensitive), preserve first-seen casing
        by_lower: dict[str, str] = {}
        for sec in self._cp.sections():
            if sec.lower().startswith(PROFILE_PREFIX):
                raw = sec[len(PROFILE_PREFIX):].strip()
                if not raw:
                    continue
                key = raw.lower()
                by_lower.setdefault(key, raw)
        names = list(by_lower.values())
        names.sort(key=lambda x: x.lower())
        return names

    def _refresh_profile_combo(self, desired: Optional[str] = None) -> str:
        # Compatibility name for the old profile selector. No combobox is mounted.
        names = self._get_profile_names() or ["Default"]
        lookup = {name.casefold(): name for name in names}
        candidate = (desired if desired is not None else self.profile_name.get()).strip()
        selected = lookup.get(candidate.casefold(), names[0])
        self.profile_name.set(selected)
        if hasattr(self, "batch_list_frame"):
            self._refresh_batch_profile_list(prefer_config=getattr(self, "_loading_config", False))
        return selected

    def _ensure_minimum_config(self) -> None:
        # app section may come from legacy casing; normalize_config() should fix, but be safe
        if SECTION_APP not in self._cp:
            alt = self._sec_ci(SECTION_APP)
            if alt and alt in self._cp:
                self._cp[SECTION_APP] = dict(self._cp[alt])
                self._cp.remove_section(alt)
            else:
                self._cp[SECTION_APP] = {}
        if "active_profile" not in self._cp[SECTION_APP]:
            self._cp[SECTION_APP]["active_profile"] = "Default"

        # se non esistono profili, creane uno Default
        if not self._get_profile_names():
            self._cp[self._profile_section("Default")] = {
                "project_dir": str(get_default_project_dir()),
                "output_file": "",
                "include_patterns": DEFAULT_INCLUDE,
                "exclude_dirs": DEFAULT_EXCLUDE_DIRS,
                "add_timestamp": "False",
                "timestamp_keep_old": DEFAULT_TIMESTAMP_KEEP_OLD,
                "skip_binary": "True",
                "header_full_path": "False",
                "export_format": DEFAULT_EXPORT_FORMAT,
                "export_compression": DEFAULT_EXPORT_COMPRESSION,
                "cold_ascii": "False",
                "zip_level": DEFAULT_ZIP_LEVEL,
                "import_dump_file": "",
                "import_target_dir": "",
                "import_overwrite": "True",
                "import_backup": "True",
                "watch_poll_ms": "1500",
                "watch_quiet_ms": "1200",
                "watch_export_on_start": "True",
                "patch_file": "",
                "patch_target_dir": "",
                "patch_strip_level": "1",
                "patch_reverse": "False",
                "patch_backup": "True",
                "patch_auto_detect": "True",
            }

    # ---------- Batch selection persistence ----------
    def _has_saved_batch_selection(self) -> bool:
        try:
            return self._cp.has_option(SECTION_APP, APP_BATCH_SELECTED_KEY)
        except Exception:
            return False

    def _get_batch_selection_from_config(self) -> Set[str]:
        try:
            raw = self._cp.get(SECTION_APP, APP_BATCH_SELECTED_KEY, fallback="") or ""
        except Exception:
            raw = ""
        return {x.strip().lower() for x in raw.split(",") if x.strip()}

    def _store_batch_selection_to_config(self) -> None:
        # Only touch the app section; do NOT auto-save profiles here.
        if SECTION_APP not in self._cp:
            self._cp[SECTION_APP] = {}
        sel = self._get_selected_batch_profiles()
        self._cp[SECTION_APP][APP_BATCH_SELECTED_KEY] = ",".join(sel)

    def _on_batch_selection_changed(self) -> None:
        # Persist selection for next run (written to disk on close/export/save)
        self._store_batch_selection_to_config()
        if hasattr(self, "lbl_batch_status"):
            try:
                total = len(self._get_profile_names())
                sel = len(self._get_selected_batch_profiles())
                self.lbl_batch_status.configure(text=f"{total} profiles — selected {sel}")
            except Exception:
                pass
        if hasattr(self, "lbl_apply_patch_target"):
            try:
                self._refresh_apply_patch_target()
            except Exception:
                pass

    def _apply_profile_to_ui(self, name: str) -> None:
        # section may exist with different casing
        sec = self._profile_section(name)
        sec_real = self._sec_ci(sec) or sec
        if sec_real not in self._cp:
            # fallback: crea dal default
            self._cp[sec_real] = {
                "project_dir": str(get_default_project_dir()),
                "output_file": "",
                "include_patterns": DEFAULT_INCLUDE,
                "exclude_dirs": DEFAULT_EXCLUDE_DIRS,
                "add_timestamp": "False",
                "timestamp_keep_old": DEFAULT_TIMESTAMP_KEEP_OLD,
                "skip_binary": "True",
                "header_full_path": "False",
                "export_format": DEFAULT_EXPORT_FORMAT,
                "export_compression": DEFAULT_EXPORT_COMPRESSION,
                "cold_ascii": "False",
                "zip_level": DEFAULT_ZIP_LEVEL,
                "import_dump_file": "",
                "import_target_dir": "",
                "import_overwrite": "True",
                "import_backup": "True",
                "watch_poll_ms": "1500",
                "watch_quiet_ms": "1200",
                "watch_export_on_start": "True",
                "patch_file": "",
                "patch_target_dir": "",
                "patch_strip_level": "1",
                "patch_reverse": "False",
                "patch_backup": "True",
                "patch_auto_detect": "True",
            }

        s = self._cp[sec_real]
        self._loading_ui = True
        try:
            # NB: project_dir e output_file SONO parte del profilo
            self.project_dir.set(normalize_ui_path(s.get("project_dir", self.project_dir.get())))

            self.include_patterns.set(s.get("include_patterns", DEFAULT_INCLUDE))
            self.exclude_dirs.set(s.get("exclude_dirs", DEFAULT_EXCLUDE_DIRS))
            self.add_timestamp.set(s.getboolean("add_timestamp", fallback=False))
            self.timestamp_keep_old.set(s.get("timestamp_keep_old", DEFAULT_TIMESTAMP_KEEP_OLD))
            self.skip_binary.set(s.getboolean("skip_binary", fallback=True))
            self.header_full_path.set(s.getboolean("header_full_path", fallback=False))
            self.export_format.set(normalize_export_format(s.get("export_format", DEFAULT_EXPORT_FORMAT)))
            compression_var = vars(self).get("export_compression")
            level_var = vars(self).get("zip_level")
            if compression_var is not None:
                compression_var.set(normalize_export_compression(s.get("export_compression", DEFAULT_EXPORT_COMPRESSION)))
            self.cold_ascii.set(s.getboolean("cold_ascii", fallback=False))
            if level_var is not None:
                level_var.set(str(normalize_zip_level(s.get("zip_level", s.get("xz_level", DEFAULT_ZIP_LEVEL)))))

            self.output_file.set(normalize_ui_path(s.get("output_file", "")))
            self.import_dump_file.set(normalize_ui_path(s.get("import_dump_file", "")))
            import_target = normalize_ui_path(s.get("import_target_dir", ""))
            self.import_target_dir.set(import_target or normalize_ui_path(self.project_dir.get()))
            self.import_overwrite.set(s.getboolean("import_overwrite", fallback=True))
            self.import_backup.set(s.getboolean("import_backup", fallback=True))
            self.watch_poll_ms.set(s.get("watch_poll_ms", "1500"))
            self.watch_quiet_ms.set(s.get("watch_quiet_ms", "1200"))
            self.watch_export_on_start.set(s.getboolean("watch_export_on_start", fallback=True))

            self.patch_file.set(normalize_ui_path(s.get("patch_file", "")))
            # Ignore a legacy independent patch_target_dir: project_dir is authoritative.
            self.patch_target_dir.set(normalize_ui_path(self.project_dir.get()))
            self.patch_strip_level.set(s.get("patch_strip_level", "1"))
            self.patch_reverse.set(s.getboolean("patch_reverse", fallback=False))
            self.patch_backup.set(s.getboolean("patch_backup", fallback=True))
            self.patch_auto_detect.set(s.getboolean("patch_auto_detect", fallback=True))
            self.patch_engine.set(self._normalize_patch_engine(s.get("patch_engine", "dumpit")))

            # Se il profilo non ha output_file, calcolane uno di default per quella project_dir
            self._ensure_output_default()
        finally:
            self._loading_ui = False

    def _write_ui_to_profile(self, name: str) -> None:
        sec = self._profile_section(name)
        sec_real = self._sec_ci(sec) or sec
        if sec_real not in self._cp:
            self._cp[sec_real] = {}

        # project/output per profilo
        self._cp[sec_real]["project_dir"] = normalize_ui_path(self.project_dir.get())
        self._cp[sec_real]["output_file"] = normalize_ui_path(self.output_file.get())
        self._cp[sec_real]["import_dump_file"] = normalize_ui_path(self.import_dump_file.get())
        self._cp[sec_real]["import_target_dir"] = normalize_ui_path(self.import_target_dir.get())
        self._cp[sec_real]["import_overwrite"] = str(self.import_overwrite.get())
        self._cp[sec_real]["import_backup"] = str(self.import_backup.get())

        self._cp[sec_real]["include_patterns"] = self.include_patterns.get()
        self._cp[sec_real]["exclude_dirs"] = self.exclude_dirs.get()
        self._cp[sec_real]["add_timestamp"] = str(self.add_timestamp.get())
        self._cp[sec_real]["timestamp_keep_old"] = self.timestamp_keep_old.get().strip() or DEFAULT_TIMESTAMP_KEEP_OLD
        self._cp[sec_real]["skip_binary"] = str(self.skip_binary.get())
        self._cp[sec_real]["header_full_path"] = str(self.header_full_path.get())
        self._cp[sec_real]["export_format"] = normalize_export_format(self.export_format.get())
        compression_var = vars(self).get("export_compression")
        level_var = vars(self).get("zip_level")
        self._cp[sec_real]["export_compression"] = normalize_export_compression(
            compression_var.get() if compression_var is not None else DEFAULT_EXPORT_COMPRESSION
        )
        self._cp[sec_real].pop("cold_keep_extension", None)
        self._cp[sec_real].pop("cold_readable_txt", None)
        self._cp[sec_real]["cold_ascii"] = str(self.cold_ascii.get())
        self._cp[sec_real].pop("cold_level", None)
        self._cp[sec_real]["zip_level"] = str(normalize_zip_level(
            level_var.get() if level_var is not None else DEFAULT_ZIP_LEVEL,
            strict=self._cp[sec_real]["export_compression"] == EXPORT_COMPRESSION_ZIP,
        ))
        self._cp[sec_real].pop("xz_level", None)
        self._cp[sec_real]["watch_poll_ms"] = self.watch_poll_ms.get().strip()
        self._cp[sec_real]["watch_quiet_ms"] = self.watch_quiet_ms.get().strip()
        self._cp[sec_real]["watch_export_on_start"] = str(self.watch_export_on_start.get())

        self._cp[sec_real]["patch_file"] = normalize_ui_path(self.patch_file.get())
        # Keep the legacy key for older versions, but never persist a separate target.
        self._cp[sec_real]["patch_target_dir"] = normalize_ui_path(self.project_dir.get())
        self._cp[sec_real]["patch_strip_level"] = (self.patch_strip_level.get() or "1").strip() or "1"
        self._cp[sec_real]["patch_reverse"] = str(self.patch_reverse.get())
        self._cp[sec_real]["patch_backup"] = str(self.patch_backup.get())
        self._cp[sec_real]["patch_auto_detect"] = str(self.patch_auto_detect.get())
        self._cp[sec_real]["patch_engine"] = self._normalize_patch_engine(self.patch_engine.get())

    def _load_config(self) -> None:
        # carica ini
        if self.config_path.exists():
            try:
                self._cp.read(self.config_path, encoding="utf-8")
            except Exception:
                self._cp = configparser.ConfigParser()

        # ripara config legacy (casing/duplicati)
        self._normalize_config()

        self._ensure_minimum_config()

        # active profile
        active = (self._cp[SECTION_APP].get("active_profile", "Default") or "Default").strip()

        # refresh + ensure selection is valid, then apply
        selected = self._refresh_profile_combo(desired=active)
        self._apply_profile_to_ui(selected)
        self._active_profile = selected
        self._restore_profile_tabs(selected)

        # After loading config and profiles, rebuild batch list preferring saved selection
        if hasattr(self, "batch_list_frame"):
            try:
                self._refresh_batch_profile_list(prefer_config=True)
            except Exception:
                pass

        self._log(f"Loaded config: {self.config_path}")

    def _save_config(self, silent: bool = False) -> bool:
        temporary = None
        try:
            self._ensure_minimum_config()
            try:
                self._store_batch_selection_to_config()
            except Exception:
                pass
            current = self.profile_name.get().strip() or "Default"
            self._write_ui_to_profile(current)
            self._cp[SECTION_APP]["active_profile"] = current
            self._cp[SECTION_APP][APP_COLLAPSED_SECTIONS_KEY] = json.dumps(
                sorted(self._collapsed_workspace_sections))
            if self._geometry_ready and self.state() == "normal":
                # Persist dimensions only: no +X+Y position suffix.
                self._cp[SECTION_APP][APP_WINDOW_SIZE_KEY] = f"{self.winfo_width()}x{self.winfo_height()}"
            if "_open_profiles" in vars(self):
                self._cp[SECTION_APP][APP_OPEN_PROFILES_KEY] = json.dumps(self._open_profiles, ensure_ascii=False)

            ensure_parent_dir(self.config_path)
            # Replace only after a complete write, so an interrupted save does not truncate the INI.
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                             dir=self.config_path.parent, prefix=".dumpit-",
                                             suffix=".tmp", delete=False) as f:
                temporary = Path(f.name)
                self._cp.write(f)
            os.replace(temporary, self.config_path)
            if not silent:
                self._log(f"Saved config: {self.config_path}")
                self._set_workspace_status("PROFILE SAVED")
            return True
        except Exception as e:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
            self._log(f"Config save failed: {e}")
            self._set_workspace_status("CONFIG SAVE FAILED", error=True)
            if not silent:
                messagebox.showerror("Error", str(e))
            return False

    def _on_profile_selected(self, _evt=None) -> None:
        # Retained for old callers. Tab activation is synchronous.
        new = self.profile_name.get().strip() or "Default"
        self.profile_name.set(self._active_profile)
        self._activate_profile_tab(new)

    def _profile_new(self) -> None:
        name = sanitize_profile_name(simpledialog.askstring("New profile", "Profile name:", parent=self) or "")
        if not name:
            return
        sec = self._profile_section(name)
        if (self._sec_ci(sec) or sec) in self._cp:
            messagebox.showerror("Error", f"Profile already exists: {name}")
            return

        base = self._active_profile
        try:
            self._write_ui_to_profile(base)
        except Exception as exc:
            messagebox.showerror("Profile", str(exc))
            return
        base_sec = self._sec_ci(self._profile_section(base)) or self._profile_section(base)
        self._cp[sec] = dict(self._cp[base_sec])
        self._cp[sec]["patch_file"] = ""
        if not self._activate_profile_tab(name):
            self._cp.remove_section(sec)
            return
        self._refresh_batch_profile_list()
        self._save_config(silent=True)
        self._log(f"Created profile: {name}")

    def _profile_rename(self) -> None:
        old = self._active_profile
        new = sanitize_profile_name(simpledialog.askstring("Rename profile", f"New name for '{old}':", parent=self) or "")
        if not new or new == old:
            return
        old_sec = self._sec_ci(self._profile_section(old)) or self._profile_section(old)
        new_sec = self._profile_section(new)
        if (self._sec_ci(new_sec) or new_sec) in self._cp:
            messagebox.showerror("Error", f"Profile already exists: {new}")
            return
        try:
            self._write_ui_to_profile(old)
        except Exception as exc:
            messagebox.showerror("Profile", str(exc))
            return
        self._cp[new_sec] = dict(self._cp[old_sec])
        self._cp.remove_section(old_sec)
        self._open_profiles = [new if n == old else n for n in self._open_profiles]
        self.profile_name.set(new)
        self._active_profile = new
        self._on_apply_patch_selection_changed()
        self._refresh_batch_profile_list()
        self._render_profile_tabs()
        self._save_config(silent=True)
        self._log(f"Renamed profile: {old} -> {new}")

    def _profile_delete(self) -> None:
        name = self._active_profile
        names = self._get_profile_names()
        if len(names) <= 1:
            messagebox.showerror("Error", "You cannot delete the last profile.")
            return
        if not messagebox.askyesno("Delete profile", f"Delete profile '{name}'?"):
            return
        replacement = next((n for n in self._open_profiles if n != name),
                           next(n for n in names if n != name))
        if not self._activate_profile_tab(replacement):
            return
        sec = self._sec_ci(self._profile_section(name)) or self._profile_section(name)
        self._cp.remove_section(sec)
        self._open_profiles = [n for n in self._open_profiles if n != name]
        self._refresh_batch_profile_list()
        self._render_profile_tabs()
        self._save_config(silent=True)
        self._log(f"Deleted profile: {name}")

    def _reset_defaults(self) -> None:
        # resetta SOLO i campi della UI (poi "Save" per salvarli nel profilo selezionato)
        self.include_patterns.set(DEFAULT_INCLUDE)
        self.exclude_dirs.set(DEFAULT_EXCLUDE_DIRS)
        self.add_timestamp.set(False)
        self.timestamp_keep_old.set(DEFAULT_TIMESTAMP_KEEP_OLD)
        self.skip_binary.set(True)
        self.header_full_path.set(False)
        self.export_format.set(DEFAULT_EXPORT_FORMAT)
        self.export_compression.set(DEFAULT_EXPORT_COMPRESSION)
        self.cold_ascii.set(False)
        self.zip_level.set(DEFAULT_ZIP_LEVEL)
        self.output_file.set("")
        self.import_dump_file.set("")
        self.import_target_dir.set(normalize_ui_path(self.project_dir.get()))
        self.import_overwrite.set(True)
        self.import_backup.set(True)
        self.watch_poll_ms.set("1500")
        self.watch_quiet_ms.set("1200")
        self.watch_export_on_start.set(True)
        self.patch_file.set("")
        self.patch_target_dir.set(normalize_ui_path(self.project_dir.get()))
        self.patch_strip_level.set("1")
        self.patch_reverse.set(False)
        self.patch_backup.set(True)
        self.patch_auto_detect.set(True)
        self.patch_engine.set("dumpit")
        self._ensure_output_default()
        self._log("Reset to defaults (not saved yet).")

    def _on_close(self) -> None:
        if getattr(self, "_export_async_enabled", False):
            self._export_ui_closing = True
            self._watch_export_pending = False
            self._batch_queue.clear()
            self._batch_active = False
            if self._export_runtime_after_id is not None:
                try:
                    self.after_cancel(self._export_runtime_after_id)
                except Exception:
                    pass
                self._export_runtime_after_id = None
        self._watch_stop(log=False)
        runtime = getattr(self, "_export_runtime", None)
        if runtime is not None and runtime.active:
            runtime.cancel()
        if runtime is not None:
            # Closing is the only intentional blocking wait. The worker is
            # non-daemon and must reach a checkpoint before Tk is destroyed.
            runtime.join()
        # persist batch selection
        try:
            self._store_batch_selection_to_config()
        except Exception:
            pass
        if not self._save_config(silent=True):
            if not messagebox.askyesno("Save failed", "Configuration could not be saved. Exit anyway?"):
                return
        self._close_import_plan(getattr(self, "_last_import_plan", None))
        self._cleanup_diff_temp_html(log=True)
        self.destroy()

    def _cleanup_diff_temp_html(self, log: bool = False) -> None:
        deleted, failed = cleanup_diff_temp_html_files()
        if log and (deleted or failed):
            suffix = f" (failed: {failed})" if failed else ""
            self._log(f"Diff temp cleanup: deleted {deleted} HTML file(s){suffix}")

    # ---------- Diff UI / Runner ----------
    def _build_diff_tab(self, parent: ttk.Frame, pad: dict) -> None:
        info = ttk.LabelFrame(parent, text="Dump diff")
        info.pack(fill="both", expand=True, **pad)

        desc = ttk.Label(
            info,
            text=(
                "Select two DumpIt export files. The visual diff opens as a local HTML page. "
                "The delta export can be written as human-readable .txt or unified .patch."
            ),
            wraplength=800,
            justify="left",
        )
        desc.pack(fill="x", padx=4, pady=(2, 1))

        old_frame = ttk.LabelFrame(info, text="Old dump")
        old_frame.pack(fill="x", padx=4, pady=3)
        ttk.Entry(old_frame, textvariable=self.diff_old_file).pack(side="left", fill="x", expand=True, padx=4, pady=3)
        ttk.Button(old_frame, text="Browse…", command=lambda: self._browse_diff_dump(self.diff_old_file, "Select old dump")).pack(side="left", padx=4, pady=3)

        new_frame = ttk.LabelFrame(info, text="New dump")
        new_frame.pack(fill="x", padx=4, pady=3)
        ttk.Entry(new_frame, textvariable=self.diff_new_file).pack(side="left", fill="x", expand=True, padx=4, pady=3)
        ttk.Button(new_frame, text="Browse…", command=lambda: self._browse_diff_dump(self.diff_new_file, "Select new dump")).pack(side="left", padx=4, pady=3)

        output_frame = ttk.LabelFrame(info, text="Delta file")
        output_frame.pack(fill="x", padx=4, pady=3)
        ttk.Entry(output_frame, textvariable=self.diff_output_file).pack(side="left", fill="x", expand=True, padx=4, pady=3)
        ttk.Button(output_frame, text="Choose…", command=self._choose_diff_output).pack(side="left", padx=4, pady=3)

        options = ttk.Frame(info)
        options.pack(fill="x", padx=4, pady=3)
        ttk.Label(options, text="Format:").pack(side="left", padx=(0, 3))
        ttk.Radiobutton(options, text=".patch", value="patch", variable=self.diff_output_format, command=self._update_diff_output_extension).pack(side="left", padx=4)
        ttk.Radiobutton(options, text=".txt", value="txt", variable=self.diff_output_format, command=self._update_diff_output_extension).pack(side="left", padx=4)

        actions = ttk.Frame(info)
        actions.pack(fill="x", padx=4, pady=3)
        ttk.Button(actions, text="Open visual diff", command=self._open_visual_diff).pack(side="left", padx=4)
        ttk.Button(actions, text="Save delta file", command=self._save_delta_file).pack(side="left", padx=4)

        details = ttk.LabelFrame(info, text="Status")
        details.pack(fill="both", expand=True, padx=4, pady=(3, 5))
        self.lbl_diff_status = ttk.Label(details, text="No diff loaded.", wraplength=800, justify="left")
        self.lbl_diff_status.pack(fill="x", padx=4, pady=3)

    def _browse_diff_dump(self, target: tk.StringVar, title: str) -> None:
        initialdir = str(get_default_project_dir())
        current = target.get().strip()
        if current:
            try:
                initialdir = str(Path(normalize_ui_path(current)).resolve().parent)
            except Exception:
                pass

        f = filedialog.askopenfilename(
            title=title,
            initialdir=initialdir,
            filetypes=[("DumpIt dumps", "*.txt *.dump *.txt.zip *.dump.zip *.txt.xz *.dump.xz *.cold *.txt.cold *.dump.cold"), ("ZIP archives", "*.zip"), ("Legacy XZ archives", "*.xz"), ("Patch files", "*.patch"), ("All files", "*.*")],
        )
        if f:
            target.set(normalize_ui_path(f))
            self._suggest_diff_output_if_empty()

    def _get_diff_paths(self) -> tuple[Path, Path]:
        old_raw = normalize_ui_path(self.diff_old_file.get().strip())
        new_raw = normalize_ui_path(self.diff_new_file.get().strip())
        if not old_raw or not new_raw:
            raise ValueError("Select both dump files.")
        old_path = Path(old_raw).resolve()
        new_path = Path(new_raw).resolve()
        if not old_path.exists():
            raise FileNotFoundError(f"Old dump does not exist: {old_path}")
        if not new_path.exists():
            raise FileNotFoundError(f"New dump does not exist: {new_path}")
        if old_path == new_path:
            raise ValueError("Select two different dump files.")
        return old_path, new_path

    def _load_current_diff(self) -> DumpDiffResult:
        old_path, new_path = self._get_diff_paths()
        diff = load_dump_diff(old_path, new_path)
        self._set_diff_status(diff)
        return diff

    def _set_diff_status(self, diff: DumpDiffResult) -> None:
        text = (
            f"Compared {len(diff.old.files)} old files against {len(diff.new.files)} new files. "
            f"Added {len(diff.added)}, removed {len(diff.removed)}, modified {len(diff.modified)}, unchanged {len(diff.unchanged)}."
        )
        self.lbl_diff_status.configure(text=text)

    def _suggest_diff_output_if_empty(self) -> None:
        if self.diff_output_file.get().strip():
            return
        try:
            old_path, new_path = self._get_diff_paths()
        except Exception:
            return
        ext = ".patch" if self.diff_output_format.get() == "patch" else ".txt"
        base = f"{old_path.stem}_to_{new_path.stem}_delta{ext}"
        self.diff_output_file.set(normalize_ui_path(str(new_path.with_name(base))))

    def _update_diff_output_extension(self) -> None:
        current = self.diff_output_file.get().strip()
        if not current:
            self._suggest_diff_output_if_empty()
            return
        ext = ".patch" if self.diff_output_format.get() == "patch" else ".txt"
        try:
            p = Path(normalize_ui_path(current))
            self.diff_output_file.set(normalize_ui_path(str(p.with_suffix(ext))))
        except Exception:
            pass

    def _choose_diff_output(self) -> None:
        self._suggest_diff_output_if_empty()
        ext = ".patch" if self.diff_output_format.get() == "patch" else ".txt"
        current = self.diff_output_file.get().strip()
        initialdir = str(get_default_project_dir())
        initialfile = f"dumpit_delta{ext}"
        if current:
            try:
                curp = Path(normalize_ui_path(current)).resolve()
                initialdir = str(curp.parent)
                initialfile = curp.name
            except Exception:
                pass

        f = filedialog.asksaveasfilename(
            title="Choose delta file",
            initialdir=initialdir,
            initialfile=initialfile,
            defaultextension=ext,
            filetypes=[("Patch file", "*.patch"), ("Text file", "*.txt"), ("All files", "*.*")],
        )
        if f:
            self.diff_output_file.set(normalize_ui_path(f))
            suffix = Path(f).suffix.lower()
            if suffix == ".txt":
                self.diff_output_format.set("txt")
            elif suffix == ".patch":
                self.diff_output_format.set("patch")

    def _open_visual_diff(self) -> None:
        diff = None
        try:
            self._cleanup_diff_temp_html(log=True)
            diff = self._load_current_diff()
            html = build_delta_html(diff)
            out_dir = get_diff_temp_dir()
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / f"{DIFF_TEMP_HTML_PREFIX}{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}{DIFF_TEMP_HTML_SUFFIX}"
            out_path.write_text(html, encoding="utf-8")
            webbrowser.open(out_path.as_uri())
            self._log(f"Diff HTML opened: {out_path}")
        except Exception as e:
            messagebox.showerror("Diff", str(e))
        finally:
            if diff is not None:
                diff.close()

    def _save_delta_file(self) -> None:
        diff = None
        try:
            diff = self._load_current_diff()
            self._suggest_diff_output_if_empty()
            out_raw = normalize_ui_path(self.diff_output_file.get().strip())
            if not out_raw:
                self._choose_diff_output()
                out_raw = normalize_ui_path(self.diff_output_file.get().strip())
            if not out_raw:
                return

            out_path = Path(out_raw).resolve()
            fmt = self.diff_output_format.get()
            content = build_unified_patch(diff) if fmt == "patch" else build_delta_text(diff)
            ensure_parent_dir(out_path)
            out_path.write_text(content, encoding="utf-8")
            self._log(f"Diff delta saved: {out_path}")
            messagebox.showinfo("Diff", f"Delta saved.\nOutput: {out_path}")
        except Exception as e:
            messagebox.showerror("Diff", str(e))
        finally:
            if diff is not None:
                diff.close()


    # ---------- Apply Patch UI / Runner ----------
    def _build_apply_patch_tab(self, parent: ttk.Frame, pad: dict) -> None:
        title = ttk.Label(parent, text="▾ APPLY PATCH", style="Patch.TLabelframe.Label", cursor="hand2")
        title.pack(fill="x")
        info = ttk.LabelFrame(parent, text="", style="Patch.TLabelframe", padding=(8, 5))
        info.pack(fill="x", **pad)
        title.bind("<Button-1>", lambda _event: self._toggle_workspace_section("patch", title, info))
        self._workspace_section_widgets["patch"] = (title, info)
        patch_row = ttk.Frame(info)
        patch_row.pack(fill="x", pady=3)
        ttk.Label(patch_row, text="Patch file").pack(side="left", padx=(3, 10))
        ttk.Entry(patch_row, textvariable=self.patch_file).pack(side="left", fill="x", expand=True)
        ttk.Button(patch_row, text="Browse…", command=self._browse_patch_file).pack(side="left", padx=(6, 0))
        ttk.Separator(info).pack(fill="x", pady=5)

        bottom = ttk.Frame(info)
        bottom.pack(fill="x", pady=2)
        engine = ttk.Frame(bottom)
        engine.pack(side="left")
        ttk.Label(engine, text="Engine").grid(row=0, column=0, sticky="w", padx=3)
        ttk.Combobox(engine, textvariable=self.patch_engine, values=("dumpit", "git"),
                     state="readonly", width=9).grid(row=1, column=0, sticky="w", padx=3, pady=(2, 0))
        ttk.Label(engine, text="Strip (-p)").grid(row=0, column=1, sticky="w", padx=3)
        ttk.Entry(engine, textvariable=self.patch_strip_level, width=5).grid(row=1, column=1, sticky="w", padx=3, pady=(2, 0))
        options = ttk.Frame(bottom)
        options.pack(side="left", padx=(12, 4))
        ttk.Checkbutton(options, text="Auto-detect", variable=self.patch_auto_detect).grid(row=0, column=0, sticky="w")
        ttk.Checkbutton(options, text="Reverse (-R)", variable=self.patch_reverse).grid(row=0, column=1, sticky="w")
        ttk.Checkbutton(options, text="Backup touched files", variable=self.patch_backup).grid(row=1, column=0, columnspan=2, sticky="w")
        ttk.Button(bottom, text="APPLY PATCH", style="Patch.TButton",
                   command=lambda: self._apply_patch_to_target(dry_run=False)).pack(side="right", padx=(6, 2))
        ttk.Button(bottom, text="PREVIEW", command=self._preview_patch_changes).pack(
            side="right", padx=(6, 0)
        )

        # Existing resolution methods update this diagnostic label, not a second
        # editable target field. Actual mapping is still shown before Apply.
        self.lbl_apply_patch_target = ttk.Label(info, text="No target loaded.", justify="left")
        self._refresh_apply_patch_target()

    def _browse_patch_file(self) -> None:
        initialdir = str(get_default_project_dir())
        current = normalize_ui_path(self.patch_file.get().strip())
        if current:
            try:
                initialdir = str(Path(current).resolve().parent)
            except Exception:
                pass

        f = filedialog.askopenfilename(
            title="Select patch file",
            initialdir=initialdir,
            filetypes=[("Patch files", "*.patch *.diff"), ("All files", "*.*")],
        )
        if f:
            self.patch_file.set(normalize_ui_path(f))

    def _browse_patch_target_dir(self) -> None:
        initialdir = normalize_ui_path(self.patch_target_dir.get().strip()) or normalize_ui_path(self.project_dir.get()) or str(get_default_project_dir())
        d = filedialog.askdirectory(title="Select target folder", initialdir=initialdir)
        if d:
            self.patch_target_dir.set(normalize_ui_path(d))
            self._refresh_apply_patch_target()

    def _set_patch_target_to_current_project(self, log: bool = False) -> None:
        target = normalize_ui_path(self.project_dir.get().strip()) or str(get_default_project_dir())
        self.patch_target_dir.set(target)
        self._refresh_apply_patch_target()
        if log:
            self._log(f"Apply Patch target set to current project: {target}")

    def _handle_patch_file_drop(self, paths: list[str]) -> None:
        for raw in paths:
            try:
                p = Path(normalize_ui_path(raw)).resolve()
            except Exception:
                continue
            if p.is_file() and p.suffix.lower() in {".patch", ".diff"}:
                self.patch_file.set(normalize_ui_path(str(p)))
                self._log(f"Patch file selected by drop: {p}")
                return
            if p.is_dir():
                if messagebox.askyesno("Change project folder",
                                       f"Use this folder for both Export and Apply Patch?\n\n{p}"):
                    self.project_dir.set(normalize_ui_path(str(p)))
                    self._suggest_output_if_default()
                    self._log(f"Project selected by drop: {p}")
                return
        if paths:
            self._log("Drop ignored: no .patch/.diff file or folder found.")

    def _enable_patch_file_drop(self) -> None:
        if getattr(self, "_patch_drop_ref", None) is not None:
            return
        ref = enable_windows_file_drop(self, self._handle_patch_file_drop)
        self._patch_drop_ref = ref
        if ref is not None:
            self._log("Windows file drop enabled for .patch/.diff files and folders.")

    def _get_patch_path_and_strip_level(self) -> tuple[Path, int]:
        patch_raw = normalize_ui_path(self.patch_file.get().strip())
        if not patch_raw:
            raise ValueError("Select a patch file.")
        patch_path = Path(patch_raw).resolve()
        if not patch_path.exists():
            raise FileNotFoundError(f"Patch file does not exist: {patch_path}")
        if not patch_path.is_file():
            raise ValueError(f"Patch path is not a file: {patch_path}")

        raw_level = (self.patch_strip_level.get() or "").strip()
        try:
            strip_level = int(raw_level)
        except ValueError:
            raise ValueError("Strip level must be an integer.")
        if strip_level < 0:
            raise ValueError("Strip level cannot be negative.")
        return patch_path, strip_level

    def _get_patch_target_dir(self) -> Path:
        target_raw = normalize_ui_path(self.patch_target_dir.get().strip())
        if not target_raw:
            raise ValueError("Select a target folder.")
        target = Path(target_raw).resolve()
        if not target.exists():
            raise FileNotFoundError(f"Target folder does not exist: {target}")
        if not target.is_dir():
            raise ValueError(f"Target path is not a folder: {target}")
        return target

    def _refresh_apply_patch_target(self) -> None:
        if not hasattr(self, "lbl_apply_patch_target"):
            return
        try:
            target_raw = normalize_ui_path(self.patch_target_dir.get().strip())
            target = self._get_patch_target_dir()
            patch_raw = normalize_ui_path(self.patch_file.get().strip())
            patch_text = f"\nPatch: {Path(patch_raw).name}" if patch_raw else ""
            self.lbl_apply_patch_target.configure(text=f"Target field: {target_raw}\nResolved target: {target}{patch_text}\nEngine: {self._get_patch_engine_label()}")
        except Exception as e:
            raw = normalize_ui_path(self.patch_target_dir.get().strip())
            self.lbl_apply_patch_target.configure(text=f"Target field: {raw or '—'}\nTarget error: {e}")

    # Backward-compatible alias for older callbacks/config refresh paths.
    def _refresh_apply_patch_targets(self) -> None:
        self._refresh_apply_patch_target()

    def _normalize_patch_engine(self, engine: str | None = None) -> str:
        value = str(engine or self.patch_engine.get() or "dumpit").strip().lower()
        if value in {"git", "git_apply", "git apply"}:
            return "git"
        return "dumpit"

    def _get_patch_engine_label(self) -> str:
        return "Git apply" if self._normalize_patch_engine() == "git" else "DumpIt apply"

    def _append_dumpit_patch_plan_log(self, plan: DumpItPatchPlan, *, prefix: str = "[DumpIt Apply]") -> None:
        for file_result in plan.files:
            self._append_apply_patch_log(f"{prefix} File {file_result.rel_path} action={file_result.action}")
            for hunk in file_result.hunk_results:
                line_text = f" line={hunk.line_no}" if hunk.line_no is not None else ""
                detail_text = f" — {hunk.detail}" if hunk.detail else ""
                self._append_apply_patch_log(f"{prefix}   Hunk {hunk.hunk_index}: {hunk.status}{line_text}{detail_text}")
        for error in plan.parse_errors:
            self._append_apply_patch_log(f"{prefix} ERROR {error}")

    def _resolution_matches_current_ui(self, resolution: PatchOperationResolution) -> bool:
        try:
            patch_path, strip_level = self._get_patch_path_and_strip_level()
            target = self._get_patch_target_dir()
        except Exception:
            return False
        if resolution.engine != self._normalize_patch_engine():
            return False
        if resolution.patch_path != patch_path or resolution.patch_sha256 != _patch_sha256(patch_path):
            return False
        return (
            resolution.requested_root == target
            and resolution.requested_strip_level == strip_level
            and resolution.reverse == bool(self.patch_reverse.get())
            and resolution.auto_detect == bool(self.patch_auto_detect.get())
        )

    def _show_patch_resolution(self, resolution: PatchOperationResolution) -> None:
        requested = f"Requested: target={resolution.requested_root}, -p{resolution.requested_strip_level}"
        resolved = (
            f"Resolved: cwd={resolution.root}, "
            f"{('--directory=' + resolution.patch_directory + ', ') if resolution.patch_directory else ''}"
            f"-p{resolution.strip_level}"
        )
        warning = "\nAUTO-DETECT OVERRIDE: resolved mapping differs from requested values." if resolution.differs_from_requested else ""
        self.lbl_apply_patch_target.configure(
            text=f"{requested}\n{resolved}\nPatch SHA256: {resolution.patch_sha256}{warning}"
        )

    def _append_patch_resolution_log(self, resolution: PatchOperationResolution, *, prefix: str) -> None:
        self._append_apply_patch_log(f"{prefix} patch_sha256={resolution.patch_sha256}")
        self._append_apply_patch_log(
            f"{prefix} Requested: target={resolution.requested_root}, -p{resolution.requested_strip_level}"
        )
        self._append_apply_patch_log(
            f"{prefix} Resolved: cwd={resolution.root}"
            f"{(' --directory=' + resolution.patch_directory) if resolution.patch_directory else ''}, "
            f"-p{resolution.strip_level}"
        )
        if resolution.differs_from_requested:
            self._append_apply_patch_log(f"{prefix} WARNING resolved mapping differs from requested values")
        for line in _format_patch_mapping(resolution.mapping):
            self._append_apply_patch_log(f"{prefix} MAP {line}")
        for attempt in resolution.attempts:
            self._append_apply_patch_log(f"{prefix} {attempt}")

    def _revalidate_patch_resolution(self, resolution: PatchOperationResolution) -> None:
        current_mapping = resolve_patch_target_mapping(
            root=resolution.root,
            patch_path=resolution.patch_path,
            strip_level=resolution.strip_level,
            reverse=resolution.reverse,
            patch_directory=resolution.patch_directory,
            containment_root=resolution.requested_root,
        )
        if current_mapping != resolution.mapping:
            raise RuntimeError(
                "Resolved patch mapping changed after resolution. Operation refused; run Preview again."
            )

    def _resolve_patch_operation_for_current_ui(self) -> PatchOperationResolution:
        cached = self._apply_patch_resolution
        if cached is not None and self._resolution_matches_current_ui(cached):
            self._show_patch_resolution(cached)
            return cached

        patch_path, strip_level = self._get_patch_path_and_strip_level()
        target = self._get_patch_target_dir()
        reverse = bool(self.patch_reverse.get())
        auto_detect = bool(self.patch_auto_detect.get())
        engine = self._normalize_patch_engine()
        patch_digest = _patch_sha256(patch_path)
        self._apply_patch_reverse_receipt_path = None
        self._apply_patch_reverse_receipt = None

        if reverse and auto_detect:
            resolution, receipt_path, receipt = _resolution_from_receipt(
                patch_path=patch_path,
                requested_root=target,
                requested_strip_level=strip_level,
                engine=engine,
            )
            self._apply_patch_reverse_receipt_path = receipt_path
            self._apply_patch_reverse_receipt = receipt
        elif engine == "dumpit":
            if auto_detect:
                detected = detect_dumpit_apply_plan(
                    profile_root=target,
                    patch_path=patch_path,
                    preferred_strip_level=strip_level,
                    reverse=reverse,
                )
                root = detected.root
                effective_strip = detected.strip_level
                patch_directory = detected.patch_directory
                attempts = detected.attempts
            else:
                root = target
                effective_strip = strip_level
                patch_directory = None
                plan = build_dumpit_patch_plan(
                    root=root,
                    patch_path=patch_path,
                    strip_level=effective_strip,
                    reverse=reverse,
                    patch_directory=patch_directory,
                )
                if plan.failed:
                    raise RuntimeError(
                        "DumpIt apply plan failed. "
                        f"{_dumpit_patch_plan_failure_detail(plan, 8)}"
                    )
                attempts = ()
            mapping = resolve_patch_target_mapping(
                root=root,
                patch_path=patch_path,
                strip_level=effective_strip,
                reverse=reverse,
                patch_directory=patch_directory,
                containment_root=target,
            )
            resolution = PatchOperationResolution(
                engine=engine, patch_path=patch_path, patch_sha256=patch_digest,
                requested_root=target, requested_strip_level=strip_level,
                reverse=reverse, auto_detect=auto_detect, root=root,
                strip_level=effective_strip, patch_directory=patch_directory,
                mapping=mapping, attempts=tuple(attempts),
            )
        else:
            if auto_detect:
                detected = detect_git_apply_plan(
                    profile_root=target,
                    patch_path=patch_path,
                    preferred_strip_level=strip_level,
                    reverse=reverse,
                )
                root = detected.root
                effective_strip = detected.strip_level
                patch_directory = detected.patch_directory
                attempts = detected.attempts
            else:
                root = target
                effective_strip = strip_level
                patch_directory = None
                check_ok, check_output = run_git_apply_patch(
                    root=root, patch_path=patch_path, strip_level=effective_strip,
                    reverse=reverse, check_only=True, patch_directory=patch_directory,
                )
                if not check_ok:
                    raise RuntimeError(check_output)
                attempts = ()
            mapping = resolve_patch_target_mapping(
                root=root, patch_path=patch_path, strip_level=effective_strip,
                reverse=reverse, patch_directory=patch_directory,
                containment_root=target,
            )
            resolution = PatchOperationResolution(
                engine=engine, patch_path=patch_path, patch_sha256=patch_digest,
                requested_root=target, requested_strip_level=strip_level,
                reverse=reverse, auto_detect=auto_detect, root=root,
                strip_level=effective_strip, patch_directory=patch_directory,
                mapping=mapping, attempts=tuple(attempts),
            )

        self._apply_patch_resolution = resolution
        self._show_patch_resolution(resolution)
        return resolution

    def _open_delta_html_result(self, diff: DumpDiffResult, *, log_label: str) -> Path:
        self._cleanup_diff_temp_html(log=True)
        html = build_delta_html(diff)
        out_dir = get_diff_temp_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{DIFF_TEMP_HTML_PREFIX}{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}{DIFF_TEMP_HTML_SUFFIX}"
        out_path.write_text(html, encoding="utf-8")
        webbrowser.open(out_path.as_uri())
        self._log(f"{log_label} HTML opened: {out_path}")
        return out_path

    def _set_apply_patch_status(self, text: str) -> None:
        self._apply_patch_status_text = text or ""
        if text.startswith("Patch ") and "failed." in text:
            self._set_workspace_status("PATCH FAILED", error=True)
        elif text.startswith("Patch apply completed."):
            self._set_workspace_status("PATCH COMPLETE")

    def _copy_apply_patch_status(self) -> None:
        # Compatibility helper for older bindings; the Apply Patch tab now exposes Copy log.
        text = getattr(self, "_apply_patch_status_text", "") or ""
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self._log("Apply Patch status copied to clipboard.")

    def _preview_patch_changes(self) -> None:
        self._refresh_apply_patch_target()
        self._begin_apply_patch_operation_log("preview")
        try:
            resolution = self._resolve_patch_operation_for_current_ui()
            self._append_patch_resolution_log(resolution, prefix="[Patch Preview]")
            self._revalidate_patch_resolution(resolution)

            if resolution.engine == "dumpit":
                plan = build_dumpit_patch_plan(
                    root=resolution.root,
                    patch_path=resolution.patch_path,
                    strip_level=resolution.strip_level,
                    reverse=resolution.reverse,
                    patch_directory=resolution.patch_directory,
                )
                self._append_dumpit_patch_plan_log(plan, prefix="[DumpIt Apply Preview]")
                if plan.failed:
                    raise RuntimeError(
                        "DumpIt apply preview failed. "
                        f"{_dumpit_patch_plan_failure_detail(plan, 8)}"
                    )
                diff = dumpit_patch_plan_to_diff(plan)
                label = "DumpIt patch preview"
            else:
                diff = build_patch_preview_diff(
                    root=resolution.root,
                    patch_path=resolution.patch_path,
                    strip_level=resolution.strip_level,
                    reverse=resolution.reverse,
                    patch_directory=resolution.patch_directory,
                )
                label = "Git patch preview"

            out_path = self._open_delta_html_result(diff, log_label=label)
            status = (
                f"{label} opened. cwd={resolution.root}, "
                f"{('--directory=' + resolution.patch_directory + ', ') if resolution.patch_directory else ''}"
                f"-p{resolution.strip_level}. Added {len(diff.added)}, removed {len(diff.removed)}, "
                f"modified {len(diff.modified)}, unchanged {len(diff.unchanged)}. HTML: {out_path}"
            )
            self._set_apply_patch_status(status)
            self._append_apply_patch_log(status)
        except Exception as e:
            status = f"Patch preview failed. ERROR: {e}"
            self._set_apply_patch_status(status)
            self._append_apply_patch_log(status)
            messagebox.showerror("Patch Preview", status)

    def _apply_patch_to_target(self, dry_run: bool) -> None:
        self._refresh_apply_patch_target()
        action = "dry-run" if dry_run else "apply"
        self._begin_apply_patch_operation_log(action)
        try:
            resolution = self._resolve_patch_operation_for_current_ui()
            self._append_patch_resolution_log(resolution, prefix="[Patch Apply]")
            self._revalidate_patch_resolution(resolution)
        except Exception as e:
            status = f"Patch {action} failed. ERROR: {e}"
            self._set_apply_patch_status(status)
            self._append_apply_patch_log(status)
            messagebox.showerror("Apply Patch", status)
            return

        if not dry_run:
            override = "\n\nWARNING: auto-detect changed the requested mapping." if resolution.differs_from_requested else ""
            if not messagebox.askyesno(
                "Apply Patch",
                f"Apply patch with {self._get_patch_engine_label()}?\n\n"
                f"Requested target: {resolution.requested_root}\n"
                f"Requested strip: -p{resolution.requested_strip_level}\n\n"
                f"Resolved cwd: {resolution.root}\n"
                f"Resolved directory: {resolution.patch_directory or '—'}\n"
                f"Resolved strip: -p{resolution.strip_level}\n\n"
                f"Patch: {resolution.patch_path}{override}",
            ):
                self._append_apply_patch_log("Patch apply cancelled by user.")
                return

        pre_state: dict[str, dict[str, object]] | None = None
        if not dry_run:
            pre_state = _snapshot_patch_resolution_state(
                root=resolution.root,
                patch_path=resolution.patch_path,
                strip_level=resolution.strip_level,
                patch_directory=resolution.patch_directory,
                containment_root=resolution.requested_root,
            )

        try:
            backup_text = ""
            receipt_text = ""
            if resolution.engine == "dumpit":
                plan = build_dumpit_patch_plan(
                    root=resolution.root,
                    patch_path=resolution.patch_path,
                    strip_level=resolution.strip_level,
                    reverse=resolution.reverse,
                    patch_directory=resolution.patch_directory,
                )
                self._append_dumpit_patch_plan_log(plan, prefix="[DumpIt Apply]")
                if plan.failed:
                    raise RuntimeError(
                        "DumpIt apply is transactional: no files were written. "
                        f"{_dumpit_patch_plan_failure_detail(plan, 8)}"
                    )

                if not dry_run and self.patch_backup.get():
                    backup_dir, backed_up = create_patch_backup(
                        resolution.root, resolution.patch_path, resolution.strip_level, resolution.patch_directory
                    )
                    backup_text = f" backup={backup_dir} ({backed_up} file(s))" if backup_dir else " backup=none"

                written = 0
                deleted = 0
                if not dry_run:
                    written, deleted = execute_dumpit_patch_plan(plan)
                detail_text = f", {plan.status_summary()}, written={written}, deleted={deleted}"
            else:
                # Re-check the exact cached resolution. No auto-detect is repeated here.
                check_ok, check_output = run_git_apply_patch(
                    root=resolution.root, patch_path=resolution.patch_path,
                    strip_level=resolution.strip_level, reverse=resolution.reverse,
                    check_only=True, patch_directory=resolution.patch_directory,
                )
                if not check_ok:
                    raise RuntimeError(check_output)

                if not dry_run and self.patch_backup.get():
                    backup_dir, backed_up = create_patch_backup(
                        resolution.root, resolution.patch_path, resolution.strip_level, resolution.patch_directory
                    )
                    backup_text = f" backup={backup_dir} ({backed_up} file(s))" if backup_dir else " backup=none"

                if not dry_run:
                    apply_ok, apply_output = run_git_apply_patch(
                        root=resolution.root, patch_path=resolution.patch_path,
                        strip_level=resolution.strip_level, reverse=resolution.reverse,
                        check_only=False, patch_directory=resolution.patch_directory,
                    )
                    if not apply_ok:
                        raise RuntimeError(apply_output)
                detail_text = ""

            if not dry_run:
                post_state = _snapshot_patch_resolution_state(
                    root=resolution.root,
                    patch_path=resolution.patch_path,
                    strip_level=resolution.strip_level,
                    patch_directory=resolution.patch_directory,
                    containment_root=resolution.requested_root,
                )
                if resolution.reverse:
                    receipt = self._apply_patch_reverse_receipt or {}
                    expected_pre = receipt.get("pre_state")
                    if expected_pre is not None and post_state != expected_pre:
                        raise RuntimeError(
                            "Reverse completed, but the filesystem does not match the recorded pre-Apply state. "
                            "Receipt retained for diagnosis."
                        )
                    receipt_path = self._apply_patch_reverse_receipt_path
                    if receipt_path and receipt_path.exists():
                        receipt_path.unlink()
                        receipt_text = f" receipt_consumed={receipt_path}"
                else:
                    try:
                        receipt_path = _save_patch_apply_receipt(
                            resolution, pre_state=pre_state or {}, post_state=post_state
                        )
                        receipt_text = f" receipt={receipt_path}"
                    except Exception as exc:
                        receipt_text = f" receipt_warning={exc}"

            status = (
                f"Patch {action} completed. OK. engine={self._get_patch_engine_label()}, cwd={resolution.root}, "
                f"{('--directory=' + resolution.patch_directory + ', ') if resolution.patch_directory else ''}"
                f"-p{resolution.strip_level}{detail_text}{backup_text}{receipt_text}"
            )
            self._set_apply_patch_status(status)
            self._append_apply_patch_log(status)
            messagebox.showinfo("Apply Patch", status)
        except Exception as e:
            status = f"Patch {action} failed. ERROR: {e}"
            self._set_apply_patch_status(status)
            self._append_apply_patch_log(status)
            messagebox.showerror("Apply Patch", status)

    # ---------- Import UI / Runner ----------
    def _build_import_tab(self, parent: ttk.Frame, pad: dict) -> None:
        info = ttk.LabelFrame(parent, text="Import Dump")
        info.pack(fill="both", expand=True, **pad)

        desc = ttk.Label(
            info,
            text=(
                "Select a DumpIt export file and a target folder. DumpIt recreates the dumped "
                "relative file tree under the target folder. Extra files already present in the "
                "target are not deleted. Absolute dump headers are accepted only when they can be "
                "made relative to the root stored in the dump."
            ),
            wraplength=820,
            justify="left",
        )
        desc.pack(fill="x", padx=4, pady=(2, 1))

        dump_frame = ttk.LabelFrame(info, text="Dump file")
        dump_frame.pack(fill="x", padx=4, pady=3)
        ttk.Entry(dump_frame, textvariable=self.import_dump_file).pack(side="left", fill="x", expand=True, padx=4, pady=3)
        ttk.Button(dump_frame, text="Browse…", command=self._browse_import_dump_file).pack(side="left", padx=4, pady=3)

        target_frame = ttk.LabelFrame(info, text="Target folder")
        target_frame.pack(fill="x", padx=4, pady=3)
        ttk.Entry(target_frame, textvariable=self.import_target_dir).pack(side="left", fill="x", expand=True, padx=4, pady=3)
        ttk.Button(target_frame, text="Current", command=lambda: self._set_import_target_to_current_project(log=True)).pack(side="left", padx=3, pady=3)
        ttk.Button(target_frame, text="Browse…", command=self._browse_import_target_dir).pack(side="left", padx=4, pady=3)

        options = ttk.LabelFrame(info, text="Options")
        options.pack(fill="x", padx=4, pady=3)
        opt_grid = ttk.Frame(options)
        opt_grid.pack(fill="x", padx=4, pady=3)
        ttk.Checkbutton(
            opt_grid,
            text="Overwrite existing files",
            variable=self.import_overwrite,
        ).grid(row=0, column=0, sticky="w", padx=3, pady=1)
        ttk.Checkbutton(
            opt_grid,
            text="Backup overwritten files to .dumpit_import_backup",
            variable=self.import_backup,
        ).grid(row=0, column=1, sticky="w", padx=4, pady=1)

        actions = ttk.Frame(info)
        actions.pack(fill="x", padx=4, pady=3)
        ttk.Button(actions, text="Preview import", command=self._preview_dump_import).pack(side="left", padx=4)
        ttk.Button(actions, text="Import dump", command=self._run_dump_import).pack(side="left", padx=4)

        details = ttk.LabelFrame(info, text="Status")
        details.pack(fill="both", expand=True, padx=4, pady=(3, 5))
        self.lbl_import_status = ttk.Label(details, text="No import preview run.", wraplength=820, justify="left")
        self.lbl_import_status.pack(fill="x", padx=4, pady=3)

    def _browse_import_dump_file(self) -> None:
        initialdir = str(get_default_project_dir())
        current = normalize_ui_path(self.import_dump_file.get().strip())
        if current:
            try:
                initialdir = str(Path(current).resolve().parent)
            except Exception:
                pass

        f = filedialog.askopenfilename(
            title="Select DumpIt dump file",
            initialdir=initialdir,
            filetypes=[("DumpIt dumps", "*.txt *.dump *.txt.zip *.dump.zip *.txt.xz *.dump.xz *.cold *.txt.cold *.dump.cold"), ("ZIP archives", "*.zip"), ("Legacy XZ archives", "*.xz"), ("All files", "*.*")],
        )
        if f:
            self.import_dump_file.set(normalize_ui_path(f))

    def _browse_import_target_dir(self) -> None:
        initialdir = normalize_ui_path(self.import_target_dir.get().strip()) or normalize_ui_path(self.project_dir.get()) or str(get_default_project_dir())
        d = filedialog.askdirectory(title="Select import target folder", initialdir=initialdir)
        if d:
            self.import_target_dir.set(normalize_ui_path(d))

    def _set_import_target_to_current_project(self, log: bool = False) -> None:
        target = normalize_ui_path(self.project_dir.get().strip()) or str(get_default_project_dir())
        self.import_target_dir.set(target)
        if log:
            self._log(f"Import target set to current project: {target}")

    def _get_import_paths(self) -> tuple[Path, Path]:
        dump_raw = normalize_ui_path(self.import_dump_file.get().strip())
        if not dump_raw:
            raise ValueError("Select a DumpIt dump file.")
        dump_path = Path(dump_raw).resolve()
        if not dump_path.exists():
            raise FileNotFoundError(f"Dump file does not exist: {dump_path}")
        if not dump_path.is_file():
            raise ValueError(f"Dump path is not a file: {dump_path}")

        target_raw = normalize_ui_path(self.import_target_dir.get().strip())
        if not target_raw:
            raise ValueError("Select a target folder.")
        target_root = Path(target_raw).resolve()
        return dump_path, target_root

    def _build_import_plan_from_ui(self) -> DumpImportPlan:
        dump_path, target_root = self._get_import_paths()
        if target_root.exists() and not target_root.is_dir():
            raise ValueError(f"Target path is not a folder: {target_root}")

        # Validate and plan before creating a previously absent target folder.
        plan = build_dump_import_plan(
            dump_path=dump_path,
            target_root=target_root,
            overwrite_existing=bool(self.import_overwrite.get()),
        )
        try:
            if not target_root.exists():
                if not messagebox.askyesno("Import Dump", f"Target folder does not exist. Create it?\n\n{target_root}"):
                    raise ValueError("Target folder does not exist.")
                target_root.mkdir(parents=True, exist_ok=True)
            if not target_root.is_dir():
                raise ValueError(f"Target path is not a folder: {target_root}")
        except BaseException:
            plan.close()
            raise

        previous = getattr(self, "_last_import_plan", None)
        if previous is not None:
            previous.close()
        self._last_import_plan = plan
        return plan

    def _close_import_plan(self, plan: DumpImportPlan | None) -> None:
        if plan is None:
            return
        try:
            plan.close()
        finally:
            if getattr(self, "_last_import_plan", None) is plan:
                self._last_import_plan = None

    def _format_import_plan_summary(self, plan: DumpImportPlan) -> str:
        invalid_sample = ""
        if plan.skipped:
            sample_lines = [f"- {item.source_header_path}: {item.reason}" for item in plan.skipped[:8]]
            if len(plan.skipped) > 8:
                sample_lines.append(f"- … {len(plan.skipped) - 8} more")
            invalid_sample = "\n\nSkipped invalid/unsafe paths:\n" + "\n".join(sample_lines)

        source_root = plan.source_root or "not declared"
        return (
            f"Dump: {plan.dump_path}\n"
            f"Dump root: {source_root}\n"
            f"Target: {plan.target_root}\n"
            f"Files in dump: {plan.total_count}\n"
            f"Will create: {plan.create_count}\n"
            f"Will overwrite: {plan.overwrite_count}\n"
            f"Will skip existing: {plan.skip_existing_count}\n"
            f"Skipped invalid/unsafe: {len(plan.skipped)}"
            f"{invalid_sample}"
        )

    def _preview_dump_import(self) -> None:
        plan = None
        try:
            plan = self._build_import_plan_from_ui()
            summary = self._format_import_plan_summary(plan)
            self.lbl_import_status.configure(text=summary)
            self._save_config(silent=True)
            self._log(
                f"Import preview: dump={plan.dump_path}, target={plan.target_root}, "
                f"create={plan.create_count}, overwrite={plan.overwrite_count}, "
                f"skip_existing={plan.skip_existing_count}, skipped_invalid={len(plan.skipped)}"
            )
        except Exception as e:
            messagebox.showerror("Import Dump", str(e))
        finally:
            self._close_import_plan(plan)

    def _run_dump_import(self) -> None:
        plan = None
        try:
            plan = self._build_import_plan_from_ui()
            summary = self._format_import_plan_summary(plan)
            self.lbl_import_status.configure(text=summary)
            if plan.write_count <= 0:
                messagebox.showinfo("Import Dump", f"No files to write.\n\n{summary}")
                self._log("Import skipped: no files to write.")
                return

            if not messagebox.askyesno(
                "Import Dump",
                "Write files from this dump to the target folder?\n\n"
                f"Create: {plan.create_count}\n"
                f"Overwrite: {plan.overwrite_count}\n"
                f"Skip existing: {plan.skip_existing_count}\n"
                f"Skipped invalid/unsafe: {len(plan.skipped)}\n\n"
                f"Target: {plan.target_root}",
            ):
                return

            result = execute_dump_import_plan(
                plan,
                overwrite_existing=bool(self.import_overwrite.get()),
                backup_overwritten=bool(self.import_backup.get()),
            )
            backup_text = f"\nBackup: {result.backup_root}" if result.backup_root is not None and result.backed_up else ""
            final_summary = (
                f"Import completed.\n"
                f"Created: {result.created}\n"
                f"Overwritten: {result.overwritten}\n"
                f"Skipped existing: {result.skipped_existing}\n"
                f"Skipped invalid/unsafe: {result.skipped_invalid}\n"
                f"Backed up: {result.backed_up}"
                f"{backup_text}"
            )
            self.lbl_import_status.configure(text=final_summary)
            self._save_config(silent=True)
            self._log(
                f"Import completed: created={result.created}, overwritten={result.overwritten}, "
                f"skipped_existing={result.skipped_existing}, skipped_invalid={result.skipped_invalid}, "
                f"backed_up={result.backed_up}, target={plan.target_root}"
            )
            messagebox.showinfo("Import Dump", final_summary)
        except Exception as e:
            messagebox.showerror("Import Dump", str(e))
        finally:
            self._close_import_plan(plan)


    def _build_watch_tab(self, parent: ttk.Frame, pad: dict) -> None:
        info = ttk.LabelFrame(parent, text="Continuous watch")
        info.pack(fill="both", expand=True, **pad)

        desc = ttk.Label(
            info,
            text=(
                "Select a profile in Export, then start monitoring. DumpIt watches matching files "
                "for that profile and automatically re-exports after a short quiet period."
            ),
            wraplength=760,
            justify="left",
        )
        desc.pack(fill="x", padx=4, pady=(2, 1))

        status = ttk.Frame(info)
        status.pack(fill="x", padx=4, pady=(0, 3))
        ttk.Label(status, text="Status:").pack(side="left")
        self.lbl_watch_status = ttk.Label(status, text="Stopped")
        self.lbl_watch_status.pack(side="left", padx=(4, 8))
        ttk.Label(status, text="Profile locked at start:").pack(side="left")
        self.lbl_watch_profile = ttk.Label(status, text="—")
        self.lbl_watch_profile.pack(side="left", padx=(4, 0))

        opts = ttk.LabelFrame(info, text="Watch options")
        opts.pack(fill="x", padx=4, pady=3)
        grid = ttk.Frame(opts)
        grid.pack(fill="x", padx=4, pady=3)

        ttk.Label(grid, text="Poll ms").grid(row=0, column=0, sticky="w", padx=3, pady=1)
        ttk.Entry(grid, textvariable=self.watch_poll_ms, width=10).grid(row=0, column=1, sticky="w", padx=3, pady=1)
        ttk.Label(grid, text="Quiet ms").grid(row=0, column=2, sticky="w", padx=3, pady=1)
        ttk.Entry(grid, textvariable=self.watch_quiet_ms, width=10).grid(row=0, column=3, sticky="w", padx=3, pady=1)

        ttk.Checkbutton(
            grid,
            text="Run one export immediately on Start",
            variable=self.watch_export_on_start,
        ).grid(row=1, column=0, columnspan=4, sticky="w", padx=3, pady=1)

        actions = ttk.Frame(info)
        actions.pack(fill="x", padx=4, pady=3)
        self.btn_watch_start = ttk.Button(actions, text="Start monitoring", command=self._watch_start)
        self.btn_watch_start.pack(side="left", padx=4)
        self.btn_watch_stop = ttk.Button(actions, text="Stop", command=self._watch_stop, state="disabled")
        self.btn_watch_stop.pack(side="left", padx=4)
        ttk.Button(actions, text="Export now", command=self._export).pack(side="left", padx=4)

        details = ttk.LabelFrame(info, text="Activity")
        details.pack(fill="both", expand=True, padx=4, pady=(3, 5))

        self.lbl_watch_last_change = ttk.Label(details, text="No changes detected yet.", wraplength=760, justify="left")
        self.lbl_watch_last_change.pack(fill="x", padx=4, pady=(2, 1))

        self.lbl_watch_last_export = ttk.Label(details, text="No automatic export yet.", wraplength=760, justify="left")
        self.lbl_watch_last_export.pack(fill="x", padx=4, pady=(0, 4))

    def _set_watch_status(self, text: str) -> None:
        self.lbl_watch_status.configure(text=text)
        self.lbl_watch_profile.configure(text=(self._watch_profile_name or "—"))
        self.lbl_watch_last_change.configure(text=self._watch_last_change_summary)
        self.lbl_watch_last_export.configure(text=self._watch_last_export_summary)
        self.btn_watch_start.configure(state=("disabled" if self._watch_running else "normal"))
        self.btn_watch_stop.configure(state=("normal" if self._watch_running else "disabled"))

    def _watch_validate_ms(self, value: str, label: str, fallback: int, minimum: int = 100) -> int:
        raw = (value or "").strip()
        try:
            parsed = int(raw)
        except ValueError:
            raise ValueError(f"{label} must be an integer.")
        if parsed < minimum:
            raise ValueError(f"{label} must be at least {minimum} ms.")
        return parsed

    def _parse_timestamp_keep_old(self) -> int:
        keep_old = parse_timestamp_keep_old_value(self.timestamp_keep_old.get())
        self.timestamp_keep_old.set(str(keep_old))
        return keep_old

    def _get_current_ui_export_settings(self) -> tuple[Path, Path, list[str], set[str], bool, bool, bool, int]:
        root = Path(normalize_ui_path(self.project_dir.get())).resolve()
        if not root.exists():
            raise FileNotFoundError("Project folder does not exist.")

        patterns = normalize_patterns(parse_csv_list(self.include_patterns.get()))
        exclude_dirs = {x.lower() for x in parse_csv_list(self.exclude_dirs.get())}
        add_timestamp = self.add_timestamp.get()
        keep_old = self._parse_timestamp_keep_old()
        out = normalize_ui_path(self.output_file.get().strip())
        compression_var = vars(self).get("export_compression")
        compression = normalize_export_compression(
            compression_var.get() if compression_var is not None else DEFAULT_EXPORT_COMPRESSION,
            strict=True,
        )
        out_path, _, _, _ = resolve_cold_readable_export(
            root,
            out,
            add_timestamp,
            normalize_export_format(self.export_format.get(), strict=True),
            compression,
            cold_ascii=(vars(self)["cold_ascii"].get()
                        if "cold_ascii" in vars(self) else False),
        )
        return root, out_path, patterns, exclude_dirs, self.skip_binary.get(), self.header_full_path.get(), add_timestamp, keep_old

    def _file_digest(self, p: Path) -> str:
        h = hashlib.sha1()
        with p.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    
    
    def _build_watch_snapshot(self) -> dict[str, tuple[int, int, str]]:
        if self._watch_root is None or self._watch_out_path is None:
            return {}
    
        exclude_files = build_output_exclude_files(self._watch_out_path, self._watch_add_timestamp)
        files = collect_files(
            self._watch_root,
            self._watch_exclude_dirs,
            self._watch_patterns,
            self._watch_skip_binary,
            exclude_files=exclude_files,
        )
    
        snapshot: dict[str, tuple[int, int, str]] = {}
        for p in files:
            try:
                st = p.stat()
                digest = self._file_digest(p)
            except OSError:
                continue
            snapshot[canon_path(p)] = (st.st_mtime_ns, st.st_size, digest)
    
        return snapshot

    def _summarize_snapshot_changes(
        self,
        old_snapshot: dict[str, tuple[int, int, str]],
        new_snapshot: dict[str, tuple[int, int, str]],
    ) -> tuple[int, int, int]:
        added = len(set(new_snapshot) - set(old_snapshot))
        removed = len(set(old_snapshot) - set(new_snapshot))
        modified = 0
    
        for key in set(old_snapshot).intersection(new_snapshot):
            if old_snapshot[key] != new_snapshot[key]:
                modified += 1
    
        return added, modified, removed

    def _schedule_watch_tick(self) -> None:
        if not self._watch_running:
            return
        self._watch_after_id = self.after(self._watch_poll_interval_ms, self._watch_tick)

    def _schedule_watch_export(self) -> None:
        if not self._watch_running:
            return
        if self._watch_pending_export_id:
            try:
                self.after_cancel(self._watch_pending_export_id)
            except Exception:
                pass
        self._watch_pending_export_id = self.after(self._watch_quiet_period_ms, self._watch_export_now)

    def _watch_start(self) -> None:
        if self._watch_running:
            return
        try:
            poll_ms = self._watch_validate_ms(self.watch_poll_ms.get(), "Poll interval", 1500)
            quiet_ms = self._watch_validate_ms(self.watch_quiet_ms.get(), "Quiet time before export", 1200)
            root, out_path, patterns, exclude_dirs, skip_binary, header_full_path, add_timestamp, keep_old = self._get_current_ui_export_settings()
        except Exception as e:
            messagebox.showerror("Watch", str(e))
            return

        self.watch_poll_ms.set(str(poll_ms))
        self.watch_quiet_ms.set(str(quiet_ms))
        self._save_config(silent=True)

        self._watch_generation += 1
        self._watch_running = True
        self._watch_profile_name = (self.profile_name.get().strip() or "Default")
        self._watch_root = root
        self._watch_out_path = out_path
        self._watch_patterns = list(patterns)
        self._watch_exclude_dirs = set(exclude_dirs)
        self._watch_skip_binary = skip_binary
        self._watch_header_full_path = header_full_path
        self._watch_add_timestamp = add_timestamp
        self._watch_timestamp_keep_old = keep_old
        self._watch_poll_interval_ms = poll_ms
        self._watch_quiet_period_ms = quiet_ms
        self._watch_snapshot = self._build_watch_snapshot()
        self._watch_last_change_summary = f"Monitoring {len(self._watch_snapshot)} matching files under: {root}"
        self._watch_last_export_summary = "No automatic export yet."
        self._set_watch_status("Monitoring")
        self._log(
            f"Watch started for profile '{self._watch_profile_name}' "
            f"(poll {poll_ms} ms, quiet {quiet_ms} ms, files {len(self._watch_snapshot)})"
        )

        if self.watch_export_on_start.get():
            self._watch_last_export_summary = "Automatic export requested at start..."
            self._set_watch_status("Exporting")
            self._watch_pending_export_id = self.after(10, self._watch_export_now)
        else:
            self._schedule_watch_tick()

    def _watch_stop(self, log: bool = True) -> None:
        if self._watch_after_id:
            try:
                self.after_cancel(self._watch_after_id)
            except Exception:
                pass
        self._watch_after_id = None

        if self._watch_pending_export_id:
            try:
                self.after_cancel(self._watch_pending_export_id)
            except Exception:
                pass
        self._watch_pending_export_id = None

        was_running = self._watch_running
        self._watch_generation += 1
        self._watch_running = False
        self._watch_export_pending = False
        self._watch_export_in_progress = False
        self._watch_profile_name = ""
        self._watch_root = None
        self._watch_out_path = None
        self._watch_patterns = []
        self._watch_exclude_dirs = set()
        self._watch_snapshot = {}
        self._watch_add_timestamp = False
        self._watch_timestamp_keep_old = parse_timestamp_keep_old_value(DEFAULT_TIMESTAMP_KEEP_OLD)
        self._watch_poll_interval_ms = 1500
        self._watch_quiet_period_ms = 1200
        self._set_watch_status("Stopped")
        if was_running and log:
            self._log("Watch stopped.")

    def _watch_tick(self) -> None:
        self._watch_after_id = None
        if not self._watch_running:
            return

        try:
            if self._watch_root is None or not self._watch_root.exists():
                raise FileNotFoundError("Watched project folder no longer exists.")

            new_snapshot = self._build_watch_snapshot()
            added, modified, removed = self._summarize_snapshot_changes(self._watch_snapshot, new_snapshot)
            self._watch_snapshot = new_snapshot

            if added or modified or removed:
                self._watch_last_change_summary = (
                    f"Changes detected at {datetime.now().strftime('%H:%M:%S')} — "
                    f"added {added}, modified {modified}, removed {removed}."
                )
                self._set_watch_status("Waiting quiet period")
                self._log(
                    f"Watch change detected for '{self._watch_profile_name}': "
                    f"added {added}, modified {modified}, removed {removed}."
                )
                self._schedule_watch_export()
            elif not self._watch_pending_export_id and not self._watch_export_in_progress:
                self._set_watch_status("Monitoring")
        except Exception as e:
            self._watch_last_change_summary = f"Watch error: {e}"
            self._set_watch_status("Error")
            self._log(f"Watch error: {e}")
            self._watch_stop(log=False)
            messagebox.showerror("Watch", str(e))
            return

        self._schedule_watch_tick()

    def _watch_export_now(self) -> None:
        if not getattr(self, "_export_async_enabled", False):
            self._watch_export_now_synchronous()
            return
        self._watch_pending_export_id = None
        if not self._watch_running or self._export_ui_closing:
            return
        runtime = self._export_runtime
        if (self._watch_export_in_progress or self._batch_active
                or (runtime is not None and runtime.active)):
            # Multiple changes during one active job coalesce into one rerun.
            self._watch_export_pending = True
            self._set_watch_status("Export pending")
            if self._watch_after_id is None:
                self._schedule_watch_tick()
            return
        self._watch_export_pending = False
        self._watch_export_in_progress = True
        self._set_watch_status("Exporting")
        try:
            job = self._capture_current_export_job()
            self._start_export_job(job, "watch")
        except Exception as e:
            self._watch_export_in_progress = False
            self._watch_last_export_summary = f"Automatic export failed: {e}"
            self._log(f"Watch auto-export failed: {e}")
            self._watch_stop(log=False)
            messagebox.showerror("Watch", str(e))

    def _finish_watch_export(
        self, state: str, result: xrt.ExportResult | None, error: BaseException | None,
    ) -> None:
        profile = self._watch_profile_name
        self._watch_export_in_progress = False
        if state == xrt.COMPLETED and result is not None:
            self._watch_last_export_summary = (
                f"Last automatic export at {datetime.now().strftime('%H:%M:%S')} — "
                f"included {result.included}, skipped read errors {result.skipped}, "
                f"output {result.output_path}"
            )
            self._log(f"Watch auto-export completed for '{profile}'.")
            self._log_metrics(result.metrics)
        elif state == xrt.CANCELLED:
            self._watch_last_export_summary = "Automatic export cancelled."
            self._log(f"Watch auto-export cancelled for '{profile}'.")
        else:
            self._watch_last_export_summary = f"Automatic export failed: {error}"
            self._log(f"Watch auto-export failed: {error}")

        if not self._watch_running:
            return
        if state not in {xrt.COMPLETED, xrt.CANCELLED}:
            self._set_watch_status("Error")
            self._watch_stop(log=False)
            messagebox.showerror("Watch", str(error))
            return
        rerun = self._watch_export_pending
        self._watch_export_pending = False
        if not rerun:
            try:
                self._watch_snapshot = self._build_watch_snapshot()
            except Exception as exc:
                self._watch_last_export_summary = f"Watch snapshot failed: {exc}"
                self._log(f"Watch snapshot failed: {exc}")
                self._watch_stop(log=False)
                self._set_watch_status("Error")
                messagebox.showerror("Watch", str(exc))
                return
        self._set_watch_status("Export pending" if rerun else "Monitoring")
        if rerun:
            self.after(10, self._watch_export_now)
        elif self._watch_after_id is None:
            self._schedule_watch_tick()

    def _watch_export_now_synchronous(self) -> None:
        self._watch_pending_export_id = None
        if not self._watch_running or self._watch_export_in_progress:
            return

        self._watch_export_in_progress = True
        self._set_watch_status("Exporting")
        try:
            included, skipped, out_path = self._run_export(show_message=False)
            self._watch_last_export_summary = (
                f"Last automatic export at {datetime.now().strftime('%H:%M:%S')} — "
                f"included {included}, skipped read errors {skipped}, output {out_path}"
            )
            self._watch_snapshot = self._build_watch_snapshot()
            self._log(f"Watch auto-export completed for '{self._watch_profile_name}'.")
        except Exception as e:
            self._watch_last_export_summary = f"Automatic export failed: {e}"
            self._log(f"Watch auto-export failed: {e}")
            self._set_watch_status("Error")
            self._watch_export_in_progress = False
            self._watch_stop(log=False)
            messagebox.showerror("Watch", str(e))
            return

        self._watch_export_in_progress = False
        if self._watch_running:
            self._set_watch_status("Monitoring")
            if self._watch_after_id is None:
                self._schedule_watch_tick()

    def _run_export(self, show_message: bool = True) -> tuple[int, int, Path]:
        root = Path(normalize_ui_path(self.project_dir.get())).resolve()
        if not root.exists():
            raise FileNotFoundError("Project folder does not exist.")

        patterns = normalize_patterns(parse_csv_list(self.include_patterns.get()))
        exclude = {x.lower() for x in parse_csv_list(self.exclude_dirs.get())}
        add_timestamp = self.add_timestamp.get()
        keep_old = self._parse_timestamp_keep_old()

        out = normalize_ui_path(self.output_file.get().strip())
        export_format = normalize_export_format(self.export_format.get(), strict=True)
        compression_var = vars(self).get("export_compression")
        level_var = vars(self).get("zip_level")
        compression = normalize_export_compression(
            compression_var.get() if compression_var is not None else DEFAULT_EXPORT_COMPRESSION, strict=True
        )
        zip_level = normalize_zip_level(
            level_var.get() if level_var is not None else DEFAULT_ZIP_LEVEL,
            strict=compression == EXPORT_COMPRESSION_ZIP,
        )
        keep_cold_extension = False
        out_path, export_format, compression, keep_cold_extension = resolve_cold_readable_export(
            root, out, add_timestamp, export_format, compression,
            cold_ascii=self.cold_ascii.get(),
        )
        exclude_files = build_output_exclude_files(out_path, add_timestamp)

        included, skipped = export_to_file(
            root=root,
            out_path=out_path,
            exclude_dirs=exclude,
            patterns=patterns,
            skip_binary=self.skip_binary.get(),
            header_full_path=self.header_full_path.get(),
            profile_name=(self.profile_name.get().strip() or "Default"),
            exclude_files=exclude_files,
            export_format=export_format,
            compression=compression,
            zip_level=zip_level,
            cold_ascii=self.cold_ascii.get(),
        )

        deleted_old = 0
        failed_delete = 0
        if add_timestamp:
            deleted_old, failed_delete = cleanup_old_timestamped_outputs(out_path, keep_old)

        self._save_config(silent=True)
        cleanup_msg = ""
        if add_timestamp and (deleted_old or failed_delete):
            cleanup_msg = f"; timestamp cleanup deleted {deleted_old}, failed {failed_delete}"
        self._log(f"OK: exported {included} files -> {out_path} (skipped read errors: {skipped}{cleanup_msg})")
        if show_message:
            extra = ""
            if add_timestamp:
                extra = f"\nOld timestamped exports deleted: {deleted_old}"
                if failed_delete:
                    extra += f"\nOld timestamped exports failed to delete: {failed_delete}"
            messagebox.showinfo(
                "Done",
                f"Export completed.\nIncluded: {included}\nSkipped read errors: {skipped}{extra}\nOutput: {out_path}",
            )
        return included, skipped, out_path


    # ---------- Batch UI / Runner ----------
    def _build_batch_tab(self, parent: ttk.Frame, pad: dict) -> None:
        info = ttk.LabelFrame(parent, text="Batch")
        info.pack(fill="both", expand=True, **pad)

        top = ttk.Frame(info)
        top.pack(fill="x", padx=4, pady=(2, 1))

        ttk.Label(
            top,
            text="Select one or more profiles to run. (Batch uses the saved profile settings — click 'Save' if needed.)",
            wraplength=760,
            justify="left",
        ).pack(side="left", fill="x", expand=True)

        tools = ttk.Frame(info)
        tools.pack(fill="x", padx=4, pady=(0, 3))

        ttk.Button(tools, text="Select all", command=self._batch_select_all).pack(side="left", padx=4)
        ttk.Button(tools, text="Select none", command=self._batch_select_none).pack(side="left", padx=4)

        self.lbl_batch_status = ttk.Label(tools, text="")
        self.lbl_batch_status.pack(side="right")

        # Scrollable checklist
        container = ttk.Frame(info)
        container.pack(fill="both", expand=True, padx=4, pady=3)

        self.batch_canvas = tk.Canvas(container, highlightthickness=0)
        self.batch_scroll = ttk.Scrollbar(container, orient="vertical", command=self.batch_canvas.yview)
        self.batch_canvas.configure(yscrollcommand=self.batch_scroll.set)

        self.batch_scroll.pack(side="right", fill="y")
        self.batch_canvas.pack(side="left", fill="both", expand=True)

        self.batch_list_frame = ttk.Frame(self.batch_canvas)
        self.batch_canvas_window = self.batch_canvas.create_window((0, 0), window=self.batch_list_frame, anchor="nw")

        def _on_frame_configure(_evt=None):
            self.batch_canvas.configure(scrollregion=self.batch_canvas.bbox("all"))

        def _on_canvas_configure(evt):
            # make inner frame width follow canvas width
            try:
                self.batch_canvas.itemconfig(self.batch_canvas_window, width=evt.width)
            except Exception:
                pass

        self.batch_list_frame.bind("<Configure>", _on_frame_configure)
        self.batch_canvas.bind("<Configure>", _on_canvas_configure)

        # Run buttons
        run = ttk.Frame(info)
        run.pack(fill="x", padx=4, pady=(0, 5))

        self.btn_batch_preview = ttk.Button(run, text="Run batch preview", command=lambda: self._run_batch("preview"))
        self.btn_batch_preview.pack(side="left", padx=4)

        self.btn_batch_export = ttk.Button(run, text="Run batch export", command=lambda: self._run_batch("export"))
        self.btn_batch_export.pack(side="left", padx=4)

        # Runtime state
        self.batch_vars: dict[str, tk.BooleanVar] = {}
        self._batch_queue: list[str] = []
        self._batch_mode: str = ""
        self._batch_results: list[tuple[str, str]] = []

        # initial populate (real refresh happens after config load)
        self._refresh_batch_profile_list()

    def _refresh_batch_profile_list(self, prefer_config: bool = False) -> None:
        names = self._get_profile_names()
        if not names:
            names = ["Default"]

        # preserve selection (case-insensitive). During startup we may want to ignore runtime UI state
        # and prefer what was saved in config.
        old_sel = {} if prefer_config else {k.lower(): v.get() for k, v in getattr(self, "batch_vars", {}).items()}
        # if no runtime selection yet, try load from config (only if previously saved)
        cfg_sel: Set[str] = set()
        has_cfg_sel = self._has_saved_batch_selection()
        if not old_sel and has_cfg_sel:
            cfg_sel = self._get_batch_selection_from_config()

        # clear UI
        if hasattr(self, "batch_list_frame"):
            for w in self.batch_list_frame.winfo_children():
                w.destroy()

        self.batch_vars = {}
        any_checked = False
        active = (self._cp.get(SECTION_APP, "active_profile", fallback="Default") or "Default").strip()

        for name in names:
            initial = old_sel.get(name.lower(), (name.lower() in cfg_sel) if has_cfg_sel else False)
            var = tk.BooleanVar(value=initial)
            self.batch_vars[name] = var
            any_checked = any_checked or var.get()

            cb = ttk.Checkbutton(self.batch_list_frame, text=name, variable=var, command=self._on_batch_selection_changed)
            cb.pack(anchor="w", padx=4, pady=1)

        # if nothing selected and there was NO saved selection, default to active profile
        if names and not any_checked and not has_cfg_sel:
            for n in names:
                if n.lower() == active.lower():
                    self.batch_vars[n].set(True)
                    any_checked = True
                    break

        # keep config in sync with what's shown
        self._store_batch_selection_to_config()

        # status line
        if hasattr(self, "lbl_batch_status"):
            self.lbl_batch_status.configure(text=f"{len(names)} profiles — selected {len(self._get_selected_batch_profiles())}")

        # refresh scrollregion
        if hasattr(self, "batch_canvas"):
            try:
                self.batch_canvas.configure(scrollregion=self.batch_canvas.bbox("all"))
            except Exception:
                pass

    def _batch_select_all(self) -> None:
        for v in getattr(self, "batch_vars", {}).values():
            v.set(True)
        self._on_batch_selection_changed()

    def _batch_select_none(self) -> None:
        for v in getattr(self, "batch_vars", {}).values():
            v.set(False)
        self._on_batch_selection_changed()

    def _get_selected_batch_profiles(self) -> list[str]:
        out: list[str] = []
        for name, var in getattr(self, "batch_vars", {}).items():
            if var.get():
                out.append(name)
        out.sort(key=lambda x: x.lower())
        return out

    def _read_profile_settings(self, name: str):
        sec = self._profile_section(name)
        sec_real = self._sec_ci(sec) or sec
        if sec_real not in self._cp:
            raise ValueError(f"Profile not found: {name}")

        s = self._cp[sec_real]

        project_dir = normalize_ui_path(s.get("project_dir", str(get_default_project_dir())))
        root = Path(project_dir).resolve()

        include_patterns = normalize_patterns(parse_csv_list(s.get("include_patterns", DEFAULT_INCLUDE)))
        exclude_dirs = {x.lower() for x in parse_csv_list(s.get("exclude_dirs", DEFAULT_EXCLUDE_DIRS))}

        add_timestamp = s.getboolean("add_timestamp", fallback=False)
        keep_old = parse_timestamp_keep_old_value(s.get("timestamp_keep_old", DEFAULT_TIMESTAMP_KEEP_OLD))
        skip_binary = s.getboolean("skip_binary", fallback=True)
        header_full_path = s.getboolean("header_full_path", fallback=False)
        export_format = normalize_export_format(s.get("export_format", DEFAULT_EXPORT_FORMAT))

        compression = normalize_export_compression(s.get("export_compression", DEFAULT_EXPORT_COMPRESSION))
        out_str = normalize_ui_path(s.get("output_file", "").strip())
        out_path, export_format, _, _ = resolve_cold_readable_export(
            root, out_str, add_timestamp, export_format, compression,
            cold_ascii=s.getboolean("cold_ascii", fallback=False),
        )

        return root, out_path, include_patterns, exclude_dirs, skip_binary, header_full_path, add_timestamp, keep_old, export_format

    def _read_profile_compression(self, name: str) -> tuple[str, int]:
        # Separate from the legacy 9-item settings tuple used by Batch callers.
        cp = vars(self).get("_cp")
        if cp is None:
            return DEFAULT_EXPORT_COMPRESSION, int(DEFAULT_ZIP_LEVEL)
        section = f"{PROFILE_PREFIX}{name}"
        actual = next((key for key in cp.sections() if key.lower() == section.lower()), section)
        if actual not in cp:
            return DEFAULT_EXPORT_COMPRESSION, int(DEFAULT_ZIP_LEVEL)
        profile = cp[actual]
        compression = normalize_export_compression(profile.get("export_compression", DEFAULT_EXPORT_COMPRESSION))
        return (
            compression,
            normalize_zip_level(profile.get("zip_level", profile.get("xz_level", DEFAULT_ZIP_LEVEL)),
                                strict=compression == EXPORT_COMPRESSION_ZIP),
        )

    def _set_batch_running(self, running: bool) -> None:
        try:
            self.btn_batch_preview.configure(state=("disabled" if running else "normal"))
            self.btn_batch_export.configure(state=("disabled" if running else "normal"))
        except Exception:
            pass

    def _run_batch(self, mode: str) -> None:
        runtime = getattr(self, "_export_runtime", None)
        if (getattr(self, "_export_async_enabled", False) and mode == "export"
                and ((runtime is not None and runtime.active)
                     or getattr(self, "_batch_active", False))):
            messagebox.showinfo("Batch", "Another export is already active.")
            return
        selected = self._get_selected_batch_profiles()
        if not selected:
            messagebox.showerror("Batch", "Select at least one profile.")
            return

        # Remember current batch selection for next run
        self._store_batch_selection_to_config()

        # Persist the current profile silently (so batch sees latest saved state for it)
        self._save_config(silent=True)

        self._batch_queue = list(selected)
        self._batch_mode = mode
        self._batch_results = []
        self._batch_cancel_requested = False
        self._batch_active = bool(
            getattr(self, "_export_async_enabled", False) and mode == "export"
        )
        self._set_batch_running(True)
        self.lbl_batch_status.configure(text=f"Running {mode}: 0/{len(self._batch_queue)}")
        self._log(f"Batch start ({mode}): {', '.join(selected)}")

        self.after(10, self._batch_step)

    def _batch_step(self) -> None:
        if (not getattr(self, "_export_async_enabled", False)
                or self._batch_mode != "export"):
            self._batch_step_synchronous()
            return
        if self._export_ui_closing:
            self._batch_queue.clear()
            return
        runtime = self._export_runtime
        if runtime is not None and runtime.active:
            return
        if not self._batch_queue:
            ok = sum(1 for _, status in self._batch_results if status == "OK")
            err = sum(1 for _, status in self._batch_results if status == "ERR")
            cancelled = sum(1 for _, status in self._batch_results if status == "CANCELLED")
            self._set_batch_running(False)
            self.lbl_batch_status.configure(
                text=f"Done: OK {ok}, Errors {err}, Cancelled {cancelled}"
            )
            self._log(f"Batch done: OK {ok}, Errors {err}, Cancelled {cancelled}")
            self._batch_current_name = ""
            self._batch_cancel_requested = False
            self._batch_active = False
            messagebox.showinfo(
                "Batch done",
                f"Completed.\nOK: {ok}\nErrors: {err}\nCancelled: {cancelled}",
            )
            if (not self._export_ui_closing and self._watch_running
                    and self._watch_export_pending):
                self._watch_export_pending = False
                self.after(10, self._watch_export_now)
            return

        name = self._batch_queue.pop(0)
        self._batch_current_name = name
        done = len(self._batch_results) + 1
        total = done + len(self._batch_queue)
        self.lbl_batch_status.configure(text=f"Running export: {done}/{total}")
        try:
            job = self._capture_batch_export_job(name)
            self._start_export_job(job, "batch")
        except Exception as e:
            self._batch_results.append((name, "ERR"))
            self._log(f"[{name}] ERROR: {e}")
            self._batch_current_name = ""
            self.after(10, self._batch_step)

    def _finish_batch_export(
        self, state: str, result: xrt.ExportResult | None, error: BaseException | None,
    ) -> None:
        name = self._batch_current_name
        if state == xrt.COMPLETED and result is not None:
            status = "OK"
            cleanup_msg = ""
            if result.deleted_old or result.failed_delete:
                cleanup_msg = (
                    f"; timestamp cleanup deleted {result.deleted_old}, "
                    f"failed {result.failed_delete}"
                )
            self._log(
                f"[{name}] OK: exported {result.included} files -> {result.output_path} "
                f"(skipped read errors: {result.skipped}{cleanup_msg})"
            )
            self._log_metrics(result.metrics)
        elif state == xrt.CANCELLED:
            status = "CANCELLED"
            self._log(f"[{name}] CANCELLED")
        else:
            status = "ERR"
            self._log(f"[{name}] ERROR: {error}")
        self._batch_results.append((name, status))
        self._batch_current_name = ""
        if status == "ERR" and self._batch_cancel_requested:
            self._batch_queue.clear()
        self.after(10, self._batch_step)

    def _batch_step_synchronous(self) -> None:
        total = len(self._batch_queue) + len(self._batch_results)

        if not self._batch_queue:
            # done
            ok = sum(1 for _, status in self._batch_results if status == "OK")
            err = sum(1 for _, status in self._batch_results if status != "OK")
            self._set_batch_running(False)
            self.lbl_batch_status.configure(text=f"Done: OK {ok}, Errors {err}")
            self._log(f"Batch done: OK {ok}, Errors {err}")
            messagebox.showinfo("Batch done", f"Completed.\nOK: {ok}\nErrors: {err}")
            return

        name = self._batch_queue.pop(0)
        done = len(self._batch_results) + 1
        self.lbl_batch_status.configure(text=f"Running {self._batch_mode}: {done}/{done + len(self._batch_queue)}")

        try:
            root, out_path, patterns, exclude_dirs, skip_binary, header_full_path, add_timestamp, keep_old, export_format = self._read_profile_settings(name)
            if not root.exists():
                raise FileNotFoundError(f"Project folder does not exist: {root}")

            if self._batch_mode == "preview":
                exclude_files = build_output_exclude_files(out_path, add_timestamp)
                files = collect_files(root, exclude_dirs, patterns, skip_binary, exclude_files=exclude_files)
                self._log(f"[{name}] Preview: {len(files)} files from: {root}")
            else:
                # Legacy test/dummy application objects may supply only the
                # original saved-settings tuple, with no profile config.
                compression, zip_level = DumpItApp._read_profile_compression(self, name)
                included, skipped = export_to_file(
                    root=root,
                    out_path=out_path,
                    exclude_dirs=exclude_dirs,
                    patterns=patterns,
                    skip_binary=skip_binary,
                    header_full_path=header_full_path,
                    profile_name=name,
                    exclude_files=build_output_exclude_files(out_path, add_timestamp),
                    export_format=export_format,
                    compression=compression,
                    zip_level=zip_level,
                    cold_ascii=(self._cp[self._sec_ci(self._profile_section(name)) or self._profile_section(name)]
                                .getboolean("cold_ascii", fallback=False)
                                if compression == EXPORT_COMPRESSION_COLD
                                and vars(self).get("_cp") is not None else False),
                )
                cleanup_msg = ""
                if add_timestamp:
                    deleted_old, failed_delete = cleanup_old_timestamped_outputs(out_path, keep_old)
                    if deleted_old or failed_delete:
                        cleanup_msg = f"; timestamp cleanup deleted {deleted_old}, failed {failed_delete}"
                self._log(f"[{name}] OK: exported {included} files -> {out_path} (skipped read errors: {skipped}{cleanup_msg})")

            self._batch_results.append((name, "OK"))
        except Exception as e:
            self._batch_results.append((name, "ERR"))
            self._log(f"[{name}] ERROR: {e}")

        # keep UI responsive
        self.after(10, self._batch_step)


def _crash_log_path() -> Path:
    # log nel config folder (stesso posto del dumpit.ini)
    p = get_config_path()
    return p.with_suffix(".crash.log")

def main() -> None:
    try:
        app = DumpItApp()

        # cattura errori anche dentro callback Tkinter
        def _tk_report(exc, val, tb):
            import traceback
            _crash_log_path().write_text("".join(traceback.format_exception(exc, val, tb)), encoding="utf-8")
            messagebox.showerror("DumpIt crash", f"Error saved to:\n{_crash_log_path()}")

        app.report_callback_exception = _tk_report  # type: ignore
        app.mainloop()
    except Exception as e:
        import traceback
        _crash_log_path().write_text(traceback.format_exc(), encoding="utf-8")
        # su build -w non vedrai niente, ma il file log resta
        raise

if __name__ == "__main__":
    main()
