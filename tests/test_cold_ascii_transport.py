"""Focused tests for COLD ASCII export, embedded decoder and output naming."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys

import pytest

import exporter_gui as gui
from dumpit_tool.cold_ascii import is_ascii_cold, restore_ascii_cold


def _project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "module.py").write_bytes(b"def find_me():\n    return 'alpha'\n")
    (root / "manual.al").write_bytes(b'codeunit 50500 "Demo" {}\n')
    return root


def test_ascii_archive_embedded_decoder_and_import_roundtrip(tmp_path):
    root = _project(tmp_path)
    target = tmp_path / "project.txt"
    included, skipped = gui.export_to_file(
        root, target, set(), ["*.py", "*.al"], False, False,
        compression=gui.EXPORT_COMPRESSION_COLD, cold_ascii=True,
    )
    assert (included, skipped) == (2, 0)
    assert is_ascii_cold(target)
    assert target.read_bytes().isascii()
    assert b"# COLD-ASCII-PAYLOAD-BEGIN\n" in target.read_bytes()
    actual = gui._read_cold_files(target)
    assert actual == {"module.py": (root / "module.py").read_bytes(),
                      "manual.al": (root / "manual.al").read_bytes()}
    for op in ("verify", "list", "info", "find"):
        command = [sys.executable, str(target), op]
        if op == "find":
            command.append("alpha")
        run = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert run.returncode == 0, (op, run.stderr)
        assert json.loads(run.stdout)


def test_ascii_corruption_rejected_and_normal_zip_unaffected(tmp_path):
    root = _project(tmp_path)
    ascii_path = tmp_path / "a.txt"
    binary = tmp_path / "binary.txt"
    for path, compressed in ((ascii_path, True), (binary, False)):
        gui.export_to_file(root, path, set(), ["*.py", "*.al"], False, False,
                           compression=gui.EXPORT_COMPRESSION_COLD, cold_ascii=compressed)
    assert binary.read_bytes().startswith(b"PK\x03\x04")
    assert gui._read_cold_files(binary) == gui._read_cold_files(ascii_path)
    corrupted = tmp_path / "corrupt.cold"
    data = ascii_path.read_bytes()
    marker = b"# COLD-ASCII-PAYLOAD-BEGIN\n"
    position = data.index(marker) + len(marker) + 10
    corrupted.write_bytes(data[:position] + (b"z" if data[position:position+1] != b"z" else b"a") + data[position + 1:])
    with pytest.raises((ValueError, EOFError, OSError)):
        gui._read_cold_files(corrupted)


def test_output_extension_follows_explicit_flag(tmp_path):
    root = tmp_path
    def resolve(*, ascii=False, name="DATA.txt", timestamp=False, compression=None):
        return gui.resolve_cold_readable_export(
            root, name, timestamp, gui.EXPORT_FORMAT_STANDARD,
            compression or gui.EXPORT_COMPRESSION_COLD,
            cold_ascii=ascii,
        )
    assert resolve()[0].name == "DATA.txt.cold"
    assert resolve(ascii=True)[0].name == "DATA.txt"
    assert resolve(name="custom_name")[0].name == "custom_name.cold"
    assert resolve(ascii=True, name="custom_name")[0].name == "custom_name"
    assert resolve(name="DATA.cold")[0].name == "DATA.cold"
    assert resolve(ascii=True, name="DATA.cold")[0].name == "DATA.cold"
    assert resolve(timestamp=True)[0].name.endswith(".txt.cold")
    assert resolve(ascii=True, timestamp=True)[0].name.endswith(".txt")
    assert resolve(name="DATA.txt", compression=gui.EXPORT_COMPRESSION_NONE)[0].name == "DATA.txt"
