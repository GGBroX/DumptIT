"""DUMP-READABLE-01-A codec acceptance and negative tests."""
import hashlib
import json
from pathlib import Path

import pytest

from dumpit_tool.readable_codec import (
    ReadableArchiveError,
    decode_readable,
    encode_readable,
    restore_readable,
)


def test_exact_roundtrip_crlf_bom_unicode_delimiters_and_no_final_newline():
    files = {
        "src/bom.py": b"\xef\xbb\xbfprint('hello')\r\n",
        "src/marker.txt": b"@END 1\n@DATA 1 2\n@DONE\n",
        "src/nofinal.py": b"x = '\xc3\xa8'",
        "empty.txt": b"",
    }
    archive = encode_readable(files)
    assert archive.startswith(b"DUMPIT-READABLE/1\n")
    assert decode_readable(archive) == files


def test_same_output_independent_of_mapping_order():
    first = {"z.py": b"x\n", "a.py": b"y\n"}
    second = {"a.py": b"y\n", "z.py": b"x\n"}
    assert encode_readable(first) == encode_readable(second)


def test_duplicate_files_are_referenced_and_exact():
    files = {"a.py": b"content\n", "b.py": b"content\n"}
    archive = encode_readable(files)
    assert b"@REF 2 1\n" in archive
    assert archive.count(b"content\n") == 1
    assert decode_readable(archive) == files


@pytest.mark.parametrize("name", ["../escape.py", "/etc/passwd", "C:/win.py", "a//b", "a/./b", "a\\b", "a/../b", "CON.txt", "foo?.py", "a/b.", "AUX", "name "])
def test_unsafe_paths_refused(name):
    with pytest.raises(ReadableArchiveError):
        encode_readable({name: b"ok"})


def test_conflicting_case_paths_refused():
    with pytest.raises(ReadableArchiveError):
        encode_readable({"A.txt": b"a", "a.txt": b"b"})


def test_invalid_utf8_refused():
    with pytest.raises(ReadableArchiveError):
        encode_readable({"bad.py": b"\xff"})


def test_tampering_detected_and_trailing_content_rejected():
    archive = encode_readable({"a.py": b"value = 1\n"})
    with pytest.raises(ReadableArchiveError):
        decode_readable(archive.replace(b"value = 1", b"value = 2"))
    with pytest.raises(ReadableArchiveError):
        decode_readable(archive + b"BAD")
    with pytest.raises(ReadableArchiveError):
        decode_readable(archive[:-1])


def test_dangling_reference_refused():
    archive = encode_readable({"a.py": b"X", "b.py": b"X"})
    with pytest.raises(ReadableArchiveError):
        decode_readable(archive.replace(b'"ref":1}', b'"ref":8}'))


def test_restore_validated_archive(tmp_path):
    files = {"nested/a.txt": b"A\r\n", "nested/b.txt": b"A\r\n"}
    target = tmp_path / "restored"
    written = restore_readable(encode_readable(files), target)
    assert len(written) == 2
    assert (target / "nested/a.txt").read_bytes() == files["nested/a.txt"]
    with pytest.raises(ReadableArchiveError):
        restore_readable(encode_readable(files), target)


def test_reject_modified_manifest_path():
    archive = encode_readable({"a.py": b"a"})
    with pytest.raises(ReadableArchiveError):
        decode_readable(archive.replace(b'"path":"a.py"', b'"path":"../a.py"'))


def test_duplicate_manifest_key_refused():
    archive = encode_readable({"a.txt": b"a"})
    tampered = archive.replace(b'"path":"a.txt"', b'"path":"a.txt","path":"b.txt"')
    with pytest.raises(ReadableArchiveError):
        decode_readable(tampered)
