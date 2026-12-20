"""DUMP-COLD-01-A isolated codec acceptance and fail-closed tests.

Standard-library unittest only; no external test dependency is required.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zlib

import dumpit_tool.cold_codec as cold


def _stream(archive: bytes) -> io.BytesIO:
    return io.BytesIO(archive)


def _parts(archive: bytes):
    decoder = cold._Decoder(_stream(archive))
    header = decoder.parse_header()
    directory = decoder.parse_directory()
    records = []
    for page in range(len(directory)):
        values, _lines = decoder.read_page(page)
        records.extend(values)
    instructions = decoder.archive.read_at(
        header["instructions_offset"], header["instructions_bytes"]
    )
    payload = decoder.archive.read_at(header["payload_offset"], header["payload_bytes"])
    return records, payload, instructions, header["limits"]


def _rebuild(records, payload: bytes, instructions: bytes, limits) -> bytes:
    _header, header_region, directory, pages, _payload_offset = cold._layout_archive(
        records, instructions, limits
    )
    return header_region + instructions + directory + b"".join(pages) + payload + cold.END_MARKER


def _rebuild_modified(archive: bytes, modifier) -> bytes:
    records, payload, instructions, limits = _parts(archive)
    records = copy.deepcopy(records)
    modifier(records)
    return _rebuild(records, payload, instructions, limits)


def _wrapped(compressed: bytes) -> bytes:
    output = io.BytesIO()
    cold._write_b85_wrapped(output, compressed)
    return output.getvalue()


def _with_compressed(archive: bytes, compressed: bytes, *, method: str, size: int, sha: str) -> bytes:
    records, _payload, instructions, limits = _parts(archive)
    records = copy.deepcopy(records)
    segments = [record for record in records if record["type"] == "segment"]
    assert len(segments) == 1
    segment = segments[0]
    encoded = cold._encoded_length(len(compressed))
    segment.update({
        "stored_bytes": encoded + (encoded + 1023) // 1024,
        "encoded_bytes": encoded,
        "compressed_bytes": len(compressed),
        "method": method,
        "size": size,
        "sha256": sha,
    })
    return _rebuild(records, _wrapped(compressed), instructions, limits)


def _limits(**changes) -> dict[str, int]:
    result = dict(cold.DECODER_LIMITS)
    result.update(changes)
    return result


class ColdCodecTests(unittest.TestCase):
    def cold_error(self, match: str | None = None):
        if match is not None:
            return self.assertRaisesRegex(cold.ColdArchiveError, match)
        return self.assertRaises(cold.ColdArchiveError)

    def test_empty_archive_and_empty_only_files_roundtrip(self):
        empty = cold.encode_cold({})
        self.assertLess(len(empty), 16 * 1024)
        self.assertEqual(cold.info_cold(_stream(empty))["header"]["record_count"], 0)
        self.assertEqual(cold.pages_cold(_stream(empty))["total"], 0)
        self.assertEqual(cold.verify_cold(_stream(empty))["bytes_verified"], 0)

        archive = cold.encode_cold({"a": b"", "b": b""})
        self.assertEqual(cold.extract_cold(_stream(archive), "a"), b"")
        self.assertEqual(cold.extract_cold(_stream(archive), "b"), b"")
        report = cold.verify_cold(_stream(archive))
        self.assertEqual(report["files_verified"], 1)
        self.assertEqual(report["refs_verified"], 1)
        self.assertEqual(report["bytes_verified"], 0)

    def test_roundtrip_binary_multiline_base85_and_determinism(self):
        for method in cold.METHODS:
            with self.subTest(method=method):
                data = random.Random(12345).randbytes(150_000) + b"\xef\xbb\xbf\r\n\x00"
                files = {"z.bin": data, "a.txt": b"first\r\n", "empty": b"", "ref.bin": data}
                archive = cold.encode_cold(files, method=method)
                self.assertEqual(
                    archive,
                    cold.encode_cold(dict(reversed(list(files.items()))), method=method),
                )
                for path, expected in files.items():
                    self.assertEqual(cold.extract_cold(_stream(archive), path), expected)
                report = cold.verify_cold(_stream(archive))
                self.assertEqual(report["verification_scope"], "FULL")
                self.assertEqual(report["authenticity"], "UNVERIFIED")
                self.assertEqual(report["source_fidelity"], "UNVERIFIED")
                self.assertEqual(report["refs_verified"], 1)

    def test_multiple_segments_and_selective_extraction(self):
        for method in cold.METHODS:
            with self.subTest(method=method):
                files = {
                    "a.bin": random.Random(1).randbytes(5000),
                    "b.bin": random.Random(2).randbytes(7000),
                }
                archive = cold.encode_cold(
                    files, method=method,
                    limits=_limits(segment_bytes=1024, segments_per_file=128),
                )
                calls = []
                original = cold._decode_segment

                def observed(decoder, segment, consume):
                    calls.append(segment)
                    return original(decoder, segment, consume)

                with mock.patch.object(cold, "_decode_segment", observed):
                    found = cold.find_cold(_stream(archive), "a.bin")
                    self.assertEqual(calls, [])
                    self.assertEqual(found["structural_scope"], "FULL")
                    self.assertEqual(found["payload_scope"], "NONE")
                    self.assertEqual(len(found["segments"]), 5)

                    data, report = cold.extract_with_report_cold(_stream(archive), "a.bin")
                    self.assertEqual(data, files["a.bin"])
                    self.assertEqual(len(calls), 5)
                    self.assertEqual(report["verification_scope"], "SELECTIVE")
                    self.assertEqual(report["segments_decoded"], 5)

                    calls.clear()
                    verified = cold.verify_cold(_stream(archive))
                    self.assertEqual(len(calls), 12)
                    self.assertEqual(verified["segment_decode_operations"], 12)

    def test_ref_is_direct_backward_and_verify_counts_logical_bytes(self):
        payload = b"shared payload" * 100
        archive = cold.encode_cold({"a.txt": payload, "b.txt": payload})
        records, _payload, _instructions, _limits = _parts(archive)
        file_record = next(record for record in records if record["type"] == "file")
        ref_record = next(record for record in records if record["type"] == "ref")
        self.assertEqual(ref_record["target"], file_record["id"])
        self.assertLess(records.index(file_record), records.index(ref_record))

        calls = []
        original = cold._decode_segment

        def observed(decoder, segment, consume):
            calls.append(segment)
            return original(decoder, segment, consume)

        with mock.patch.object(cold, "_decode_segment", observed):
            self.assertEqual(cold.extract_cold(_stream(archive), "b.txt"), payload)
            self.assertEqual(len(calls), 1)
            calls.clear()
            report = cold.verify_cold(_stream(archive))
            self.assertEqual(len(calls), 1)
            self.assertEqual(report["bytes_verified"], 2 * len(payload))
            self.assertEqual(report["segment_decode_operations"], 1)
            self.assertEqual(report["refs_verified"], 1)

    def test_orphan_segment_is_structurally_allowed_and_verified(self):
        archive = cold.encode_cold({"a.txt": b"a"}, method="literal")
        records, payload, instructions, limits = _parts(archive)
        records = copy.deepcopy(records)
        orphan = b"orphan"
        segment_id = max(record["id"] for record in records) + 1
        encoded = cold._encoded_length(len(orphan))
        records.append({
            "type": "segment", "id": segment_id, "offset": 0,
            "stored_bytes": encoded + (encoded + 1023) // 1024,
            "encoded_bytes": encoded, "compressed_bytes": len(orphan),
            "method": "literal", "size": len(orphan),
            "sha256": hashlib.sha256(orphan).hexdigest(),
        })
        rebuilt = _rebuild(records, payload + _wrapped(orphan), instructions, limits)
        self.assertEqual(cold.extract_cold(_stream(rebuilt), "a.txt"), b"a")
        report = cold.verify_cold(_stream(rebuilt))
        self.assertEqual(report["unique_segments_verified"], 2)
        self.assertEqual(report["bytes_verified"], 1 + len(orphan))

    def test_directory_pagination_offsets_and_page_scope(self):
        files = {f"f{index:02d}.txt": bytes([index]) for index in range(20)}
        archive = cold.encode_cold(files, method="literal", limits=_limits(page_records=3))
        pages = cold.pages_cold(_stream(archive), offset=1, limit=2)
        self.assertEqual(pages["offset"], 1)
        self.assertEqual(pages["limit"], 2)
        self.assertEqual(len(pages["pages"]), 2)
        self.assertEqual(pages["pages"][0]["page"], 1)
        self.assertEqual(pages["payload_scope"], "NONE")
        first = cold.page_cold(_stream(archive), 0)
        second = cold.page_cold(_stream(archive), 1)
        self.assertEqual(first["page"]["first_record"], 0)
        self.assertEqual(second["page"]["first_record"], first["page"]["last_record"] + 1)
        self.assertEqual(second["verification_scope"], "PAGE_ONLY")
        with self.cold_error():
            cold.pages_cold(_stream(archive), offset=-1)
        with self.cold_error():
            cold.page_cold(_stream(archive), 999)

    def test_unsafe_or_noncanonical_paths_refused(self):
        names = [
            "", "/etc/passwd", "../escape", "a/../../escape", "a//b", "a/./b",
            "a\\b", "C:/win.py", "c:foo", "a/b.", "a/b ", "CON.txt", "com1",
            "dir/file.txt:stream", "dir/sub:ads/name", "a*b", "a?b",
            'a"b', "a<b", "a>b", "a|b", "dir/nested|name.txt",
            "a/\x00b", "a/\u200db", "e\u0301.txt",
        ]
        for name in names:
            with self.subTest(name=name), self.cold_error():
                cold.encode_cold({name: b"ok"})

    def test_unicode_nfc_full_casefold_collisions_refused(self):
        with self.cold_error():
            cold.encode_cold({"Straße.txt": b"a", "STRASSE.txt": b"b"})
        with self.cold_error():
            cold.encode_cold({"A.txt": b"a", "a.txt": b"b"})

    def test_unicode_15_1_delta_profile_and_roundtrip(self):
        report = cold.unicode_profile_report()
        self.assertEqual(report["contracted_unicode"], "15.1.0")
        self.assertEqual(report["profile"], "15.1.0+static-ucd-15.0.0+normative-delta-r2")
        self.assertEqual(report["runtime_unicode"], cold.unicodedata.unidata_version)
        self.assertEqual(report["runtime_unicode_usage"], "diagnostic_only")
        self.assertTrue(report["runtime_independent"])
        self.assertEqual(report["full_casefold_mappings"], 1530)
        self.assertEqual(cold._unicode_category("\u2ffc"), "So")
        self.assertEqual(cold._unicode_category("\u31ef"), "So")
        self.assertEqual(cold._unicode_category("\U0002ebf0"), "Lo")
        self.assertEqual(cold._unicode_category("\U0002ee5d"), "Lo")
        self.assertEqual(cold._unicode_category("\U0002ee5e"), "Cn")
        path = "delta-\u2ffc-\U0002ebf0.txt"
        archive = cold.encode_cold({path: b"unicode"})
        self.assertEqual(cold.extract_cold(_stream(archive), path), b"unicode")

    def test_unicode_runtime_does_not_affect_codec(self):
        path = "delta-\u2ffc-\U0002ebf0.txt"
        with mock.patch.object(cold.unicodedata, "unidata_version", "14.0.0"), mock.patch.object(
            cold.unicodedata, "normalize", side_effect=AssertionError("runtime NFC used")
        ), mock.patch.object(
            cold.unicodedata, "category", side_effect=AssertionError("runtime category used")
        ):
            self.assertEqual(cold._unicode_nfc("e\u0301"), "\u00e9")
            self.assertEqual(cold._unicode_full_casefold("Stra\u00dfe"), "strasse")
            self.assertEqual(cold._unicode_category("\U0002ebf0"), "Lo")
            archive = cold.encode_cold({path: b"runtime-independent"})
            self.assertEqual(cold.decode_cold(_stream(archive)), {path: b"runtime-independent"})
            self.assertEqual(cold.unicode_profile_report()["runtime_unicode"], "14.0.0")

    def test_unicode_static_nfc_and_casefold_vectors(self):
        nfc_vectors = {
            "e\u0301": "\u00e9",
            "A\u030a\u0301": "\u01fa",
            "A\u0301\u030a": "\u00c1\u030a",
            "\u1e0b\u0323": "\u1e0d\u0307",
            "\u0628\u0651\u064e": "\u0628\u064e\u0651",
            "\u1100\u1161\u11a8": "\uac01",
            "\uac00\u11a8": "\uac01",
            "\u0915\u093c": "\u0915\u093c",
            "\u0958": "\u0915\u093c",
            "\u2126": "\u03a9",
        }
        for source, expected in nfc_vectors.items():
            with self.subTest(source=ascii(source)):
                self.assertEqual(cold._unicode_nfc(source), expected)
        casefold_vectors = {
            "Stra\u00dfe": "strasse",
            "\u0130": "i\u0307",
            "\u1fd3": "\u03b9\u0308\u0301",
            "\u1fe3": "\u03c5\u0308\u0301",
            "\ufb05": "st",
            "\u2ffc": "\u2ffc",
            "\U0002ebf0": "\U0002ebf0",
        }
        for source, expected in casefold_vectors.items():
            with self.subTest(source=ascii(source)):
                self.assertEqual(cold._unicode_full_casefold(source), expected)

    def test_unicode_15_1_delta_boundaries_and_identity(self):
        categories = {
            0x2FFB: "So", 0x2FFC: "So", 0x2FFF: "So", 0x3000: "Zs",
            0x31EE: "Cn", 0x31EF: "So", 0x31F0: "Lo",
            0x2EBEF: "Cn", 0x2EBF0: "Lo", 0x2EE5D: "Lo", 0x2EE5E: "Cn",
        }
        for cp, expected in categories.items():
            with self.subTest(cp=f"U+{cp:04X}"):
                char = chr(cp)
                self.assertEqual(cold._unicode_category(char), expected)
        for first, last, _category in cold._unicode.DELTA_RANGES:
            for cp in range(first, last + 1):
                char = chr(cp)
                self.assertEqual(cold._unicode_nfc(char), char)
                self.assertEqual(cold._unicode_full_casefold(char), char)

    def test_r1_archive_bytes_remain_compatible(self):
        files = {
            "delta-\u2ffc-\U0002ebf0.txt": "Unicode 15.1: \u2ffc \U0002ebf0\n".encode("utf-8"),
            "caf\u00e9.txt": b"caf\xc3\xa9\r\n",
            "Stra\u00dfe.txt": b"sharp s\n",
            "alias.txt": "Unicode 15.1: \u2ffc \U0002ebf0\n".encode("utf-8"),
            "empty": b"",
        }
        archive = cold.encode_cold(files, method="zlib")
        self.assertEqual(len(archive), 2436)
        self.assertEqual(
            hashlib.sha256(archive).hexdigest(),
            "7c8e37cffcd4c3ea59c888c990084db2bec8cfe1899a4441835f5142c9da46e6",
        )
        self.assertEqual(cold.decode_cold(_stream(archive)), files)
        self.assertEqual(cold.verify_cold(_stream(archive))["verification_scope"], "FULL")

    def test_noncanonical_json_refused(self):
        lines = [
            b'{"b":1,"a":2}\n', b'{"a":1,"a":2}\n', b'{"a":1.0}\n',
            b'{"a":-0}\n', b'{"a":1e2}\n', b'{"a":NaN}\n',
            b'{"a":"\\u0061"}\n', b'{"a":1} \n', b'{"a":"\x01"}\n',
            b'{"a":"e\xcc\x81"}\n', b'{"a":1}\r\n', b'{"a":01}\n',
        ]
        for line in lines:
            with self.subTest(line=line), self.cold_error():
                cold._parse_json_line(line, 1024)

    def test_canonical_json_unicode_and_escaping_accepted(self):
        line = '{"a":1,"é":"\\\"\\\\"}\n'.encode("utf-8")
        value = cold._parse_json_line(line, 1024)
        self.assertEqual(cold._canonical_json(value) + b"\n", line)

    def test_manifest_schema_id_and_reference_failures(self):
        base = cold.encode_cold({"a.txt": b"same", "b.txt": b"same", "c.txt": b"other"})

        def unknown_field(records):
            records[0]["unexpected"] = 1

        def duplicate_id(records):
            records[1]["id"] = records[0]["id"]

        def missing_ref(records):
            next(record for record in records if record["type"] == "ref")["target"] = 999999

        def forward_ref(records):
            ref = next(record for record in records if record["type"] == "ref")
            later_file = next(
                record for record in records
                if record["type"] == "file" and records.index(record) > records.index(ref)
            )
            ref["target"] = later_file["id"]

        for modifier in (unknown_field, duplicate_id, missing_ref, forward_ref):
            with self.subTest(modifier=modifier.__name__), self.cold_error():
                cold.verify_cold(_stream(_rebuild_modified(base, modifier)))

        def ref_to_ref(records):
            refs = [record for record in records if record["type"] == "ref"]
            refs[1]["target"] = refs[0]["id"]

        two_refs = cold.encode_cold({"a": b"x", "b": b"x", "c": b"x"})
        with self.cold_error():
            cold.verify_cold(_stream(_rebuild_modified(two_refs, ref_to_ref)))

    def test_manifest_path_collision_and_non_nfc_path_rejected(self):
        base = cold.encode_cold({"a.txt": b"a", "b.txt": b"b"})

        def collision(records):
            files = [record for record in records if record["type"] == "file"]
            files[1]["path"] = "A.TXT"

        def non_nfc(records):
            files = [record for record in records if record["type"] == "file"]
            files[1]["path"] = "e\u0301.txt"

        for modifier in (collision, non_nfc):
            with self.subTest(modifier=modifier.__name__), self.cold_error():
                cold.verify_cold(_stream(_rebuild_modified(base, modifier)))

    def test_overlapping_segment_intervals_rejected_by_index(self):
        limits = _limits()
        index = cold._Index()
        common = {
            "stored_bytes": 3, "encoded_bytes": 2, "compressed_bytes": 1,
            "method": "literal", "size": 1,
            "sha256": hashlib.sha256(b"x").hexdigest(),
        }
        index.add({"type": "segment", "id": 1, "offset": 100, **common}, 0, limits)
        index.add({"type": "segment", "id": 2, "offset": 100, **common}, 1, limits)
        index.build_id_order()
        with self.cold_error("ordered and contiguous"):
            index.resolve_references({"payload_offset": 100, "payload_bytes": 6})

    def test_base85_noncanonical_quantum_rejected_but_find_does_not_decode(self):
        archive = cold.encode_cold({"a": b"X"}, method="literal")
        header = cold.info_cold(_stream(archive))["header"]
        offset = header["payload_offset"]
        self.assertEqual(archive[offset:offset + 2], b"SO")
        tampered = archive[:offset] + b"SP" + archive[offset + 2:]
        self.assertEqual(cold.find_cold(_stream(tampered), "a")["path"], "a")
        with self.cold_error("Non-canonical"):
            cold.extract_cold(_stream(tampered), "a")

    def test_base85_wrapping_and_payload_hash_tampering_rejected(self):
        archive = cold.encode_cold({"a": b"X"}, method="literal")
        offset = cold.info_cold(_stream(archive))["header"]["payload_offset"]
        wrapping = archive[:offset + 2] + b"0" + archive[offset + 3:]
        with self.cold_error():
            cold.extract_cold(_stream(wrapping), "a")
        payload = archive[:offset] + b"00" + archive[offset + 2:]
        with self.cold_error("SHA-256"):
            cold.extract_cold(_stream(payload), "a")

    def test_page_hash_tampering_trailing_bytes_and_truncation_rejected(self):
        archive = cold.encode_cold({"a.txt": b"payload"})
        header = cold.info_cold(_stream(archive))["header"]
        page_offset = header["manifest_offset"]
        tampered = archive[:page_offset] + bytes([archive[page_offset] ^ 1]) + archive[page_offset + 1:]
        with self.cold_error("page SHA-256"):
            cold.verify_cold(_stream(tampered))
        with self.cold_error():
            cold.info_cold(_stream(archive + b"BAD"))
        with self.cold_error():
            cold.info_cold(_stream(archive[:-1]))

    def test_impossible_page_count_rejected_before_directory_iteration(self):
        archive = cold.encode_cold({"a": b""})
        self.assertEqual(archive.count(b'"page_count":1'), 1)
        tampered = archive.replace(b'"page_count":1', b'"page_count":9', 1)
        with self.cold_error("Page count"):
            cold.info_cold(_stream(tampered))

    def test_invalid_declared_limits_rejected(self):
        cases = [
            ("manifest_bytes", 128 * cold.MiB), ("base85_wrap", 512),
            ("ref_depth", 2), ("page_records", 0),
        ]
        for key, value in cases:
            with self.subTest(key=key), self.cold_error():
                cold._validate_limits(_limits(**{key: value}))

    def test_truncated_and_concatenated_compressed_streams_rejected(self):
        import bz2

        data = b"payload" * 100
        for method in ("zlib", "bzip2", "xz"):
            with self.subTest(method=method):
                archive = cold.encode_cold({"a": data}, method=method)
                if method == "zlib":
                    compressed = zlib.compress(data, 9)
                elif method == "bzip2":
                    compressed = bz2.compress(data, 9)
                else:
                    compressed = lzma.compress(
                        data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
                        filters=[{"id": lzma.FILTER_LZMA2, "preset": 9}],
                    )
                sha = hashlib.sha256(data).hexdigest()
                truncated = _with_compressed(
                    archive, compressed[:-1], method=method, size=len(data), sha=sha
                )
                with self.cold_error():
                    cold.extract_cold(_stream(truncated), "a")
                concatenated = _with_compressed(
                    archive, compressed + compressed, method=method, size=len(data), sha=sha
                )
                with self.cold_error():
                    cold.extract_cold(_stream(concatenated), "a")

    def test_xz_crc32_padding_and_excessive_dictionary_rejected(self):
        data = b"xz profile" * 100
        base = cold.encode_cold({"a": data}, method="xz")
        sha = hashlib.sha256(data).hexdigest()
        crc32 = lzma.compress(
            data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
            filters=[{"id": lzma.FILTER_LZMA2, "preset": 9}],
        )
        with self.cold_error("CRC64"):
            cold.extract_cold(_stream(_with_compressed(
                base, crc32, method="xz", size=len(data), sha=sha
            )), "a")

        valid = lzma.compress(
            data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
            filters=[{"id": lzma.FILTER_LZMA2, "preset": 9}],
        )
        with self.cold_error():
            cold.extract_cold(_stream(_with_compressed(
                base, valid + b"\x00" * 4, method="xz", size=len(data), sha=sha
            )), "a")

        excessive = bytearray(valid)
        self.assertEqual(excessive[14], 0x21)
        self.assertEqual(excessive[15], 1)
        excessive[16] = 30
        block_end = 12 + (excessive[12] + 1) * 4
        crc_position = block_end - 4
        struct.pack_into("<I", excessive, crc_position, zlib.crc32(excessive[12:crc_position]))
        with self.cold_error("dictionary"):
            cold.extract_cold(_stream(_with_compressed(
                base, bytes(excessive), method="xz", size=len(data), sha=sha
            )), "a")

    @unittest.skipUnless(shutil.which("xz"), "xz CLI not available")
    def test_xz_multiple_blocks_rejected(self):
        data = random.Random(99).randbytes(20_000)
        generated = subprocess.run(
            ["xz", "--format=xz", "--check=crc64", "--block-size=1024", "-c"],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=True, timeout=30,
        ).stdout
        base = cold.encode_cold({"a": data}, method="xz")
        rebuilt = _with_compressed(
            base, generated, method="xz", size=len(data),
            sha=hashlib.sha256(data).hexdigest(),
        )
        with self.cold_error("exactly one block"):
            cold.extract_cold(_stream(rebuilt), "a")

    def test_instructions_are_informative_and_never_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-exist"
            instructions = (
                f"import pathlib\npathlib.Path({str(marker)!r}).write_text('executed')\n"
            ).encode()
            archive = cold.encode_cold({"a.txt": b"data"}, instructions=instructions)
            cold.info_cold(_stream(archive))
            cold.verify_cold(_stream(archive))
            cold.extract_cold(_stream(archive), "a.txt")
            self.assertFalse(marker.exists())

    def test_high_expansion_within_absolute_limit_is_accepted(self):
        data = b"\x00" * (8 * cold.MiB)
        for method in ("zlib", "bzip2", "xz"):
            with self.subTest(method=method):
                archive = cold.encode_cold({"zero.bin": data}, method=method)
                extracted = cold.extract_cold(_stream(archive), "zero.bin")
                self.assertEqual(len(extracted), 8 * cold.MiB)
                self.assertEqual(hashlib.sha256(extracted).digest(), hashlib.sha256(data).digest())
                report = cold.verify_cold(_stream(archive))
                self.assertEqual(report["bytes_verified"], 8 * cold.MiB)

    def test_checked_offset_overflow_is_refused(self):
        with self.cold_error("overflow"):
            cold._add(cold.UINT64_MAX, 1)

    def test_cli_operations_and_failure_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = cold.encode_cold({"a.txt": b"A\r\n\x00", "b.txt": b"A\r\n\x00"})
            path = Path(directory) / "sample.cold"
            path.write_bytes(archive)
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).parents[1])
            base = [sys.executable, "-m", "dumpit_tool.cold_codec"]
            info = subprocess.run(
                base + ["info", str(path)], capture_output=True, env=environment, timeout=30
            )
            self.assertEqual(info.returncode, 0, info.stderr)
            self.assertEqual(json.loads(info.stdout)["header"]["format"], cold.FORMAT)
            extracted = subprocess.run(
                base + ["extract", str(path), "b.txt"], capture_output=True,
                env=environment, timeout=30,
            )
            self.assertEqual(extracted.returncode, 0)
            self.assertEqual(extracted.stdout, b"A\r\n\x00")
            verified = subprocess.run(
                base + ["verify", str(path)], capture_output=True, env=environment, timeout=30
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["verification_scope"], "FULL")
            path.write_bytes(archive + b"BAD")
            failed = subprocess.run(
                base + ["verify", str(path)], capture_output=True, env=environment, timeout=30
            )
            self.assertEqual(failed.returncode, 2)
            self.assertEqual(failed.stdout, b"")
            self.assertIn(b"DUMP-COLD error:", failed.stderr)

    def test_os_supervisor_accepts_small_verify_within_approved_limits(self):
        if not shutil.which("prlimit") or not shutil.which("timeout"):
            self.skipTest("OS supervisor tools not available")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "supervised.cold"
            path.write_bytes(cold.encode_cold({"a.txt": b"supervised" * 1000}))
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).parents[1])
            command = [
                "prlimit", "--as=805306368", "--cpu=60", "timeout", "120",
                sys.executable, "-m", "dumpit_tool.cold_codec", "verify", str(path),
            ]
            result = subprocess.run(command, capture_output=True, env=environment, timeout=130)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["verification_scope"], "FULL")


if __name__ == "__main__":
    unittest.main()
