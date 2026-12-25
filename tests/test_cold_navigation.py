"""Context ranking, resumable outline and search filter of the COLD archive."""
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from dumpit_tool import cold_one
from dumpit_tool.cold_one import ArchiveError, Reader, context, matches, outline, pack_sources

ROOT = Path(__file__).resolve().parents[1]

# Ordinary questions about DumpIt itself, each with the identifier that answers it.
# A renamed function needs its new name here.
QUESTIONS = (
    ("how is a binary file detected", "is_probably_binary"),
    ("where do we write the zip archive atomically", "_write_zip_dump_atomic"),
    ("how are old timestamped outputs cleaned up", "cleanup_old_timestamped_outputs"),
    ("where is a backup created before applying a patch", "create_patch_backup"),
    ("how does the app detect that the operating system is in dark mode", "is_os_dark_mode_enabled"),
    ("where is a unified patch file parsed", "parse_unified_patch"),
    ("how is the project tree built for the llm export", "build_llm_project_tree"),
    ("what happens when I cancel an export", "_cancel_export"),
    ("how do we compare two dump snapshots", "compare_dump_snapshots"),
    ("how does drag and drop of a patch file work on windows", "enable_windows_file_drop"),
    ("which code schedules the next watch tick", "_schedule_watch_tick"),
    ("how is a profile renamed", "_profile_rename"),
    ("where is the html diff table rendered", "_render_html_diff_table"),
    ("how do we check that a relative path is safe", "safe_relative"),
    ("how is the receipt of an applied patch saved", "_save_patch_apply_receipt"),
    ("why is a source rejected when it changes during capture", "Source changed"),
    ("dove vengono risolti i target della patch", "patch_target"),
    ("come viene normalizzato il livello zip", "normalize_zip_level"),
)


class FullScan:
    """The same sources without any search filter."""

    def __init__(self, reader):
        self.files = reader.files
        self.iter_file = reader.iter_file


class ArchiveCase(unittest.TestCase):
    def archive(self, sources, **options):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "sources.cold"
        with self.path.open("w+b") as output:
            self.report = pack_sources(sources, output, **options)
        reader = Reader(self.path)
        self.addCleanup(reader.close)
        return reader


class ContextTests(ArchiveCase):
    def test_ordinary_questions_find_the_known_answer(self):
        sources = {
            path.relative_to(ROOT).as_posix(): path.read_bytes()
            for path in (ROOT / "exporter_gui.py", ROOT / "README.md", *(ROOT / "dumpit_tool").rglob("*.py"))
            if "tests" not in path.parts and path.name != "cold_embedded_decoder.py"
        }
        reader = self.archive(sources)
        for question, answer in QUESTIONS:
            with self.subTest(question=question):
                results = context(reader, question, limit=5)["results"]
                self.assertTrue(any(answer.lower() in item["preview"].lower() for item in results),
                                [item["preview"][:80] for item in results])

    def test_common_words_do_not_outweigh_a_distinctive_identifier(self):
        prose = b"This is the text where the order is written before the end of the page.\n"
        code = b"import risk\n\ndef submit(order):\n    if risk.KILL_SWITCH:\n        return None\n"
        reader = self.archive({"README.md": prose * 200, "src/gate.py": code})
        result = context(reader, "where is the kill switch evaluated before order submission")
        first = result["results"][0]
        self.assertEqual((first["path"], first["line"], first["byte_offset"]),
                         ("src/gate.py", 4, code.index(b"    if risk")))
        self.assertEqual(result["ignored_terms"], ["before", "is", "the", "where"])
        self.assertEqual({item["term"]: item["matching_lines"] for item in result["term_statistics"]},
                         {"kill": 1, "switch": 1, "evaluated": 0, "order": 201, "submission": 1})

    def test_word_forms_case_styles_and_exact_expressions(self):
        reader = self.archive({
            "a.py": b"def submitOrder():\n    pass\n",
            "b.py": b"def order_book():\n    pass\n",
            "c.txt": b"stopped trailing stops\n",
            "d.txt": "Responsabilit\u00e0 dell'ACQUIRENTE\n".encode(),
            "e.txt": "\u8a2d\u5b9a\u30d5\u30a1\u30a4\u30eb\u3092\u8aad\u3080\n".encode(),
            "f.txt": b"alpha retry beta limit\n" * 3 + b"the retry limit is 5\n",
        })
        for query, path in (("where do we submit an order", "a.py"),
                            ("order submission", "a.py"),
                            ("trailing stop", "c.txt"),
                            ("responsabilit\u00e0 degli acquirenti", "d.txt"),
                            ("\u30d5\u30a1\u30a4\u30eb", "e.txt")):
            with self.subTest(query=query):
                self.assertEqual(context(reader, query)["results"][0]["path"], path)
        self.assertEqual(context(reader, 'what is "retry limit is 5"')["results"][0]["line"], 4)
        self.assertEqual(context(reader, "the")["results"][0]["path"], "f.txt")
        self.assertEqual(context(reader, "zebra")["results"], [])
        with self.assertRaises(ArchiveError):
            context(reader, "?!")

    def test_every_matching_passage_is_reachable_page_by_page(self):
        sources = {f"m{i:02d}.py": b"".join(
            b"token = value_%d\n" % (n * (i + 1)) if n % 7 == i % 7 else b"# filler\n"
            for n in range(150)) for i in range(12)}
        reader = self.archive(sources)
        whole = context(reader, "token value", limit=1000)
        self.assertTrue(whole["complete"])
        self.assertIsNone(whole["next_start"])
        covered = {(item["path"], (item["line"] - 1) // cold_one.CONTEXT_PASSAGE_LINES)
                   for result in whole["results"]
                   for item in (result, *result["copies"])}
        expected = {(name, line // cold_one.CONTEXT_PASSAGE_LINES) for name, data in sources.items()
                    for line, text in enumerate(data.splitlines()) if b"token" in text}
        self.assertEqual(covered, expected)
        pages, start = [], 0
        while start is not None:
            page = context(reader, "token value", limit=7, start=start)
            pages += page["results"]
            start = page["next_start"]
        self.assertEqual(pages, whole["results"])

    def test_equal_files_are_reported_once_with_every_location(self):
        data = b"def trailing_stop():\n    pass\n"
        reader = self.archive({"x/a.py": data, "y/a.py": data, "z/a.py": data})
        result, = context(reader, "trailing stop")["results"]
        self.assertEqual(result["path"], "x/a.py")
        self.assertEqual(result["copy_count"], 2)
        self.assertEqual(result["copies"], [{"path": "y/a.py", "line": 1}, {"path": "z/a.py", "line": 1}])

    def test_very_long_lines_are_searched_to_the_end(self):
        data = b"first\n" + b"filler words " * 60000 + b"kill_switch = 1 " + b"tail " * 9000 + b"\nlast\n"
        result = context(self.archive({"one.js": data}), "kill switch")
        self.assertEqual(result["coverage"], "all_source_bytes")
        self.assertEqual(result["results"][0]["line"], 2)
        self.assertIn("kill_switch", result["results"][0]["preview"])


class OutlineTests(ArchiveCase):
    SOURCES = {
        "code.c": b"# Title\r\nint main()\r\n{\r\n    if (x) {\r\n        y();\r\n    }\r\n}\r\n" * 40,
        "data.json": b'{\n  "a": [\n    1\n  ],\n  "b": {\n    "c": 2\n  }\n}\n' * 30,
        "text.md": b"\n\n## One\nSECTION TITLE\nname:\n    value\n\n1. item\n" * 40,
        "plain.py": b"class A:\n    def f(self):\n        return [\n            1,\n        ]\n" * 40,
        "empty": b"",
    }

    def test_pages_of_any_size_join_into_the_full_outline(self):
        reader = self.archive(self.SOURCES)
        for path in self.SOURCES:
            whole = outline(reader, path, limit=10 ** 6)
            self.assertTrue(whole["complete"])
            self.assertIsNone(whole["next_cursor"])
            for limit in (1, 2, 3, 50):
                with self.subTest(path=path, limit=limit):
                    joined, cursor = [], None
                    while True:
                        page = outline(reader, path, limit=limit, cursor=cursor)
                        joined += page["candidates"]
                        cursor = page["next_cursor"]
                        if page["complete"]:
                            break
                        self.assertEqual(len(page["candidates"]), limit)
                    self.assertIsNone(cursor)
                    self.assertEqual(joined, whole["candidates"])

    def test_resuming_reads_only_from_the_cursor(self):
        reader = self.archive(self.SOURCES)
        cursor = outline(reader, "plain.py", limit=300)["next_cursor"]
        with mock.patch.object(reader, "iter_file", wraps=reader.iter_file) as reads:
            page = outline(reader, "plain.py", limit=5, cursor=cursor)
        first = page["candidates"][0]["byte_offset"]
        for call in reads.call_args_list:
            position = call.args[1] if len(call.args) > 1 else call.kwargs["offset"]
            self.assertGreater(position, first - 200)

    def test_foreign_or_altered_cursors_are_rejected(self):
        reader = self.archive(self.SOURCES)
        cursor = outline(reader, "code.c", limit=10)["next_cursor"]
        fields = cursor.split(".")
        moved = ".".join((*fields[:2], str(int(fields[2]) + 1), *fields[3:]))
        for path, value in (("data.json", cursor), ("code.c", moved), ("code.c", "x"), ("code.c", "")):
            with self.subTest(path=path, value=value), self.assertRaises(ArchiveError):
                outline(reader, path, cursor=value)
        with self.assertRaises(ArchiveError):
            outline(reader, "code.c", window_lines=7, cursor=cursor)

    def test_embedded_decoder_pages_outline_and_context(self):
        self.archive(self.SOURCES)

        def run(*arguments):
            done = subprocess.run([sys.executable, str(self.path), *arguments],
                                  capture_output=True, check=True, text=True, encoding="utf-8")
            return json.loads(done.stdout)

        first = run("outline", "code.c", "--limit", "4")
        second = run("outline", "code.c", "--limit", "4", "--cursor", first["next_cursor"])
        with Reader(self.path) as reader:
            self.assertEqual(first["candidates"] + second["candidates"],
                             outline(reader, "code.c", limit=8)["candidates"])
            self.assertEqual(run("context", "section title", "--limit", "2", "--start", "1")["results"],
                             context(reader, "section title", limit=3)["results"][1:])


class SearchFilterTests(ArchiveCase):
    @staticmethod
    def sources():
        words = [f"name_{i * 7919 % 100003:06d}" for i in range(4000)]
        files = {f"small/{i:03d}.py": (" ".join(words[i * 5:i * 5 + 5]) + "\n").encode() for i in range(300)}
        files["big.py"] = ("\n".join(words[1500:]) + "\n").encode()
        files["token.txt"] = b"x" * 200 + b"Needle" + b"x" * 200 + b"\n"
        files["empty"] = b""
        return files, words

    def test_filter_never_hides_a_match(self):
        files, words = self.sources()
        with mock.patch.object(cold_one, "BLOOM_MIN_BLOCKS", 1):
            reader = self.archive(files)
        self.assertTrue(self.report["bloom_indexed"])
        self.assertTrue(reader.verify_all()["verified"])
        for query in (*words[::400], "name_", words[3][2:9], "NEEDLE", "xxx", "absent_word", "me_0", "ab"):
            with self.subTest(query=query):
                self.assertEqual(matches(reader, query, limit=10 ** 6),
                                 matches(FullScan(reader), query, limit=10 ** 6))
        selected = reader.index_candidates(words[3].encode())
        self.assertIn("small/000.py", selected)
        self.assertLess(len(selected), 60)

    def test_filter_size_follows_the_content_of_each_file(self):
        files, _words = self.sources()
        with mock.patch.object(cold_one, "BLOOM_MIN_BLOCKS", 1):
            self.archive(files)
        with zipfile.ZipFile(self.path) as archive:
            described = json.loads(archive.read("index/metadata.json"))["bloom"]
        trigrams = sum(len({token[i:i + 3] for token in re.findall(rb"[a-z0-9_]+", data.lower())
                            for i in range(len(token) - 2)})
                       for name, data in files.items() if name != "token.txt")
        self.assertLessEqual(described["raw_bytes"],
                             trigrams * cold_one.BLOOM_BITS_PER_TRIGRAM / 8 + 3 * len(files))

    def test_small_archives_carry_no_filter(self):
        reader = self.archive(self.sources()[0])
        self.assertFalse(self.report["bloom_indexed"])
        self.assertIsNone(reader.index_candidates(b"name_"))
        self.assertTrue(reader.verify_all()["verified"])

    def altered(self, change):
        """Copy the archive, letting change edit its {member: bytes} mapping."""
        with zipfile.ZipFile(self.path) as source:
            members = {item.filename: source.read(item) for item in source.infolist()}
        change(members)
        target = self.path.with_name("altered.cold")
        with zipfile.ZipFile(target, "w") as output:
            for name, data in members.items():
                output.writestr(name, data)
        return target

    def assert_never_verified(self, path):
        with self.assertRaises(ArchiveError):
            with Reader(path) as reader:
                reader.verify_all()
        decoder = subprocess.run([sys.executable, cold_one.__file__, "verify", str(path)],
                                 capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(decoder.returncode, 2, decoder.stderr)
        self.assertNotIn("verified", decoder.stdout)

    def test_no_index_content_escapes_verification(self):
        with mock.patch.object(cold_one, "BLOOM_MIN_BLOCKS", 1):
            self.archive(self.sources()[0])
        known = cold_one.COLD_INDEX_FORMAT.encode()

        def unknown_format(members, noise=False):
            members["index/metadata.json"] = members["index/metadata.json"].replace(known, b"COLD-INDEX/9")
            if noise:
                members["index/anchors.xz"] = members["index/bloom.z"] = b"\x5a\xa5" * 500

        def no_format(members):
            metadata = json.loads(members["index/metadata.json"])
            del metadata["format"]
            members["index/metadata.json"] = json.dumps(metadata).encode()

        changes = {
            "unknown format": unknown_format,
            "unknown format, random content": lambda members: unknown_format(members, noise=True),
            "missing format": no_format,
            "index without metadata": lambda members: members.pop("index/metadata.json"),
            "undeclared index member": lambda members: members.update({"index/terms.xz": b"x"}),
            "undeclared member": lambda members: members.update({"notes.txt": b"x"}),
            "missing filter": lambda members: members.pop("index/bloom.z"),
            "random anchors": lambda members: members.update({"index/anchors.xz": b"\x5a\xa5" * 500}),
            "random filter": lambda members: members.update({"index/bloom.z": b"\x5a\xa5" * 500}),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assert_never_verified(self.altered(change))
        with Reader(self.altered(lambda members: None)) as reader:
            self.assertTrue(reader.verify_all()["verified"])


class EmbeddedDecoderTests(unittest.TestCase):
    def test_embedded_decoder_is_the_current_source(self):
        from dumpit_tool.cold_embedded_decoder import decoder_source_bytes
        current = Path(cold_one.__file__).read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(decoder_source_bytes(), current,
                         "Regenerate cold_embedded_decoder.py after changing cold_one.py")


if __name__ == "__main__":
    unittest.main()
