"""DUMP-READABLE-01-B product-level export/import/diff evidence."""
from pathlib import Path
import pytest
from dumpit_tool.readable_codec import MAGIC, decode_readable
from exporter_gui import (
    export_to_file, resolve_export_output_path, build_dump_import_plan,
    execute_dump_import_plan, load_dump_diff, parse_dump_text, read_dump_text,
)


def _export(root: Path, dest: Path, compression: str, fmt: str = 'llm') -> Path:
    out = resolve_export_output_path(root, str(dest), False, fmt, compression)
    export_to_file(root, out, set(), ['*.py', '*.txt'], True, False,
                   export_format=fmt, compression=compression)
    return out


def test_readable_productive_export_import_preserves_exact_bytes(tmp_path):
    root = tmp_path / 'project'; root.mkdir()
    content = b'\xef\xbb\xbfdef f():\r\n    return "@DONE\\n@END 1"\r\n'
    (root / 'first.py').write_bytes(content)
    (root / 'copy.py').write_bytes(content)
    (root / 'no_newline.txt').write_bytes(b'last line')
    out = _export(root, tmp_path / 'result.txt', 'dump')
    raw = out.read_bytes()
    assert raw.startswith(MAGIC)
    assert raw.count(b'@REF ') == 1
    assert decode_readable(raw)['first.py'] == content
    assert parse_dump_text(out, read_dump_text(out)).files['first.py'] == content.decode('utf-8')
    restored = tmp_path / 'restored'; restored.mkdir()
    plan = build_dump_import_plan(dump_path=out, target_root=restored, overwrite_existing=False)
    assert plan.write_count == 3
    result = execute_dump_import_plan(plan, overwrite_existing=False, backup_overwritten=True)
    assert result.written == 3
    for p in root.iterdir():
        assert (restored / p.name).read_bytes() == p.read_bytes()


@pytest.mark.parametrize('fmt', ['standard', 'llm'])
def test_readable_vs_legacy_diff(tmp_path, fmt):
    root = tmp_path / 'proj'; root.mkdir()
    (root / 'file.py').write_text('x = 1\n', encoding='utf-8')
    archive = _export(root, tmp_path / 'compressed.txt', 'dump', fmt)
    plain = _export(root, tmp_path / 'plain.txt', 'none', fmt)
    diff = load_dump_diff(plain, archive)
    assert diff.added == diff.removed == diff.modified == []
    assert diff.unchanged == ['file.py']
    (root / 'file.py').write_text('x = 2\n', encoding='utf-8')
    second = _export(root, tmp_path / 'next.txt', 'dump', fmt)
    diff = load_dump_diff(archive, second)
    assert diff.modified == ['file.py']


def test_readable_corruption_rejected_before_writes(tmp_path):
    root = tmp_path / 'source'; root.mkdir()
    (root / 'x.txt').write_text('hello\n', encoding='utf-8')
    arc = _export(root, tmp_path / 'archive.txt', 'dump')
    arc.write_bytes(arc.read_bytes().replace(b'hello\n', b'HELLO\n'))
    target = tmp_path / 'target'; target.mkdir()
    with pytest.raises(ValueError):
        build_dump_import_plan(dump_path=arc, target_root=target, overwrite_existing=True)
    assert list(target.iterdir()) == []


def test_readable_rejects_non_utf8_without_publishing(tmp_path):
    root = tmp_path / 'source'; root.mkdir()
    (root / 'x.txt').write_bytes(b'\xff\xfe\x01broken')
    out = tmp_path / 'result.txt'
    with pytest.raises(ValueError):
        export_to_file(root, out, set(), ['*.txt'], False, False, compression='dump')
    assert not out.exists()
