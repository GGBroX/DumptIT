"""DUMP-READABLE-01-C: UI choices and persisted profile compatibility."""
from pathlib import Path
from unittest.mock import patch

from exporter_gui import (
    DumpItApp, EXPORT_COMPRESSION_VALUES, EXPORT_COMPRESSION_DUMP,
    EXPORT_COMPRESSION_ZIP, normalize_export_compression,
)


def test_readable_is_public_choice_and_legacy_xz_preserved():
    assert EXPORT_COMPRESSION_VALUES == ('none', 'zip', 'dump')
    assert normalize_export_compression('dump', strict=True) == 'dump'
    assert normalize_export_compression('xz', strict=True) == 'zip'


def test_ui_compression_persists_per_profile_and_zip_level_is_contextual(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'config'))
    with patch('exporter_gui.messagebox.showinfo'), patch('exporter_gui.messagebox.showerror'):
        app = DumpItApp()
        try:
            selector = app._zip_level_selector
            assert 'dump' in app.export_compression.get() or 'dump' in EXPORT_COMPRESSION_VALUES
            app.export_compression.set(EXPORT_COMPRESSION_DUMP)
            app.update_idletasks()
            assert str(selector.cget('state')) == 'disabled'
            assert app._save_config(silent=True)
            profile = app._active_profile
        finally:
            app.destroy()

        app = DumpItApp()
        try:
            assert app._active_profile == profile
            assert app.export_compression.get() == 'dump'
            assert str(app._zip_level_selector.cget('state')) == 'disabled'
            app.export_compression.set(EXPORT_COMPRESSION_ZIP)
            app.update_idletasks()
            assert str(app._zip_level_selector.cget('state')) == 'readonly'
            assert app._save_config(silent=True)
        finally:
            app.destroy()

        app = DumpItApp()
        try:
            assert app.export_compression.get() == 'zip'
            assert str(app._zip_level_selector.cget('state')) == 'readonly'
        finally:
            app.destroy()


def test_zip_level_ignored_for_dump_but_checked_for_zip(tmp_path):
    import pytest
    from exporter_gui import export_to_file
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'x.py').write_text('x = 42\n', encoding='utf-8')
    out = tmp_path / 'readable.txt'
    export_to_file(root, out, set(), ['*.py'], True, False,
                   compression='dump', zip_level='invalid')
    assert out.read_bytes().startswith(b'DUMPIT-READABLE/1\n')
    with pytest.raises(ValueError, match='ZIP compression level'):
        export_to_file(root, tmp_path / 'archive.zip', set(), ['*.py'], True, False,
                       compression='zip', zip_level='invalid')
