"""Export selector visibility, legacy readable compatibility and profile persistence."""
from unittest.mock import patch

from exporter_gui import (
    DumpItApp, EXPORT_COMPRESSION_VALUES, EXPORT_COMPRESSION_DUMP,
    EXPORT_COMPRESSION_COLD, EXPORT_COMPRESSION_ZIP, COLD_LEVEL_OPTIONS,
    normalize_export_compression,
)


def test_legacy_dump_is_readable_but_not_visible_for_new_exports():
    assert EXPORT_COMPRESSION_VALUES == ('none', 'zip', 'cold')
    assert normalize_export_compression('dump', strict=True) == 'dump'
    assert normalize_export_compression('xz', strict=True) == 'zip'


def test_ui_contextual_selectors_and_cold_level_persistence(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'config'))
    with patch('exporter_gui.messagebox.showinfo'), patch('exporter_gui.messagebox.showerror'):
        app = DumpItApp()
        try:
            app.export_compression.set(EXPORT_COMPRESSION_COLD)
            app.update_idletasks()
            assert not app._export_format_control.winfo_manager()
            assert not app._zip_level_control.winfo_manager()
            assert app._cold_level_control.winfo_manager() == 'grid'
            assert app.cold_level.get() == 'L5'
            app.cold_level.set(COLD_LEVEL_OPTIONS[1])
            app._on_cold_level_selected()
            assert app.cold_level.get() == 'L4'
            assert app._save_config(silent=True)
            profile = app._active_profile
        finally:
            app.destroy()

        app = DumpItApp()
        try:
            assert app._active_profile == profile
            assert app.export_compression.get() == 'cold'
            assert app.cold_level.get() == 'L4'
            app.export_compression.set(EXPORT_COMPRESSION_ZIP)
            app.update_idletasks()
            assert app._export_format_control.winfo_manager() == 'grid'
            assert app._zip_level_control.winfo_manager() == 'grid'
            assert not app._cold_level_control.winfo_manager()
            assert app._save_config(silent=True)
        finally:
            app.destroy()

        app = DumpItApp()
        try:
            assert app.export_compression.get() == 'zip'
            assert app._zip_level_control.winfo_manager() == 'grid'
        finally:
            app.destroy()


def test_legacy_readable_still_supported_but_zip_level_checked(tmp_path):
    import pytest
    from exporter_gui import export_to_file
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'x.py').write_text('x = 42\n', encoding='utf-8')
    out = tmp_path / 'readable.txt'
    export_to_file(root, out, set(), ['*.py'], True, False,
                   compression=EXPORT_COMPRESSION_DUMP, zip_level='invalid')
    assert out.read_bytes().startswith(b'DUMPIT-READABLE/1\n')
    with pytest.raises(ValueError, match='ZIP compression level'):
        export_to_file(root, tmp_path / 'archive.zip', set(), ['*.py'], True, False,
                       compression=EXPORT_COMPRESSION_ZIP, zip_level='invalid')
