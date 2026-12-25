from __future__ import annotations

import configparser
import json
from pathlib import Path
import tkinter as tk
from tkinter import ttk

import pytest

import exporter_gui as e


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    """Use a private INI and real Tk; skip only if a display is unavailable."""
    config = tmp_path / "dumpit.ini"
    first = tmp_path / "first"
    second = tmp_path / "second"
    legacy_target = tmp_path / "legacy_target"
    for folder in (first, second, legacy_target):
        folder.mkdir()
    cp = configparser.ConfigParser()
    cp["app"] = {"active_profile": "First"}
    cp["profile:First"] = {
        "project_dir": str(first),
        "output_file": str(tmp_path / "first.txt"),
        "include_patterns": "*.txt",
        "exclude_dirs": ".git",
        "patch_target_dir": str(legacy_target),
    }
    cp["profile:Second"] = {
        "project_dir": str(second),
        "output_file": str(tmp_path / "second.txt"),
        "include_patterns": "*.py",
        "exclude_dirs": ".cache",
        "patch_target_dir": str(legacy_target),
        "patch_strip_level": "2",
    }
    with config.open("w", encoding="utf-8") as handle:
        cp.write(handle)

    monkeypatch.setattr(e, "get_config_path", lambda: config)
    monkeypatch.setattr(e, "enable_windows_file_drop", lambda *_args: None)
    monkeypatch.setattr(e, "cleanup_diff_temp_html_files", lambda: (0, 0))
    monkeypatch.setattr(e.messagebox, "askyesno", lambda *_args, **_kw: True)
    monkeypatch.setattr(e.messagebox, "showinfo", lambda *_args, **_kw: None)

    def unexpected_error(*args, **kwargs):
        pytest.fail(f"Unexpected dialog: {args!r} {kwargs!r}")

    monkeypatch.setattr(e.messagebox, "showerror", unexpected_error)
    apps = []

    def start():
        try:
            app = e.DumpItApp()
        except tk.TclError as exc:
            text = str(exc).lower()
            if "no display name" in text or "couldn't connect to display" in text:
                pytest.skip("Tk display unavailable")
            raise
        apps.append(app)
        app.update()
        return app

    try:
        yield start, config, first, second, legacy_target
    finally:
        for app in reversed(apps):
            try:
                if app.winfo_exists():
                    app.destroy()
            except tk.TclError:
                pass


def read_config(config):
    cp = configparser.ConfigParser()
    cp.read(config, encoding="utf-8")
    return cp


def mapped_texts(widget):
    if not widget.winfo_ismapped():
        return []
    result = []
    try:
        text = widget.cget("text")
        if text:
            result.append(text)
    except tk.TclError:
        pass
    for child in widget.winfo_children():
        result.extend(mapped_texts(child))
    return result


def test_single_workspace_and_authoritative_project(workspace):
    start, _, first, second, legacy = workspace
    app = start()
    visible = mapped_texts(app)
    assert visible.count("PROJECT FOLDER") == 1
    assert "EXPORT" in visible and "APPLY PATCH" in visible
    assert "Include patterns" in visible and "Exclude folders" in visible
    assert not any(t in visible for t in ("Preview", "Dry run", "Target folder", "Import Dump", "Continuous watch"))
    assert not app.log.winfo_ismapped()
    assert app.patch_target_dir is app.project_dir
    assert app._get_patch_target_dir() == first.resolve()
    assert app._get_patch_target_dir() != legacy.resolve()
    app.project_dir.set(str(second))
    assert app._get_patch_target_dir() == second.resolve()


def test_tabs_save_outgoing_profile_restore_order_and_close_without_delete(workspace):
    start, config, first, second, _ = workspace
    app = start()
    assert app._open_profiles == ["First"]
    app.include_patterns.set("*.json")
    app.patch_file.set(str(first / "one.patch"))
    app.patch_reverse.set(True)
    assert app._activate_profile_tab("Second")
    assert app._open_profiles == ["First", "Second"]
    assert app.project_dir.get() == str(second)
    assert app.include_patterns.get() == "*.py"
    assert app.patch_reverse.get() is False
    app.exclude_dirs.set(".cache,.build")
    app.patch_strip_level.set("3")
    assert app._activate_profile_tab("First")
    assert app.project_dir.get() == str(first)
    assert app.include_patterns.get() == "*.json"
    assert app.patch_file.get() == str(first / "one.patch")
    assert app.patch_reverse.get() is True
    assert app._save_config(silent=True)

    cp = read_config(config)
    assert json.loads(cp["app"][e.APP_OPEN_PROFILES_KEY]) == ["First", "Second"]
    assert cp["profile:First"]["patch_target_dir"] == str(first)
    assert cp["profile:Second"]["exclude_dirs"] == ".cache,.build"
    assert cp["profile:Second"]["patch_strip_level"] == "3"

    app._on_close()
    reopened = start()
    assert reopened._active_profile == "First"
    assert reopened._open_profiles == ["First", "Second"]
    reopened._close_profile_tab("First")
    assert reopened._open_profiles == ["Second"]
    assert reopened._active_profile == "Second"
    assert "First" in reopened._get_profile_names()
    assert reopened.exclude_dirs.get() == ".cache,.build"
    assert reopened.patch_strip_level.get() == "3"
    assert reopened._activate_profile_tab("First")
    assert reopened._open_profiles == ["Second", "First"]
    assert reopened.patch_file.get() == str(first / "one.patch")
    reopened._on_close()


def test_create_rename_delete_and_tab_persistence(workspace, monkeypatch):
    start, config, first, _, _ = workspace
    app = start()
    app.patch_file.set(str(first / "old.patch"))
    monkeypatch.setattr(e.simpledialog, "askstring", lambda *_args, **_kw: "Third")
    app._profile_new()
    assert app._open_profiles == ["First", "Third"]
    assert app._active_profile == "Third"
    assert app.patch_file.get() == ""
    assert app.include_patterns.get() == "*.txt"
    monkeypatch.setattr(e.simpledialog, "askstring", lambda *_args, **_kw: "Renamed")
    app._profile_rename()
    assert app._open_profiles == ["First", "Renamed"]
    assert "Third" not in app._get_profile_names()
    assert app._active_profile == "Renamed"
    app._profile_delete()
    assert app._open_profiles == ["First"]
    assert app._active_profile == "First"
    assert "Renamed" not in app._get_profile_names()
    assert app.patch_file.get() == str(first / "old.patch")
    cp = read_config(config)
    assert json.loads(cp["app"][e.APP_OPEN_PROFILES_KEY]) == ["First"]
    assert "profile:Renamed" not in cp
    app._close_profile_tab("First")
    assert app._open_profiles == ["First"]


def test_real_export_and_patch_use_selected_project(workspace):
    start, config, first, second, legacy = workspace
    for folder in (first, second, legacy):
        (folder / "hello.txt").write_text("before\n", encoding="utf-8")

    app = start()
    assert app._activate_profile_tab("Second")
    app.include_patterns.set("*.txt")
    app.patch_strip_level.set("1")
    app.patch_auto_detect.set(False)
    app.patch_backup.set(False)
    count, skipped, out = app._run_export(show_message=False)
    assert count == 1 and skipped == 0
    assert "before" in out.read_text(encoding="utf-8")
    patch = config.parent / "change.patch"
    patch.write_text(
        "diff --git a/hello.txt b/hello.txt\n"
        "--- a/hello.txt\n"
        "+++ b/hello.txt\n"
        "@@ -1 +1 @@\n"
        "-before\n"
        "+after\n",
        encoding="utf-8",
    )
    app.patch_file.set(str(patch))
    app._apply_patch_to_target(dry_run=False)
    assert (second / "hello.txt").read_text(encoding="utf-8") == "after\n"
    assert (first / "hello.txt").read_text(encoding="utf-8") == "before\n"
    assert (legacy / "hello.txt").read_text(encoding="utf-8") == "before\n"
    assert app.lbl_status.cget("text") == "PATCH COMPLETE"


def test_plus_menu_and_on_demand_diagnostics(workspace):
    start, _, _, _, _ = workspace
    app = start()
    menu = app._add_profile_menu
    assert menu.entrycget(0, "label") == "Second"
    menu.invoke(0)
    assert app._active_profile == "Second"
    assert app._open_profiles == ["First", "Second"]
    app._close_profile_tab("First")
    assert app._active_profile == "Second"
    assert "First" in app._get_profile_names()
    assert app._add_profile_menu.entrycget(0, "label") == "First"
    app._show_diagnostics()
    app.update()
    dialogs = [widget for widget in app.winfo_children() if isinstance(widget, tk.Toplevel)]
    assert len(dialogs) == 1
    assert "Copy full log" in mapped_texts(dialogs[0])
    assert "Copy current patch log" in mapped_texts(dialogs[0])
    dialogs[0].destroy()
    assert not app.log.winfo_ismapped()


def test_reconstruct_button_opens_import_dialog(workspace):
    start, _, first, _, legacy = workspace
    app = start()
    assert "Reconstruct" in mapped_texts(app)
    assert "Import Dump" not in mapped_texts(app)

    def find_reconstruct(widget):
        for child in widget.winfo_children():
            if isinstance(child, ttk.Button) and child.cget("text") == "Reconstruct":
                return child
            found = find_reconstruct(child)
            if found is not None:
                return found
        return None

    button = find_reconstruct(app)
    assert button is not None
    app.import_target_dir.set(str(legacy))
    button.invoke()
    assert app.import_target_dir.get() == str(first.resolve())
    app.update()
    dialogs = [widget for widget in app.winfo_children() if isinstance(widget, tk.Toplevel)]
    assert len(dialogs) == 1
    visible = mapped_texts(dialogs[0])
    assert "Import Dump" in visible
    assert "Preview import" in visible
    assert "Import dump" in visible
    dialogs[0].destroy()


def test_zip2ascii_button_position_and_job_capture(workspace, monkeypatch):
    start, _, first, _, _ = workspace
    app = start()
    button = app._zip2ascii_button
    assert button.cget("text") == "Zip2Ascii"
    reconstruct = next(
        child for child in button.master.winfo_children()
        if isinstance(child, ttk.Button) and child.cget("text") == "Reconstruct"
    )
    app.update()
    packed_buttons = sorted(
        (child for child in button.master.winfo_children()
         if isinstance(child, ttk.Button) and child.winfo_manager() == "pack"),
        key=lambda child: child.winfo_x(),
    )
    position = packed_buttons.index(button)
    assert packed_buttons[position + 1] is reconstruct

    source = first / "archive.zip"
    source.write_bytes(b"test archive")
    output = first / "archive.cold.txt"
    monkeypatch.setattr(e.filedialog, "askopenfilename", lambda **_kwargs: str(source))
    save_options = {}

    def choose_output(**kwargs):
        save_options.update(kwargs)
        return str(output)

    monkeypatch.setattr(e.filedialog, "asksaveasfilename", choose_output)
    captured = []
    app._start_export_job = lambda job, operation: captured.append((job, operation))
    button.invoke()
    assert save_options["initialfile"] == "archive.zip.cold.txt"
    assert save_options["defaultextension"] == ".txt"
    assert len(captured) == 1
    job, operation = captured[0]
    assert operation == "zip2ascii"
    assert job.archive_path == source.resolve()
    assert job.output_path == output.resolve()
    assert job.cold_ascii is True


def test_per_tab_menu_targets_its_own_profile(workspace):
    start, _, _, _, _ = workspace
    app = start()
    assert not hasattr(app, "_profile_menu_button")
    assert app._add_profile_button.master is app._tabs_frame
    assert app._activate_profile_tab("Second")
    assert app._activate_profile_tab("First")
    frames = app._tabs_frame.winfo_children()
    assert frames[-1] is app._add_profile_button
    second_frame = frames[1]
    menubutton = next(child for child in second_frame.winfo_children() if isinstance(child, ttk.Menubutton))
    menu = menubutton.nametowidget(menubutton.cget("menu"))
    labels = [menu.entrycget(i, "label") for i in range(menu.index("end") + 1)
              if menu.type(i) != "separator"]
    assert "Close tab" in labels and "Delete profile…" in labels
    save_index = next(i for i in range(menu.index("end") + 1) if menu.entrycget(i, "label") == "Save profile")
    menu.invoke(save_index)
    assert app._active_profile == "Second"
    assert app._open_profiles == ["First", "Second"]
