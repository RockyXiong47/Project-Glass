"""Tests for the ViewModel's folder listeners.

Task sheet row 27: "test for View Model".

The ViewModel watches the Zeek and Snort log folders and tells subscribers
which files were added, removed or changed.
"""

import os
import threading

import pytest

from src.object_class.TrafficObject import TrafficObject
from src.view import ViewModel as view_model_module
from src.view.ViewModel import FolderDiff, ViewModel


@pytest.fixture
def folders(tmp_path):
    zeek, snort = tmp_path / "zeek", tmp_path / "snort"
    zeek.mkdir()
    snort.mkdir()
    return zeek, snort


@pytest.fixture
def view_model(folders):
    zeek, snort = folders
    return ViewModel(zeek, 0.01, snort, 0.01)


def bump(path, text):
    """Rewrite a file and move its modified time forward, so the change is seen."""
    path.write_text(text, encoding="utf-8")
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))


def test_starts_with_existing_files(tmp_path):
    zeek, snort = tmp_path / "zeek", tmp_path / "snort"
    zeek.mkdir()
    snort.mkdir()
    (zeek / "conn.log").write_text("x", encoding="utf-8")

    view_model = ViewModel(zeek, 1, snort, 1)

    assert view_model.zeek_files == ["conn.log"]
    assert view_model.snort_files == []
    assert view_model.traffic_objects == []


def test_missing_folder_has_no_files(tmp_path):
    view_model = ViewModel(tmp_path / "nope", 1, tmp_path / "also_nope", 1)

    assert view_model.zeek_files == []
    assert not view_model.poll_once("zeek").has_changes


def test_no_changes(view_model):
    diff = view_model.poll_once("zeek")

    assert diff == FolderDiff(added=[], removed=[], modified=[])
    assert not diff.has_changes


def test_detects_added_file(view_model, folders):
    zeek, _ = folders
    (zeek / "conn.log").write_text("x", encoding="utf-8")

    diff = view_model.poll_once("zeek")

    assert diff.added == ["conn.log"]
    assert view_model.zeek_files == ["conn.log"]


def test_detects_modified_file(view_model, folders):
    zeek, _ = folders
    log = zeek / "conn.log"
    log.write_text("x", encoding="utf-8")
    view_model.poll_once("zeek")

    bump(log, "x\ny")

    assert view_model.poll_once("zeek").modified == ["conn.log"]


def test_detects_removed_file(view_model, folders):
    _, snort = folders
    alert = snort / "alert_fast.txt"
    alert.write_text("x", encoding="utf-8")
    view_model.poll_once("snort")

    alert.unlink()

    diff = view_model.poll_once("snort")
    assert diff.removed == ["alert_fast.txt"]
    assert view_model.snort_files == []


def test_folders_are_tracked_separately(view_model, folders):
    zeek, _ = folders
    (zeek / "conn.log").write_text("x", encoding="utf-8")

    assert not view_model.poll_once("snort").has_changes
    assert view_model.poll_once("zeek").has_changes


def test_subfolders_are_ignored(view_model, folders):
    zeek, _ = folders
    (zeek / "old_logs").mkdir()

    assert not view_model.poll_once("zeek").has_changes


def test_unknown_source_is_rejected(view_model):
    with pytest.raises(ValueError):
        view_model.poll_once("suricata")


def test_subscribers_get_changes(view_model, folders):
    zeek, _ = folders
    calls = []
    view_model.subscribe(
        lambda source, diff, files: calls.append((source, diff.added, files))
    )
    (zeek / "conn.log").write_text("x", encoding="utf-8")

    view_model.poll_once("zeek")
    view_model.poll_once("zeek")  # nothing new: no second call

    assert calls == [("zeek", ["conn.log"], ["conn.log"])]


def test_broken_subscriber_does_not_stop_others(view_model, folders, capsys):
    zeek, _ = folders
    calls = []

    def broken(source, diff, files):
        raise RuntimeError("boom")

    view_model.subscribe(broken)
    view_model.subscribe(lambda source, diff, files: calls.append(source))
    (zeek / "conn.log").write_text("x", encoding="utf-8")

    view_model.poll_once("zeek")

    assert calls == ["zeek"]
    assert "Listener error: boom" in capsys.readouterr().out


def test_background_polling_sees_new_file(view_model, folders):
    zeek, _ = folders
    seen = threading.Event()
    view_model.subscribe(
        lambda source, diff, files: seen.set() if "conn.log" in diff.added else None
    )

    view_model.start_background_polling()
    try:
        (zeek / "conn.log").write_text("x", encoding="utf-8")
        assert seen.wait(timeout=5)
    finally:
        view_model.stop_background_polling()

    assert not any(thread.is_alive() for thread in view_model._threads)


def test_sample_traffic_object():
    sample = view_model_module.test_traffic

    assert isinstance(sample, TrafficObject)
    assert sample.source_IP == "192.168.1.10"
    assert sample.protocol == "TCP"
    # device_name is set later by attach_device_name(), not by the constructor.
    assert sample.device_name is None
