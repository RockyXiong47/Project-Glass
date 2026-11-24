"""Tests for the ViewModel: folder listeners, live log reading and anomaly scoring.

Task sheet row 27: "test for View Model".
"""

import json
import logging
import os
import threading
from datetime import datetime, timedelta

import pytest
from test_train import write_conn_log
from traffic_samples import MONDAY_9AM, device_traffic, normal_traffic

from src.config.Config import Config
from src.Directory import Directory
from src.machine_learning_algorithm.anomaly_scorer import AnomalyScorer
from src.machine_learning_algorithm.MLReference3 import MLReferenceModel3
from src.object_class.TrafficObject import SnortAlert, TrafficObject
from src.object_class.TrafficRepository import TrafficRepository
from src.view.ViewModel import FolderDiff, ViewModel

DEVICE_IP = "192.168.10.5"
DEVICE = f"Unknown ({DEVICE_IP})"  # how DeviceResolver names a device without DHCP data
START = datetime(2026, 11, 22, 9, 0)


@pytest.fixture(autouse=True)
def app_folders(tmp_path, monkeypatch):
    """Keep saved state (reader positions, exports, models) out of the project folder."""
    saved = tmp_path / "saved"
    saved.mkdir()
    monkeypatch.setattr(Directory, "get_dir", lambda self: saved)
    return saved


@pytest.fixture
def folders(tmp_path):
    zeek, snort = tmp_path / "zeek", tmp_path / "snort"
    zeek.mkdir()
    snort.mkdir()
    return zeek, snort


def make_view_model(zeek, snort, scorer=None, repo=None):
    config = Config(
        zeek_log_dir=zeek,
        snort_log_dir=snort,
        zeek_poll_interval_seconds=0.01,
        snort_poll_interval_seconds=0.01,
    )
    return ViewModel(config, repo or TrafficRepository(), scorer or AnomalyScorer())


@pytest.fixture
def view_model(folders):
    return make_view_model(*folders)


def bump(path, text):
    """Rewrite a file and move its modified time forward, so the change is seen."""
    path.write_text(text, encoding="utf-8")
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))


def conn_line(when, src=DEVICE_IP, dst="8.8.8.8", dst_port=443, proto="tcp"):
    """One Zeek conn.log record in JSON, as Zeek writes with LogAscii::use_json=T."""
    return json.dumps(
        {
            "ts": when.timestamp(),
            "uid": "C1",
            "id.orig_h": src,
            "id.orig_p": 50000,
            "id.resp_h": dst,
            "id.resp_p": dst_port,
            "proto": proto,
        }
    )


def write_lines(path, lines, append=False):
    with open(path, "a" if append else "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


# ------------------------------------------------------------ folder listeners


def test_starts_with_existing_files(folders):
    zeek, snort = folders
    (zeek / "conn.log").write_text("", encoding="utf-8")

    view_model = make_view_model(zeek, snort)

    assert view_model.zeek_files == ["conn.log"]
    assert view_model.snort_files == []
    assert view_model.get_recent_traffic() == []


def test_missing_folder_has_no_files(tmp_path):
    view_model = make_view_model(tmp_path / "nope", tmp_path / "also_nope")

    assert view_model.zeek_files == []
    assert not view_model.poll_once("zeek").has_changes


def test_no_changes(view_model):
    diff = view_model.poll_once("zeek")

    assert diff == FolderDiff(added=[], removed=[], modified=[])
    assert not diff.has_changes


def test_detects_added_modified_and_removed_files(view_model, folders):
    zeek, _ = folders
    log = zeek / "conn.log"

    log.write_text("", encoding="utf-8")
    assert view_model.poll_once("zeek").added == ["conn.log"]

    bump(log, "x")
    assert view_model.poll_once("zeek").modified == ["conn.log"]

    log.unlink()
    assert view_model.poll_once("zeek").removed == ["conn.log"]


def test_folders_are_tracked_separately(view_model, folders):
    zeek, _ = folders
    (zeek / "conn.log").write_text("", encoding="utf-8")

    assert not view_model.poll_once("snort").has_changes
    assert view_model.poll_once("zeek").has_changes


def test_unknown_source_is_rejected(view_model):
    with pytest.raises(ValueError):
        view_model.poll_once("suricata")


def test_subscribers_get_folder_changes(view_model, folders):
    zeek, _ = folders
    calls = []
    view_model.subscribe(
        lambda source, diff, files: calls.append((source, diff.added, files))
    )
    (zeek / "conn.log").write_text("", encoding="utf-8")

    view_model.poll_once("zeek")
    view_model.poll_once("zeek")  # nothing new: no second call

    assert calls == [("zeek", ["conn.log"], ["conn.log"])]


def test_broken_subscriber_does_not_stop_others(view_model, folders, caplog):
    zeek, _ = folders
    calls = []

    def broken(source, diff, files):
        raise RuntimeError("boom")

    view_model.subscribe(broken)
    view_model.subscribe(lambda source, diff, files: calls.append(source))
    (zeek / "conn.log").write_text("", encoding="utf-8")

    with caplog.at_level(logging.ERROR):
        view_model.poll_once("zeek")

    assert calls == ["zeek"]
    assert "Folder listener failed" in caplog.text


# ------------------------------------------------------------ live log reading


def test_reads_new_zeek_connections(view_model, folders):
    zeek, _ = folders
    received = []
    view_model.subscribe_data_changed(
        lambda traffic, alerts: received.append((traffic, alerts))
    )
    write_lines(zeek / "conn.log", [conn_line(START), conn_line(START, dst_port=80)])

    view_model.poll_once("zeek")

    traffic = view_model.get_recent_traffic()
    assert [t.destination_port for t in traffic] == [443, 80]
    assert traffic[0].device_name == DEVICE
    assert traffic[0].out_bound is True
    assert received == [(traffic, [])]


def test_only_new_lines_are_read(view_model, folders):
    zeek, _ = folders
    log = zeek / "conn.log"
    write_lines(log, [conn_line(START)])
    view_model.poll_once("zeek")

    write_lines(log, [conn_line(START, dst_port=22)], append=True)
    view_model.poll_once("zeek")

    assert [t.destination_port for t in view_model.get_recent_traffic()] == [443, 22]


def test_dhcp_names_devices(view_model, folders):
    zeek, _ = folders
    write_lines(
        zeek / "dhcp.log",
        [
            json.dumps(
                {
                    "ts": 1.0,
                    "mac": "AA:BB:CC:DD:EE:01",
                    "host_name": "Johns-iPhone",
                    "assigned_addr": DEVICE_IP,
                }
            )
        ],
    )
    write_lines(zeek / "conn.log", [conn_line(START)])

    view_model.poll_once("zeek")

    assert view_model.get_recent_traffic()[0].device_name == "Johns-iPhone"


def test_reads_snort_29_alert_fast(view_model, folders):
    _, snort = folders
    line = (
        "11/22-09:00:01.123456  [**] [1:1000002:1] Test connection to port 8080 [**] "
        f"[Priority: 0] {{TCP}} 8.8.8.8:49046 -> {DEVICE_IP}:8080"
    )
    write_lines(snort / "alert.log", [line, "garbage line"])

    view_model.poll_once("snort")

    (alert,) = view_model.get_alerts()
    assert isinstance(alert, SnortAlert)
    assert alert.sid == 1000002
    assert alert.destination_port == 8080
    assert alert.device_name == DEVICE  # the local end of the alert


def test_reads_snort_3_alert_json(view_model, folders):
    _, snort = folders
    write_lines(
        snort / "alert_json.txt",
        [
            json.dumps(
                {
                    "timestamp": "11/22-09:00:01.123456",
                    "msg": "Test",
                    "proto": "TCP",
                    "src_addr": DEVICE_IP,
                    "src_port": 50000,
                    "dst_addr": "8.8.8.8",
                    "dst_port": 443,
                    "priority": 2,
                    "class": "Misc",
                    "sid": 42,
                }
            )
        ],
    )

    view_model.poll_once("snort")

    (alert,) = view_model.get_alerts()
    assert alert.sid == 42


def test_restart_does_not_reread_saved_lines(folders):
    zeek, snort = folders
    write_lines(zeek / "conn.log", [conn_line(START)])
    first = make_view_model(zeek, snort)
    first.poll_once("zeek")
    first.shutdown()  # saves traffic and read positions

    write_lines(zeek / "conn.log", [conn_line(START, dst_port=22)], append=True)
    second = make_view_model(zeek, snort)
    second.poll_once("zeek")

    assert [t.destination_port for t in second.get_recent_traffic()] == [22]


def test_background_polling_reads_new_lines(view_model, folders):
    zeek, _ = folders
    seen = threading.Event()
    view_model.subscribe_data_changed(lambda traffic, alerts: seen.set())

    view_model.start_background_polling()
    try:
        write_lines(zeek / "conn.log", [conn_line(START)])
        assert seen.wait(timeout=5)
    finally:
        view_model.stop_background_polling()

    assert not any(thread.is_alive() for thread in view_model._threads)


def test_row_values_follow_column_config(view_model):
    traffic = TrafficObject(DEVICE, DEVICE_IP, "8.8.8.8", "TCP", "2026-11-22 09:00:00")
    traffic.set_anomaly_score(1.23456)

    assert view_model.row_values(traffic) == (
        "2026-11-22 09:00:00",
        DEVICE,
        DEVICE_IP,
        "8.8.8.8",
        "TCP",
        "1.23",
    )


# ------------------------------------------------------------ anomaly scoring


@pytest.fixture(scope="module")
def trained_scorer_model():
    """A per-device SVM trained on two hours of the device's normal traffic."""
    model = MLReferenceModel3()
    model.train(device_traffic(DEVICE, 120, start=MONDAY_9AM, seed=0))
    return model


def test_without_a_model_traffic_is_not_scored(view_model, folders):
    zeek, _ = folders
    write_lines(zeek / "conn.log", [conn_line(START)])

    view_model.poll_once("zeek")

    assert not view_model.model_loaded
    assert view_model.get_recent_traffic()[0].anomaly_score == 0.0
    assert view_model.get_anomalies() == []


def test_new_traffic_is_scored_and_scans_are_flagged(folders, trained_scorer_model):
    zeek, snort = folders
    view_model = make_view_model(
        zeek, snort, scorer=AnomalyScorer(trained_scorer_model)
    )
    received = []
    view_model.subscribe_data_changed(lambda traffic, alerts: received.extend(traffic))

    # Minute 1: ordinary traffic. Minute 2: the device scans 300 ports on one host.
    normal = [
        conn_line(START + timedelta(seconds=s * 10), dst_port=443) for s in range(5)
    ]
    scan_start = START + timedelta(minutes=1)
    scan = [
        conn_line(
            scan_start + timedelta(seconds=p % 60),
            dst="192.168.10.50",
            dst_port=1000 + p,
        )
        for p in range(300)
    ]
    write_lines(zeek / "conn.log", normal + scan)

    view_model.poll_once("zeek")

    assert view_model.model_loaded
    traffic = view_model.get_recent_traffic(1000)
    assert all(t.anomaly_score is not None for t in traffic)
    scanned = [t for t in traffic if t.destination_port >= 1000]
    ordinary = [t for t in traffic if t.destination_port == 443]
    assert scanned[0].anomaly_score > ordinary[0].anomaly_score
    # The flagged window is the scan, and the View received traffic already scored.
    anomalies = view_model.get_anomalies()
    scan_window = max(anomalies, key=lambda a: a.anomaly_score)
    assert scan_window.device_name == DEVICE
    assert scan_window.window_start == int(scan_start.timestamp())
    assert received[0].anomaly_score is not None


def test_scoring_failure_does_not_stop_reading(folders, caplog):
    zeek, snort = folders

    class BrokenScorer(AnomalyScorer):
        def score(self, new_traffic):
            raise RuntimeError("model broke")

    view_model = make_view_model(zeek, snort, scorer=BrokenScorer())
    write_lines(zeek / "conn.log", [conn_line(START)])

    with caplog.at_level(logging.ERROR):
        view_model.poll_once("zeek")

    assert len(view_model.get_recent_traffic()) == 1
    assert "Scoring new traffic failed" in caplog.text


# ------------------------------------------------------------ Zeek tab-separated logs


def test_reads_zeek_tab_separated_conn_log(view_model, folders):
    # Zeek's default format: a "#fields"/"#types" header, then tab-separated rows
    zeek, _ = folders
    records = normal_traffic(5)
    for record in records:
        record["src_ip"], record["dst_ip"] = DEVICE_IP, "8.8.8.8"
    write_conn_log(zeek / "conn.log", records)

    view_model.poll_once("zeek")

    traffic = view_model.get_recent_traffic()
    assert len(traffic) == 5
    assert traffic[0].device_name == DEVICE
    assert traffic[0].source_IP == DEVICE_IP
    assert traffic[0].protocol in ("TCP", "UDP")
    assert traffic[0].time_stamp.startswith("2017-07-0")


def test_tab_separated_log_resumes_mid_file_after_restart(folders):
    zeek, snort = folders
    log = zeek / "conn.log"
    write_conn_log(log, normal_traffic(3))
    first = make_view_model(zeek, snort)
    first.poll_once("zeek")
    first.shutdown()

    # New rows appended after the header was already read
    more = write_conn_log(zeek / "more.tmp", normal_traffic(2, seed=9)).read_text(encoding="utf-8")
    rows = [line for line in more.splitlines() if not line.startswith("#")]
    write_lines(log, rows, append=True)
    second = make_view_model(zeek, snort)
    second.poll_once("zeek")

    assert len(second.get_recent_traffic()) == 2
