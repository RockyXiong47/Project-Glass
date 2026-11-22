"""Tests for the per-device evaluation script (evaluate_per_device.py)."""

import pytest
from test_train import write_conn_log
from traffic_samples import normal_traffic, port_scan

from src.machine_learning_algorithm import evaluate_per_device

FIREWALL, WEB_SERVER = "172.16.0.1", "192.168.10.50"
FRIDAY_4PM_UTC = 1499443200  # before the port scan (16:55-18:30 UTC)
FRIDAY_5PM_UTC = 1499446800  # during the port scan


def to_web_server(records):
    """Make records look like CICIDS2017 traffic reaching the web server via the firewall."""
    for record in records:
        record["src_ip"], record["dst_ip"] = FIREWALL, WEB_SERVER
    return records


def append_conn_log(path, records, start_ts, tmp_path):
    """Add more connections, at another time, to an existing conn.log."""
    extra = write_conn_log(tmp_path / "extra.log", records, start_ts)
    data = [
        line
        for line in extra.read_text(encoding="utf-8").splitlines()
        if not line.startswith("#")
    ]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(data) + "\n")


@pytest.fixture
def logs(tmp_path):
    monday = write_conn_log(tmp_path / "monday.log", to_web_server(normal_traffic(600)))
    friday = write_conn_log(
        tmp_path / "friday.log",
        to_web_server(normal_traffic(200, seed=3)),
        FRIDAY_4PM_UTC,
    )
    append_conn_log(friday, to_web_server(port_scan(200)), FRIDAY_5PM_UTC, tmp_path)
    return monday, friday


def report_rows(output):
    return {
        line.split()[0]: line.split()
        for line in output.splitlines()
        if line.startswith(("BENIGN", "PortScan"))
    }


@pytest.mark.parametrize("model", ["iso_forest", "ocsvm"])
def test_cicids_report(logs, capsys, model):
    monday, friday = logs
    args = [
        str(monday),
        str(friday),
        "--cicids",
        "--model",
        model,
        "--window",
        "10",
        "--min-windows",
        "5",
    ]

    assert evaluate_per_device.main(args) == 0

    output = capsys.readouterr().out
    assert "home network 192.168.10.0/24" in output
    assert "Trained baselines for 1 devices" in output
    rows = report_rows(output)
    assert (
        rows["BENIGN"][1] == "20"
    )  # 200 seconds of normal traffic in 10-second windows
    assert rows["PortScan"][1] == "20"
    assert float(rows["BENIGN"][2].rstrip("%")) <= 25


def test_svm_catches_scan_that_iso_forest_misses(logs, capsys):
    # Here the scan only differs from normal traffic in one way: 10 ports per window
    # instead of at most 2. Isolation Forest only splits at values it saw in
    # training, so "10 ports" lands in the same branch as "2 ports" and isn't
    # isolated. The SVM measures distance, so the further out, the more it stands out.
    monday, friday = logs
    common = [
        str(monday),
        str(friday),
        "--cicids",
        "--window",
        "10",
        "--min-windows",
        "5",
    ]
    caught = {}
    for model in ["ocsvm", "iso_forest"]:
        evaluate_per_device.main([*common, "--model", model])
        caught[model] = float(
            report_rows(capsys.readouterr().out)["PortScan"][2].rstrip("%")
        )

    assert caught["ocsvm"] >= 90
    assert caught["iso_forest"] < caught["ocsvm"]


def test_without_cicids_reports_flagged_share(logs, capsys):
    monday, friday = logs

    assert (
        evaluate_per_device.main(
            [str(monday), str(friday), "--window", "10", "--min-windows", "5"]
        )
        == 0
    )

    output = capsys.readouterr().out
    assert "Scored 40 windows" in output
    assert "PortScan" not in output


def test_window_label_is_most_common_attack():
    from traffic_samples import MONDAY_9AM, make_traffic

    traffic = [make_traffic("server", MONDAY_9AM) for _ in range(3)]
    labels = ["BENIGN", "DDoS", "DDoS"]

    by_window = evaluate_per_device.window_labels(traffic, labels, 60)

    assert list(by_window.values()) == ["DDoS"]


def test_fails_when_no_device_has_a_baseline(logs, capsys):
    monday, friday = logs

    exit_code = evaluate_per_device.main(
        [str(monday), str(friday), "--model", "ocsvm", "--cicids"]
    )

    # 600 seconds of training traffic is only 10 one-minute windows, below the default 20.
    assert exit_code == 1
    assert "no device had enough windows" in capsys.readouterr().err


def test_fails_on_missing_file(tmp_path, capsys):
    assert (
        evaluate_per_device.main([str(tmp_path / "a.log"), str(tmp_path / "b.log")])
        == 1
    )
    assert "error" in capsys.readouterr().err
