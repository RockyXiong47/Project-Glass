"""Tests for the training script (src/machine_learning_algorithm/train.py)."""

import pytest
from traffic_samples import normal_traffic, port_scan

from src.Directory import Directory
from src.machine_learning_algorithm import train

FIELDS = [
    "ts",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "missed_bytes",
    "orig_pkts",
    "resp_pkts",
]
TYPES = [
    "time",
    "addr",
    "port",
    "addr",
    "port",
    "enum",
    "interval",
    "count",
    "count",
    "string",
    "count",
    "count",
    "count",
]


def write_conn_log(path, records, start_ts=1499072400):
    """Write parsed records back out as a tab-separated Zeek conn.log.

    Connections are one second apart, starting at start_ts (seconds since 1970,
    UTC). The default is Monday, July 3, 2017, 09:00 UTC.
    """
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\t" + "\t".join(FIELDS),
        "#types\t" + "\t".join(TYPES),
    ]
    for number, record in enumerate(records):
        d = record["details"]
        values = [
            f"{start_ts + number}.000000",
            record["src_ip"],
            record["src_port"],
            record["dst_ip"],
            record["dst_port"],
            record["protocol"],
            d["duration"],
            d["orig_bytes"],
            d["resp_bytes"],
            d["conn_state"],
            d["missed_bytes"],
            d["orig_pkts"],
            d["resp_pkts"],
        ]
        lines.append(
            "\t".join("-" if value is None else str(value) for value in values)
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    folder = tmp_path / "model"
    folder.mkdir()
    monkeypatch.setattr(Directory, "get_dir", lambda self: folder)
    return folder


@pytest.mark.parametrize("model_name", ["ocsvm", "iso_forest"])
def test_trains_tests_and_saves(tmp_path, model_dir, capsys, model_name):
    benign = write_conn_log(tmp_path / "monday.log", normal_traffic(300))
    attack = write_conn_log(tmp_path / "attack.log", port_scan(40))

    exit_code = train.main([str(benign), "--test", str(attack), "--model", model_name])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Trained" in output and "300 connections" in output
    assert f"of 40 connections in {attack}" in output
    assert len(list(model_dir.iterdir())) == 1


def test_max_train_limits_training_rows(tmp_path, model_dir, capsys):
    benign = write_conn_log(tmp_path / "monday.log", normal_traffic(300))

    assert train.main([str(benign), "--max-train", "100"]) == 0
    assert "on 100 connections" in capsys.readouterr().out


def test_fails_on_log_without_connections(tmp_path, model_dir, capsys):
    empty = write_conn_log(tmp_path / "empty.log", [])

    assert train.main([str(empty)]) == 1
    assert "no connections found" in capsys.readouterr().err


def test_fails_on_missing_file(tmp_path, model_dir, capsys):
    assert train.main([str(tmp_path / "missing.log")]) == 1
    assert "error" in capsys.readouterr().err


def test_cicids_report_per_attack(tmp_path, model_dir, capsys):
    benign = write_conn_log(tmp_path / "monday.log", normal_traffic(300))
    scan = port_scan(40)
    for record in scan:
        record["src_ip"], record["dst_ip"] = "172.16.0.1", "192.168.10.50"
    # Friday, July 7, 2017, 17:00 UTC = 14:00 Atlantic time, during the port scan
    friday = write_conn_log(
        tmp_path / "friday.log", normal_traffic(60, seed=3) + scan, 1499446800
    )

    assert train.main([str(benign), "--test", str(friday), "--cicids"]) == 0

    lines = capsys.readouterr().out.splitlines()
    rows = {
        line.split()[0]: line.split()
        for line in lines
        if line.startswith(("BENIGN", "PortScan"))
    }
    assert rows["BENIGN"][1] == "60"
    assert rows["PortScan"][1] == "40"
    assert float(rows["PortScan"][2].rstrip("%")) >= 90


def test_cicids_warns_when_nothing_matches(tmp_path, model_dir, capsys):
    benign = write_conn_log(tmp_path / "monday.log", normal_traffic(100))

    assert train.main([str(benign), "--test", str(benign), "--cicids"]) == 0
    assert "No attacks matched the schedule" in capsys.readouterr().out
