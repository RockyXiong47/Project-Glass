"""Tests for turning parsed Snort alerts into SnortAlert objects."""

import json
from datetime import datetime
from pathlib import Path

import pytest

from src.object_class.TrafficObject import SnortAlert
from src.parser_exporter import snort_parser
from src.parser_exporter.snort_to_alerts import (
    alerts_from_log,
    parse_sid,
    record_to_alert,
    records_to_alerts,
    to_epoch,
)

ROOT = Path(__file__).resolve().parent.parent

FAST_LINE = (
    "11/02-12:08:52.162130  [**] [1:1000002:1] Test connection to port 8080 [**] "
    "[Classification: Attempted Recon] [Priority: 2] {TCP} 127.0.0.1:49046 -> 127.0.0.1:8080"
)


def parse_one(line, year=2026):
    records, bad = snort_parser.parse_lines([line], year)
    assert bad == []
    return records[0]


def test_maps_every_field():
    alert = record_to_alert(parse_one(FAST_LINE))

    assert isinstance(alert, SnortAlert)
    assert alert.message == "Test connection to port 8080"
    assert alert.source_IP == "127.0.0.1"
    assert alert.destination_IP == "127.0.0.1"
    assert alert.source_port == 49046
    assert alert.destination_port == 8080
    assert alert.protocol == "TCP"
    assert alert.time_stamp == int(datetime(2026, 11, 2, 12, 8, 52).timestamp())
    assert alert.priority == 2
    assert alert.classification == "Attempted Recon"
    assert alert.sid == 1000002
    assert alert.device_name == ""  # set later, from the traffic or the resolver


def test_missing_optional_fields_use_defaults():
    line = "11/02-12:08:52 [**] [1:2000:1] No extras [**] {ICMP} 10.0.0.5 -> 10.0.0.9"

    alert = record_to_alert(parse_one(line))

    assert alert.source_port == -1  # ICMP has no ports
    assert alert.destination_port == -1
    assert alert.priority == -1
    assert alert.classification == ""
    assert alert.sid == 2000


def test_alert_json_line():
    line = json.dumps(
        {
            "timestamp": "11/02-12:08:52.162130",
            "proto": "UDP",
            "src_ap": "10.0.0.5:5353",
            "dst_ap": "10.0.0.9:53",
            "msg": "DNS query",
            "priority": 3,
            "class": "Misc activity",
            "gid": 1,
            "sid": 2000,
            "rev": 4,
        }
    )

    alert = record_to_alert(parse_one(line))

    assert alert.message == "DNS query"
    assert alert.protocol == "UDP"
    assert alert.destination_port == 53
    assert alert.priority == 3
    assert alert.classification == "Misc activity"
    assert alert.sid == 2000


@pytest.mark.parametrize(
    ("details", "expected"),
    [
        ({"rule": "1:1000002:1"}, 1000002),
        ({"sid": "42"}, 42),
        ({"rule": "garbage"}, -1),
        ({}, -1),
    ],
)
def test_parse_sid(details, expected):
    assert parse_sid(details) == expected


def test_bad_timestamp_becomes_minus_one():
    assert to_epoch("not a time") == -1
    assert to_epoch(None) == -1


def test_records_to_alerts_keeps_order():
    records = [parse_one(FAST_LINE), parse_one(FAST_LINE.replace("49046", "49047"))]

    alerts = records_to_alerts(records)

    assert [a.source_port for a in alerts] == [49046, 49047]


def test_alerts_from_sample_log():
    alerts, bad_lines = alerts_from_log(ROOT / "logs" / "alert_fast.txt", 2026)

    assert bad_lines == []
    assert len(alerts) == 3
    assert {a.sid for a in alerts} == {1000002}
    assert all(a.destination_port == 8080 for a in alerts)


def test_alerts_from_log_reports_bad_lines(tmp_path):
    log = tmp_path / "alerts.txt"
    log.write_text(FAST_LINE + "\nnot an alert\n", encoding="utf-8")

    alerts, bad_lines = alerts_from_log(log, 2026)

    assert len(alerts) == 1
    assert [number for number, _ in bad_lines] == [2]


def test_alerts_can_be_exported(tmp_path):
    (alert,) = records_to_alerts([parse_one(FAST_LINE)])

    data = alert.to_dict()

    assert data["type"] == "snort_alert"
    assert data["sid"] == 1000002
    assert data["classification"] == "Attempted Recon"
