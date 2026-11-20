"""Tests for JsonExporter, checked by reading files back with JsonParser.

Task sheet row 26: "test for exporter".
"""

import json

from src.object_class.TrafficObject import TrafficObject
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser

RECORDS = [
    {"src_ip": "127.0.0.1", "dst_port": 8080, "protocol": "tcp"},
    {
        "src_ip": "10.0.0.5",
        "dst_port": 53,
        "protocol": "udp",
        "answers": ["93.184.216.34"],
    },
]


def test_export_writes_valid_json(tmp_path):
    output = tmp_path / "out.json"

    JsonExporter.export(RECORDS, str(output))

    assert json.loads(output.read_text(encoding="utf-8")) == RECORDS


def test_export_uses_four_space_indent(tmp_path):
    output = tmp_path / "out.json"

    JsonExporter.export({"a": 1}, str(output))

    assert output.read_text(encoding="utf-8") == '{\n    "a": 1\n}'


def test_export_creates_missing_folders(tmp_path):
    output = tmp_path / "export_log" / "2026" / "out.json"

    JsonExporter.export(RECORDS, str(output))

    assert output.exists()


def test_export_replaces_existing_file(tmp_path):
    output = tmp_path / "out.json"
    JsonExporter.export(RECORDS, str(output))

    JsonExporter.export([], str(output))

    assert JsonParser.parse(output) == []


def test_export_then_parse_round_trip(tmp_path):
    output = tmp_path / "out.json"

    JsonExporter.export(RECORDS, str(output))

    assert JsonParser.parse(output) == RECORDS


def test_export_traffic_objects(tmp_path):
    traffic = TrafficObject(
        None, "192.168.1.10", "192.168.1.20", 443, "TCP", "2026-11-01 08:30:00"
    )
    traffic.set_anomaly_score(0.92)
    output = tmp_path / "traffic.json"

    JsonExporter.export([traffic.to_dict()], str(output))

    saved = JsonParser.parse(output)
    assert saved == [
        {
            "device_name": None,
            "source_IP": "192.168.1.10",
            "destination_IP": "192.168.1.20",
            "port": 443,
            "protocol": "TCP",
            "time_stamp": "2026-11-01 08:30:00",
            "anomaly_score": 0.92,
        }
    ]


def test_parse_missing_file_returns_none(tmp_path, capsys):
    assert JsonParser.parse(tmp_path / "missing.json") is None
    assert "not  found" in capsys.readouterr().out
