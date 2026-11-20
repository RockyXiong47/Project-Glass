"""Tests for labeling CICIDS2017 connections from the attack schedule."""

import pytest

from src.machine_learning_algorithm.cicids_labels import (
    BENIGN,
    build_schedule,
    label_record,
    label_records,
)


def connection(timestamp, src_ip, dst_ip):
    """A parsed Zeek record with a UTC timestamp."""
    return {"timestamp": timestamp, "src_ip": src_ip, "dst_ip": dst_ip, "details": {}}


@pytest.fixture(scope="module")
def schedule():
    return build_schedule()


def test_windows_are_converted_to_utc(schedule):
    _, start, end, _, _ = next(entry for entry in schedule if entry[0] == "PortScan")

    # 13:55-15:29 Atlantic Daylight Time is 16:55-18:30 UTC (end minute included).
    assert start.isoformat() == "2017-07-07T16:55:00"
    assert end.isoformat() == "2017-07-07T18:30:00"


@pytest.mark.parametrize(
    ("timestamp", "src", "dst", "expected"),
    [
        # Friday 14:00 ADT, firewall (NAT for the attacker) -> web server
        ("2017-07-07T17:00:00", "172.16.0.1", "192.168.10.50", "PortScan"),
        # Reply direction counts too
        ("2017-07-07T17:00:00", "192.168.10.50", "172.16.0.1", "PortScan"),
        # Attacker's real address
        ("2017-07-07T17:00:00", "205.174.165.73", "205.174.165.68", "PortScan"),
        # Wednesday DoS Hulk, 10:50 ADT
        ("2017-07-05T13:50:00", "172.16.0.1", "192.168.10.50", "DoS Hulk"),
        # Heartbleed goes to the other Ubuntu server
        ("2017-07-05T18:20:00", "172.16.0.1", "192.168.10.51", "Heartbleed"),
        # DDoS from one of the three Windows attackers
        ("2017-07-07T19:00:00", "205.174.165.70", "192.168.10.50", "DDoS"),
        # Botnet victim talking to the attacker
        ("2017-07-07T13:30:00", "192.168.10.15", "205.174.165.73", "Bot"),
        # Infected Vista scanning another internal machine
        (
            "2017-07-06T18:30:00",
            "192.168.10.8",
            "192.168.10.12",
            "Infiltration PortScan",
        ),
    ],
)
def test_attacks_are_labeled(schedule, timestamp, src, dst, expected):
    assert label_record(connection(timestamp, src, dst), schedule) == expected


@pytest.mark.parametrize(
    ("timestamp", "src", "dst"),
    [
        # Right machines, but before the port scan started
        ("2017-07-07T16:54:59", "172.16.0.1", "192.168.10.50"),
        # During the port scan, but between two ordinary machines
        ("2017-07-07T17:00:00", "192.168.10.5", "192.168.10.3"),
        # Monday has no attacks
        ("2017-07-03T17:00:00", "172.16.0.1", "192.168.10.50"),
        # Botnet window, but a machine that wasn't infected
        ("2017-07-07T13:30:00", "192.168.10.12", "205.174.165.73"),
    ],
)
def test_benign_traffic(schedule, timestamp, src, dst):
    assert label_record(connection(timestamp, src, dst), schedule) == BENIGN


def test_missing_fields_are_benign(schedule):
    assert label_record({"timestamp": None, "src_ip": "172.16.0.1"}, schedule) == BENIGN


def test_utc_offset_can_be_changed():
    # With the schedule read as UTC, 14:00 UTC falls inside the port scan.
    record = connection("2017-07-07T14:00:00", "172.16.0.1", "192.168.10.50")

    assert label_records([record], utc_offset_hours=0) == ["PortScan"]
    assert label_records([record]) == [BENIGN]
