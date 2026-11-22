"""Tests for the per-device window features (features.py), used by the per-device models."""

from datetime import timedelta

import pytest
from traffic_samples import MONDAY_9AM, make_traffic

from src.machine_learning_algorithm.features import (
    FEATURE_NAMES,
    TIME_FEATURE_NAMES,
    build_windows,
    feature_names,
    window_features,
)


def feature(row, name):
    return row[FEATURE_NAMES.index(name)]


def test_build_windows_groups_by_device_and_minute():
    traffic = [
        make_traffic("laptop", MONDAY_9AM),
        make_traffic("laptop", MONDAY_9AM + timedelta(seconds=59)),
        make_traffic("laptop", MONDAY_9AM + timedelta(seconds=60)),
        make_traffic("printer", MONDAY_9AM),
    ]

    windows = build_windows(traffic, 60)

    sizes = sorted((device, len(items)) for (device, _), items in windows.items())
    assert sizes == [("laptop", 1), ("laptop", 2), ("printer", 1)]


def test_build_windows_starts_on_window_boundary():
    windows = build_windows(
        [make_traffic("laptop", MONDAY_9AM + timedelta(seconds=75))], 60
    )

    ((_, start),) = windows
    assert start % 60 == 0


def test_build_windows_skips_bad_timestamps():
    traffic = make_traffic("laptop", MONDAY_9AM)
    traffic.time_stamp = "11/02-12:08:52.162130"  # Snort style, no year

    assert build_windows([traffic], 60) == {}


def test_one_value_per_feature_name():
    row = window_features(0, [make_traffic("laptop", MONDAY_9AM)])

    assert len(row) == len(FEATURE_NAMES)


def test_window_feature_values():
    items = [
        make_traffic("laptop", MONDAY_9AM, "192.168.10.3", 443),
        make_traffic("laptop", MONDAY_9AM, "8.8.8.8", 53, protocol="UDP"),
        make_traffic(
            "laptop", MONDAY_9AM, "8.8.8.8", 53, protocol="UDP", outgoing=False
        ),
        make_traffic("laptop", MONDAY_9AM, "192.168.10.3", 443),
    ]

    row = window_features(0, items)

    assert feature(row, "connections") == 4
    assert feature(row, "unique_dst_ips") == 2
    assert feature(row, "unique_dst_ports") == 2
    assert feature(row, "tcp_ratio") == 0.5
    assert feature(row, "udp_ratio") == 0.5
    assert feature(row, "private_dst_ratio") == 0.5
    assert feature(row, "outgoing_connections") == 3
    assert feature(row, "incoming_connections") == 1
    assert feature(row, "outgoing_ratio") == 0.75
    assert feature(row, "incoming_ratio") == 0.25


def test_time_of_day_adds_two_features():
    row = window_features(0, [make_traffic("laptop", MONDAY_9AM)], time_of_day=True)

    assert len(row) == len(feature_names(time_of_day=True))
    assert feature_names(time_of_day=True)[-2:] == TIME_FEATURE_NAMES
    sin, cos = row[-2:]
    assert sin**2 + cos**2 == pytest.approx(1.0)
