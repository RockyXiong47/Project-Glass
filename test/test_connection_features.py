"""Tests for per-connection features (connection_features.py), used by O_C_SVM and Iso_Forest."""

import math
from pathlib import Path

import pytest
from traffic_samples import make_connection

from src.machine_learning_algorithm.connection_features import (
    FEATURE_NAMES,
    extract_features,
    record_features,
)
from src.parser_exporter import zeek_parser

ROOT = Path(__file__).resolve().parent.parent


def feature(row, name):
    return row[FEATURE_NAMES.index(name)]


def test_one_value_per_feature_name():
    assert len(record_features(make_connection())) == len(FEATURE_NAMES)


def test_counts_use_log_scale():
    row = record_features(make_connection(orig_bytes=999, resp_pkts=0))

    assert feature(row, "log_orig_bytes") == pytest.approx(math.log1p(999))
    assert feature(row, "log_resp_pkts") == 0.0


def test_missing_values_count_as_zero():
    record = make_connection(duration=None, orig_bytes=None)
    record["details"]["resp_bytes"] = "-"

    row = record_features(record)

    assert feature(row, "log_duration") == 0.0
    assert feature(row, "log_orig_bytes") == 0.0
    assert feature(row, "log_resp_bytes") == 0.0


@pytest.mark.parametrize(
    ("port", "expected"), [(443, 1.0), (1023, 1.0), (1024, 0.0), (None, 0.0)]
)
def test_well_known_port(port, expected):
    assert (
        feature(record_features(make_connection(dst_port=port)), "well_known_port")
        == expected
    )


def test_protocol_and_state_are_one_hot():
    row = record_features(make_connection(protocol="UDP", conn_state="S0"))

    assert feature(row, "proto_udp") == 1.0
    assert feature(row, "proto_tcp") == 0.0
    assert feature(row, "state_S0") == 1.0
    assert feature(row, "state_SF") == 0.0


def test_extract_features_skips_non_connection_logs():
    dns = make_connection()
    dns["details"]["log"] = "dns"

    X = extract_features([make_connection(), dns, make_connection()])

    assert X.shape == (2, len(FEATURE_NAMES))


def test_extract_features_with_no_records():
    assert extract_features([]).shape == (0, len(FEATURE_NAMES))


def test_works_on_real_parser_output():
    with open(ROOT / "test_zeek.txt", encoding="utf-8") as handle:
        records, _ = zeek_parser.parse_lines(handle, use_utc=True)

    X = extract_features(records)

    assert X.shape == (3, len(FEATURE_NAMES))
