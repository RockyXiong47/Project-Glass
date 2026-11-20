"""Unit tests for snort_parser.py and zeek_parser.py.

Run them from the project's top folder with:
    pytest
"""

import json
import sys
from pathlib import Path

import pytest

from src.parser_exporter import snort_parser, zeek_parser

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "logs"

# The keys every parsed record has, from either parser.
RECORD_KEYS = {
    "timestamp",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "details",
}

SNORT_LINE = (
    "11/02-12:08:52.162130  [**] [1:1000002:1] Test connection to port 8080 [**] "
    "[Priority: 0] {TCP} 127.0.0.1:49046 -> 127.0.0.1:8080"
)


# ---------------------------------------------------------------- Snort parser


def test_snort_parse_fast_reads_every_field():
    record = snort_parser.parse_fast(SNORT_LINE, 2026)

    assert set(record) == RECORD_KEYS
    assert record["timestamp"] == "2026-11-02T12:08:52.162130"
    assert record["src_ip"] == "127.0.0.1"
    assert record["src_port"] == 49046
    assert record["dst_ip"] == "127.0.0.1"
    assert record["dst_port"] == 8080
    assert record["protocol"] == "tcp"
    assert record["details"] == {
        "rule": "1:1000002:1",
        "msg": "Test connection to port 8080",
        "priority": 0,
    }


def test_snort_parse_fast_optional_fields():
    line = (
        '11/02/26-18:06:19 allow [**] [1:2000:3] "Recon scan" [**] '
        "[Classification: Attempted Recon] [Priority: 2] [AppID: http] "
        "{UDP} 10.0.0.5:5353 -> 10.0.0.9:53"
    )
    record = snort_parser.parse_fast(line, 1999)

    # The year in the timestamp wins over the default year.
    assert record["timestamp"] == "2026-11-02T18:06:19"
    assert record["protocol"] == "udp"
    assert record["details"] == {
        "rule": "1:2000:3",
        "msg": "Recon scan",
        "action": "allow",
        "class": "Attempted Recon",
        "priority": 2,
        "appid": "http",
    }


def test_snort_parse_fast_rejects_other_text():
    with pytest.raises(ValueError):
        snort_parser.parse_fast("this is not a Snort alert", 2026)


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        ("10.0.0.1:80", ("10.0.0.1", 80)),
        ("10.0.0.1", ("10.0.0.1", None)),  # ICMP alerts have no port
        ("[2001:db8::1]:443", ("2001:db8::1", 443)),
        ("2001:db8::1", ("2001:db8::1", None)),
        ("", (None, None)),
        (None, (None, None)),
    ],
)
def test_snort_split_endpoint(endpoint, expected):
    assert snort_parser.split_endpoint(endpoint) == expected


def test_snort_parse_json_line_with_combined_address():
    line = json.dumps(
        {
            "timestamp": "11/02-12:08:52.162130",
            "proto": "TCP",
            "src_ap": "127.0.0.1:49046",
            "dst_ap": "127.0.0.1:8080",
            "msg": "Test connection to port 8080",
            "priority": 0,
        }
    )
    record = snort_parser.parse_json_line(line, 2026)

    assert record["src_ip"] == "127.0.0.1"
    assert record["src_port"] == 49046
    assert record["dst_port"] == 8080
    assert record["protocol"] == "tcp"
    # Fields without their own place in the record go under "details".
    assert record["details"] == {"msg": "Test connection to port 8080", "priority": 0}


def test_snort_parse_lines_skips_bad_and_blank_lines():
    lines = [SNORT_LINE, "", "garbage", "[1, 2, 3]", SNORT_LINE]
    records, bad_lines = snort_parser.parse_lines(lines, 2026)

    assert len(records) == 2
    assert [number for number, _ in bad_lines] == [3, 4]


def test_snort_sample_log_matches_sample_output():
    with open(LOGS / "alert_fast.txt", encoding="utf-8") as handle:
        records, bad_lines = snort_parser.parse_lines(handle, 2026)
    with open(ROOT / "snort.json", encoding="utf-8") as handle:
        expected = json.load(handle)

    assert bad_lines == []
    assert records == expected


# ----------------------------------------------------------------- Zeek parser

ZEEK_TSV = [
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tconn",
    "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tlocal_orig\ttunnel_parents",
    "#types\ttime\taddr\tport\taddr\tport\tenum\tinterval\tbool\tset[string]",
    "1793642932.162130\t127.0.0.1\t49046\t127.0.0.1\t8080\ttcp\t0.5\tT\t(empty)",
    "1793642932.167187\t10.0.0.5\t53122\t8.8.8.8\t53\tudp\t-\tF\ta,b",
]


def test_zeek_tsv_converts_types():
    records, bad_lines = zeek_parser.parse_lines(ZEEK_TSV, use_utc=True)

    assert bad_lines == []
    assert len(records) == 2
    first, second = records

    assert set(first) == RECORD_KEYS
    assert first["timestamp"] == "2026-11-02T18:08:52.162130"
    assert first["src_ip"] == "127.0.0.1"
    assert first["src_port"] == 49046
    assert first["dst_port"] == 8080
    assert first["protocol"] == "tcp"
    assert first["details"] == {
        "duration": 0.5,
        "local_orig": True,
        "tunnel_parents": [],  # (empty) means an empty set
        "log": "conn",
    }

    assert second["details"]["duration"] is None  # - means no value
    assert second["details"]["local_orig"] is False
    assert second["details"]["tunnel_parents"] == ["a", "b"]


def test_zeek_handles_windows_line_endings():
    crlf_lines = [line + "\r\n" for line in ZEEK_TSV]
    records, bad_lines = zeek_parser.parse_lines(crlf_lines, use_utc=True)

    assert bad_lines == []
    assert records == zeek_parser.parse_lines(ZEEK_TSV, use_utc=True)[0]


def test_zeek_json_flat_and_nested():
    lines = [
        json.dumps(
            {
                "ts": 1793642932.16213,
                "id.orig_h": "127.0.0.1",
                "id.orig_p": 49046,
                "id.resp_h": "127.0.0.1",
                "id.resp_p": 8080,
                "proto": "tcp",
                "service": "http",
            }
        ),
        json.dumps(
            {
                "_path": "dns",
                "ts": "2026-11-02T18:08:53.001Z",
                "id": {
                    "orig_h": "10.0.0.5",
                    "orig_p": 53122,
                    "resp_h": "8.8.8.8",
                    "resp_p": 53,
                },
                "proto": "udp",
                "query": "example.com",
            }
        ),
    ]
    records, bad_lines = zeek_parser.parse_lines(lines, use_utc=True)

    assert bad_lines == []
    flat, nested = records
    assert flat["dst_port"] == 8080
    assert flat["details"] == {"service": "http"}
    assert nested["timestamp"] == "2026-11-02T18:08:53.001000"
    assert nested["src_ip"] == "10.0.0.5"
    assert nested["dst_port"] == 53
    assert nested["details"] == {"query": "example.com", "log": "dns"}


def test_zeek_records_bad_lines():
    lines = [
        "1793642932.1\t127.0.0.1",  # data before the #fields header
        "#fields\tts\tid.orig_h",
        "1793642932.1\t127.0.0.1\textra",  # too many fields
        "[1, 2]",  # JSON that isn't an object
        "1793642932.1\t127.0.0.1",  # valid
    ]
    records, bad_lines = zeek_parser.parse_lines(lines, use_utc=True)

    assert len(records) == 1
    assert [number for number, _ in bad_lines] == [1, 3, 4]


def test_zeek_local_time_has_no_time_zone():
    timestamp = zeek_parser.parse_timestamp(1793642932.16213, use_utc=False)

    # Same format as Snort's timestamps: no "+00:00" or "Z" on the end.
    assert timestamp.startswith("2026-11-0")
    assert "+" not in timestamp
    assert not timestamp.endswith("Z")


@pytest.mark.parametrize("path", [ROOT / "test_zeek.txt", LOGS / "zeek_dns.json.log"])
def test_zeek_sample_logs_parse_cleanly(path):
    with open(path, encoding="utf-8") as handle:
        records, bad_lines = zeek_parser.parse_lines(handle, use_utc=True)

    assert bad_lines == []
    assert records
    for record in records:
        assert set(record) == RECORD_KEYS
        assert record["src_ip"]
        assert isinstance(record["dst_port"], int)


# -------------------------------------------------------------- Command line


@pytest.mark.parametrize(
    ("module", "log_path"),
    [(snort_parser, LOGS / "alert_fast.txt"), (zeek_parser, ROOT / "test_zeek.txt")],
)
def test_command_line_writes_json(module, log_path, tmp_path, monkeypatch, capsys):
    output = tmp_path / "out.json"
    monkeypatch.setattr(sys, "argv", ["parser", str(log_path), "-o", str(output)])

    assert module.main() == 0
    assert len(json.loads(output.read_text(encoding="utf-8"))) == 3
    assert "Wrote 3 records" in capsys.readouterr().out


@pytest.mark.parametrize("module", [snort_parser, zeek_parser])
def test_command_line_fails_on_unreadable_log(module, tmp_path, monkeypatch, capsys):
    bad_log = tmp_path / "bad.log"
    bad_log.write_text("not a log line\n", encoding="utf-8")
    monkeypatch.setattr(
        sys, "argv", ["parser", str(bad_log), "-o", str(tmp_path / "o.json")]
    )

    assert module.main() == 1
    assert "no lines could be parsed" in capsys.readouterr().err
