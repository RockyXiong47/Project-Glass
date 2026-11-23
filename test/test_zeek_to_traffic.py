"""Tests for turning parsed Zeek records into TrafficObjects."""

from pathlib import Path

from traffic_samples import make_connection

from src.object_class.dhcp_resolver import DeviceResolver
from src.object_class.TrafficObject import TrafficObject
from src.parser_exporter import zeek_parser
from src.parser_exporter.zeek_to_traffic import format_timestamp, records_to_traffic

ROOT = Path(__file__).resolve().parent.parent
CICIDS = ["192.168.10.0/24"]


def connection(src, dst, timestamp="2017-07-07T17:00:00.123456"):
    record = make_connection(dst_port=80)
    record.update(src_ip=src, dst_ip=dst, src_port=50000, timestamp=timestamp)
    return record


def test_copies_connection_fields():
    (traffic,) = records_to_traffic([connection("192.168.10.5", "8.8.8.8")])

    assert isinstance(traffic, TrafficObject)
    assert traffic.source_IP == "192.168.10.5"
    assert traffic.destination_IP == "8.8.8.8"
    assert traffic.source_port == 50000
    assert traffic.destination_port == 80
    assert traffic.protocol == "TCP"
    assert traffic.time_stamp == "2017-07-07 17:00:00"


def test_home_source_is_outgoing_traffic_of_that_device():
    (traffic,) = records_to_traffic(
        [connection("192.168.10.5", "8.8.8.8")], home_networks=CICIDS
    )

    assert traffic.device_name == "Unknown (192.168.10.5)"
    assert traffic.out_bound is True
    assert traffic.in_bound is False


def test_home_destination_is_incoming_traffic_of_that_device():
    # CICIDS2017: attacks reach the web server through the firewall, 172.16.0.1
    (traffic,) = records_to_traffic(
        [connection("172.16.0.1", "192.168.10.50")], home_networks=CICIDS
    )

    assert traffic.device_name == "Unknown (192.168.10.50)"
    assert traffic.in_bound is True


def test_both_sides_home_counts_for_the_source():
    (traffic,) = records_to_traffic(
        [connection("192.168.10.8", "192.168.10.12")], home_networks=CICIDS
    )

    assert traffic.device_name == "Unknown (192.168.10.8)"
    assert traffic.out_bound is True


def test_neither_side_home_is_named_after_the_source():
    # TrafficObject.attach_device_name() names the source when neither end is local
    # (for example, a sensor outside the router), with no direction.
    (traffic,) = records_to_traffic([connection("8.8.8.8", "1.1.1.1")])

    assert traffic.device_name == "Unknown (8.8.8.8)"
    assert traffic.out_bound is False
    assert traffic.in_bound is False


def test_default_home_is_private_ranges():
    (traffic,) = records_to_traffic([connection("10.1.2.3", "8.8.8.8")])

    assert traffic.device_name == "Unknown (10.1.2.3)"


def test_uses_dhcp_names():
    resolver = DeviceResolver(
        dhcp_names={"aa:bb": "Johns-iPhone"}, ip_to_mac={"192.168.10.5": "aa:bb"}
    )

    (traffic,) = records_to_traffic(
        [connection("192.168.10.5", "8.8.8.8")], resolver=resolver
    )

    assert traffic.device_name == "Johns-iPhone"


def test_skips_non_connection_logs():
    dns = connection("192.168.10.5", "8.8.8.8")
    dns["details"]["log"] = "dns"

    assert records_to_traffic([dns]) == []


def test_bad_timestamp_becomes_none():
    assert format_timestamp("not a time") is None
    assert format_timestamp(None) is None


def test_works_on_real_parser_output():
    with open(ROOT / "test_zeek.txt", encoding="utf-8") as handle:
        records, _ = zeek_parser.parse_lines(handle, use_utc=True)

    # test_zeek.txt has loopback (127.0.0.1) and 10.0.0.5 traffic
    traffic = records_to_traffic(records, home_networks=["127.0.0.0/8", "10.0.0.0/8"])

    assert len(traffic) == 3
    assert all(t.device_name for t in traffic)
