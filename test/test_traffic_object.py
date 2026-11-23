
import pytest
from unittest.mock import Mock

from src.object_class.TrafficObject import TrafficObject, SnortAlert


# ==========================================================
# TrafficObject Tests
# ==========================================================

@pytest.fixture
def traffic():
    return TrafficObject(
        device_name="Device 1",
        source_IP="192.168.1.10",
        destination_IP="8.8.8.8",
        protocol="TCP",
        time_stamp="2026-11-22T12:00:00",
        source_port=50000,
        destination_port=443
    )


def test_traffic_object_initialization(traffic):
    assert traffic.device_name == "Device 1"
    assert traffic.source_IP == "192.168.1.10"
    assert traffic.destination_IP == "8.8.8.8"
    assert traffic.protocol == "TCP"
    assert traffic.time_stamp == "2026-11-22T12:00:00"
    assert traffic.source_port == 50000
    assert traffic.destination_port == 443
    assert traffic.out_bound is False
    assert traffic.in_bound is False
    assert traffic.anomaly_score == 0.0


def test_traffic_object_default_values():
    traffic = TrafficObject(
        device_name=None,
        source_IP="192.168.1.10",
        destination_IP="8.8.8.8",
        protocol="UDP",
        time_stamp="2026-11-22T12:00:00"
    )

    assert traffic.device_name is None
    assert traffic.out_bound is False
    assert traffic.in_bound is False
    assert traffic.anomaly_score == 0.0
    assert traffic.source_port == -1
    assert traffic.destination_port == -1


def test_traffic_object_repr(traffic):
    expected = (
        "TrafficObject('Device 1', "
        "192.168.1.10:50000 -> 8.8.8.8:443, TCP)"
    )

    assert repr(traffic) == expected


def test_traffic_object_to_dict(traffic):
    result = traffic.to_dict()

    assert result == {
        "device_name": "Device 1",
        "source_IP": "192.168.1.10",
        "destination_IP": "8.8.8.8",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "time_stamp": "2026-11-22T12:00:00",
        "out_bound": False,
        "in_bound": False,
        "anomaly_score": 0.0
    }


def test_traffic_object_from_dict():
    data = {
        "device_name": "Device 2",
        "source_IP": "192.168.1.20",
        "destination_IP": "1.1.1.1",
        "source_port": 40000,
        "destination_port": 53,
        "protocol": "UDP",
        "time_stamp": "2026-11-22T13:00:00",
        "out_bound": True,
        "in_bound": False,
        "anomaly_score": 0.75
    }

    traffic = TrafficObject.from_dict(data)

    assert traffic.device_name == "Device 2"
    assert traffic.source_IP == "192.168.1.20"
    assert traffic.destination_IP == "1.1.1.1"
    assert traffic.source_port == 40000
    assert traffic.destination_port == 53
    assert traffic.protocol == "UDP"
    assert traffic.out_bound is True
    assert traffic.in_bound is False
    assert traffic.anomaly_score == 0.75


def test_traffic_object_dict_round_trip(traffic):
    data = traffic.to_dict()
    restored = TrafficObject.from_dict(data)

    assert restored.to_dict() == data


# ==========================================================
# TrafficObject Device Resolver Tests
# ==========================================================

def test_attach_device_name_outbound(traffic):
    resolver = Mock()
    resolver.resolve.return_value = "My Laptop"

    result = traffic.attach_device_name(
        resolver,
        local_orig=True,
        local_resp=False
    )

    resolver.resolve.assert_called_once_with("192.168.1.10")

    assert result == "My Laptop"
    assert traffic.device_name == "My Laptop"
    assert traffic.out_bound is True
    assert traffic.in_bound is False


def test_attach_device_name_inbound(traffic):
    resolver = Mock()
    resolver.resolve.return_value = "My Server"

    result = traffic.attach_device_name(
        resolver,
        local_orig=False,
        local_resp=True
    )

    resolver.resolve.assert_called_once_with("8.8.8.8")

    assert result == "My Server"
    assert traffic.device_name == "My Server"
    assert traffic.out_bound is False
    assert traffic.in_bound is True


def test_attach_device_name_unknown_direction(traffic):
    resolver = Mock()
    resolver.resolve.return_value = "Unknown Device"

    result = traffic.attach_device_name(
        resolver,
        local_orig=False,
        local_resp=False
    )

    resolver.resolve.assert_called_once_with("192.168.1.10")

    assert result == "Unknown Device"
    assert traffic.device_name == "Unknown Device"
    assert traffic.out_bound is False
    assert traffic.in_bound is False


def test_attach_device_name_both_local_flags_true(traffic):
    resolver = Mock()
    resolver.resolve.return_value = "My Laptop"

    traffic.attach_device_name(
        resolver,
        local_orig=True,
        local_resp=True
    )

    # local_orig takes priority because it is checked first.
    resolver.resolve.assert_called_once_with("192.168.1.10")

    assert traffic.out_bound is True
    assert traffic.in_bound is False


# ==========================================================
# TrafficObject Anomaly Score Tests
# ==========================================================

def test_set_anomaly_score(traffic):
    traffic.set_anomaly_score(0.85)

    assert traffic.anomaly_score == 0.85


def test_set_anomaly_score_zero(traffic):
    traffic.set_anomaly_score(0.0)

    assert traffic.anomaly_score == 0.0


# ==========================================================
# SnortAlert Tests
# ==========================================================

@pytest.fixture
def snort_alert():
    return SnortAlert(
        message="Potential malicious activity",
        source_IP="192.168.1.10",
        destination_IP="8.8.8.8",
        source_port=50000,
        destination_port=443,
        protocol="TCP",
        time_stamp=1795363200,
        priority=1,
        classification="Attempted Information Leak",
        sid=1000001,
        device_name=""
    )


@pytest.fixture
def matching_traffic():
    return TrafficObject(
        device_name="My Laptop",
        source_IP="192.168.1.10",
        destination_IP="8.8.8.8",
        protocol="TCP",
        time_stamp="2026-11-22T12:00:00",
        source_port=50000,
        destination_port=443
    )


def test_snort_alert_initialization(snort_alert):
    assert snort_alert.message == "Potential malicious activity"
    assert snort_alert.source_IP == "192.168.1.10"
    assert snort_alert.destination_IP == "8.8.8.8"
    assert snort_alert.source_port == 50000
    assert snort_alert.destination_port == 443
    assert snort_alert.protocol == "TCP"
    assert snort_alert.priority == 1
    assert snort_alert.sid == 1000001
    assert snort_alert.device_name == ""


def test_snort_alert_direct_match(snort_alert, matching_traffic):
    result = snort_alert.match_traffic([matching_traffic])

    assert result is True
    assert snort_alert.device_name == "My Laptop"


def test_snort_alert_reverse_match(snort_alert):
    reverse_traffic = TrafficObject(
        device_name="My Laptop",
        source_IP="8.8.8.8",
        destination_IP="192.168.1.10",
        protocol="TCP",
        time_stamp="2026-11-22T12:00:00",
        source_port=443,
        destination_port=50000
    )

    result = snort_alert.match_traffic([reverse_traffic])

    assert result is True
    assert snort_alert.device_name == "My Laptop"


def test_snort_alert_case_insensitive_protocol(snort_alert):
    traffic = TrafficObject(
        device_name="My Laptop",
        source_IP="192.168.1.10",
        destination_IP="8.8.8.8",
        protocol="tcp",
        time_stamp="2026-11-22T12:00:00",
        source_port=50000,
        destination_port=443
    )

    assert snort_alert.match_traffic([traffic]) is True


def test_snort_alert_no_match(snort_alert):
    unrelated_traffic = TrafficObject(
        device_name="Other Device",
        source_IP="192.168.1.50",
        destination_IP="10.0.0.5",
        protocol="TCP",
        time_stamp="2026-11-22T12:00:00",
        source_port=30000,
        destination_port=80
    )

    result = snort_alert.match_traffic([unrelated_traffic])

    assert result is False
    assert snort_alert.device_name == ""


def test_snort_alert_empty_traffic_list(snort_alert):
    assert snort_alert.match_traffic([]) is False


def test_snort_alert_to_dict(snort_alert):
    result = snort_alert.to_dict()

    assert result == {
        "type": "snort_alert",
        "message": "Potential malicious activity",
        "source_IP": "192.168.1.10",
        "destination_IP": "8.8.8.8",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "time_stamp": 1795363200,
        "priority": 1,
        "classification": "Attempted Information Leak",
        "sid": 1000001,
        "device_name": ""
    }


def test_snort_alert_from_dict():
    data = {
        "message": "Suspicious connection",
        "source_IP": "192.168.1.20",
        "destination_IP": "1.1.1.1",
        "source_port": 40000,
        "destination_port": 53,
        "protocol": "UDP",
        "time_stamp": 1795363200,
        "priority": 2,
        "classification": "Misc activity",
        "sid": 1000002,
        "device_name": "Device 2"
    }

    alert = SnortAlert.from_dict(data)

    assert alert.message == "Suspicious connection"
    assert alert.source_IP == "192.168.1.20"
    assert alert.destination_IP == "1.1.1.1"
    assert alert.source_port == 40000
    assert alert.destination_port == 53
    assert alert.protocol == "UDP"
    assert alert.priority == 2
    assert alert.sid == 1000002
    assert alert.device_name == "Device 2"


def test_snort_alert_dict_round_trip(snort_alert):
    data = snort_alert.to_dict()
    restored = SnortAlert.from_dict(data)

    assert restored.to_dict() == data
