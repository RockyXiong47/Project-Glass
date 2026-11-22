"""Turn parsed Zeek conn.log records into TrafficObjects.

zeek_parser.py produces dictionaries. The per-device models (MLReference3 and
PerDeviceIsoForest) work on TrafficObjects, grouped by device. This module
connects the two:

    records, _ = zeek_parser.parse_lines(open("conn.log"), use_utc=True)
    traffic = records_to_traffic(records, home_networks=["192.168.10.0/24"])

Which device a connection belongs to depends on which side is on the home
network:

    source on the home network      -> outgoing traffic of the source device
    only destination on it          -> incoming traffic of the destination device
    neither side on it              -> no device (the models skip these)

TrafficObject.attach_device_name() does the naming, so a DeviceResolver with
DHCP data gives real device names. Without one, devices are named after their
IP address, such as "Unknown (192.168.10.5)".
"""

import ipaddress
from datetime import datetime

from src.object_class.dhcp_resolver import DeviceResolver
from src.object_class.TrafficObject import TrafficObject

# The format build_windows() in features.py expects.
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# The address ranges reserved for private networks (RFC 1918).
DEFAULT_HOME_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def _networks(cidrs):
    return [ipaddress.ip_network(cidr, strict=False) for cidr in cidrs]


def _in_networks(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return False
    return any(address in network for network in networks)


def format_timestamp(iso_timestamp):
    """Turn "2017-07-07T17:00:00.123456" into "2017-07-07 17:00:00".

    Returns None if the timestamp is missing or invalid.
    """
    try:
        return datetime.fromisoformat(iso_timestamp).strftime(TIME_FORMAT)
    except (TypeError, ValueError):
        return None


def record_to_traffic(record, resolver, networks):
    """Turn one parsed conn.log record into a TrafficObject.

    Args:
        record: A dictionary from zeek_parser.
        resolver: A DeviceResolver for device names.
        networks: The home networks, from _networks().

    Returns:
        A TrafficObject.
    """
    src, dst = record.get("src_ip"), record.get("dst_ip")
    protocol = record.get("protocol")

    traffic = TrafficObject(
        device_name=None,
        source_IP=src,
        destination_IP=dst,
        protocol=protocol.upper() if isinstance(protocol, str) else protocol,
        time_stamp=format_timestamp(record.get("timestamp")),
    )
    if record.get("src_port") is not None:
        traffic.source_port = record["src_port"]
    if record.get("dst_port") is not None:
        traffic.destination_port = record["dst_port"]

    local_orig = _in_networks(src, networks)
    local_resp = not local_orig and _in_networks(dst, networks)
    traffic.attach_device_name(resolver, local_orig, local_resp)
    return traffic


def records_to_traffic(records, resolver=None, home_networks=DEFAULT_HOME_NETWORKS):
    """Turn parsed Zeek conn.log records into TrafficObjects.

    Args:
        records: Dictionaries from zeek_parser. Records from other logs, such
            as dns.log, are skipped.
        resolver: A DeviceResolver for device names. If None, devices are
            named after their IP address.
        home_networks: The networks whose machines count as devices, in CIDR
            form, such as ["192.168.10.0/24"]. Defaults to all private ranges.

    Returns:
        A list of TrafficObjects, in the same order as the conn.log records.
    """
    resolver = resolver or DeviceResolver()
    networks = _networks(home_networks)
    return [
        record_to_traffic(record, resolver, networks)
        for record in records
        if (record.get("details") or {}).get("log", "conn") == "conn"
    ]
