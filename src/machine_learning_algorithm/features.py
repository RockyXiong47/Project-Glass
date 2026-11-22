import ipaddress
import math
from collections import defaultdict
from datetime import datetime

FEATURE_NAMES = [
    "connections",        # how busy the device was in this window
    "unique_dst_ips",     # how many different hosts it talked to
    "unique_dst_ports",   # how many different ports it hit (port scans spike this)
    "tcp_ratio",
    "udp_ratio",
    "private_dst_ratio",  # share of traffic that stayed on the local network
    "outgoing_connections",
    "incoming_connections",
    "outgoing_ratio",
    "incoming_ratio",
]

# Optional: time of day, encoded on a circle so 23:59 is near 00:00. Only useful
# when the training data covers the whole day (ideally a week), otherwise any
# hour the model hasn't seen looks anomalous.
TIME_FEATURE_NAMES = ["hour_sin", "hour_cos"]


def feature_names(time_of_day: bool = False) -> list[str]:
    return FEATURE_NAMES + (TIME_FEATURE_NAMES if time_of_day else [])

_TS_FORMAT = "%Y-%m-%d %H:%M:%S"


def _parse_ts(text) -> datetime | None:
    try:
        return datetime.strptime(text, _TS_FORMAT)
    except (TypeError, ValueError):
        return None


def _is_private(ip) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def build_windows(traffic_objects, window_seconds: int = 60) -> dict:
    """Group traffic into {(device_name, window_start_epoch): [TrafficObject, ...]}.

    Objects whose time_stamp isn't "YYYY-MM-DD HH:MM:SS" are skipped. That
    includes Snort alerts, whose timestamps have no year, so train on Zeek
    connection records.
    """
    buckets = defaultdict(list)
    for t in traffic_objects:
        when = _parse_ts(t.time_stamp)
        if when is None:
            continue
        start = int(when.timestamp()) // window_seconds * window_seconds
        buckets[(t.device_name, start)].append(t)
    return buckets


def window_features(
        window_start: int,
        items,
        time_of_day: bool = False
) -> list[float]:
    """One feature row (see feature_names) for one device in one time window."""
    n = len(items)

    protocols = [str(t.protocol).upper() for t in items]

    # Count incoming and outgoing connections
    outgoing = sum(t.out_bound is True for t in items)
    incoming = sum(t.in_bound is True for t in items)

    row = [
        n,
        len({t.destination_IP for t in items}),
        len({t.destination_port for t in items}),
        protocols.count("TCP") / n,
        protocols.count("UDP") / n,
        sum(_is_private(t.destination_IP) for t in items) / n,
        outgoing,
        incoming,
        outgoing / n,
        incoming / n,
    ]
    if time_of_day:
        when = datetime.fromtimestamp(window_start)
        angle = 2 * math.pi * (when.hour + when.minute / 60) / 24
        row += [math.sin(angle), math.cos(angle)]
    return row