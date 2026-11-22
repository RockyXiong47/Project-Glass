import ipaddress
from datetime import datetime
from pathlib import Path

from src.object_class.TrafficObject import SnortAlert, TrafficObject
from src.parser_exporter.log_directory_reader import LogSource


def _is_private(ip) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _as_int(value, default: int = -1) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def format_epoch(ts) -> str:
    """Zeek timestamps are epoch seconds; show them like 2026-11-01 08:30:00."""
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts).isoformat(sep=" ", timespec="seconds")
    return "" if ts is None else str(ts)


# ---- converters: one log record -> an object (or None to skip it) ----

def dhcp_record(record: dict, resolver) -> None:
    """dhcp.log feeds the device-name tables and produces no object of its own."""
    resolver.learn_dhcp(record)
    return None


def zeek_conn_record(record: dict, resolver) -> TrafficObject | None:
    """One Zeek conn.log record (JSON) -> TrafficObject."""
    src, dst = record.get("id.orig_h"), record.get("id.resp_h")
    if not src or not dst:
        return None   # not a connection record

    # MAC fields only appear when Zeek's mac-logging script is loaded
    resolver.learn(src, record.get("orig_l2_addr"))
    resolver.learn(dst, record.get("resp_l2_addr"))

    # Zeek only logs local_orig/local_resp when Site::local_nets is configured,
    # so fall back to "is it a private address?"
    local_orig = record.get("local_orig")
    local_resp = record.get("local_resp")
    if local_orig is None:
        local_orig = _is_private(src)
    if local_resp is None:
        local_resp = _is_private(dst)

    traffic = TrafficObject(
        device_name=None,
        source_IP=src,
        destination_IP=dst,
        protocol=str(record.get("proto") or "").upper(),
        time_stamp=format_epoch(record.get("ts")),
        source_port=_as_int(record.get("id.orig_p")),
        destination_port=_as_int(record.get("id.resp_p")),
    )
    traffic.attach_device_name(resolver, bool(local_orig), bool(local_resp))
    return traffic


def snort_alert_record(record: dict, resolver) -> SnortAlert | None:
    """One Snort 3 alert_json record -> SnortAlert.

    Field names follow Snort 3's alert_json plugin; check them against the
    fields enabled in your Snort config.
    """
    src, dst = record.get("src_addr"), record.get("dst_addr")
    if not src or not dst:
        return None

    resolver.learn(src, record.get("eth_src"))

    # Snort alerts usually arrive before Zeek logs the finished connection, so name
    # the device from whichever end is on the local network instead of matching traffic.
    local_ip = dst if (_is_private(dst) and not _is_private(src)) else src

    return SnortAlert(
        message=str(record.get("msg") or ""),
        source_IP=src,
        destination_IP=dst,
        source_port=_as_int(record.get("src_port")),
        destination_port=_as_int(record.get("dst_port")),
        protocol=str(record.get("proto") or "").upper(),
        time_stamp=str(record.get("timestamp") or ""),   # Snort's own format
        priority=_as_int(record.get("priority")),
        classification=str(record.get("class") or ""),
        sid=_as_int(record.get("sid")),
        device_name=resolver.resolve(local_ip),
    )


# ---- sources: which folder and files each converter reads ----

def zeek_sources(directory) -> list[LogSource]:
    directory = Path(directory)
    return [
        # dhcp.log first, so device names are known before conn.log lines are converted
        LogSource("zeek-dhcp", directory, "dhcp.log", dhcp_record),
        LogSource("zeek-conn", directory, "conn.log", zeek_conn_record),
    ]


def snort_sources(directory) -> list[LogSource]:
    return [LogSource("snort-alerts", Path(directory), "alert_json.txt", snort_alert_record)]
