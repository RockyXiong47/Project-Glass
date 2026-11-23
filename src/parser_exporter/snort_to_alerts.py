"""Turn parsed Snort alerts into SnortAlert objects for the UI.

snort_parser.py produces dictionaries. The UI shows SnortAlert objects. This
module connects the two:

    alerts, bad_lines = alerts_from_log("logs/alert_fast.txt")

or, for records already parsed:

    records, _ = snort_parser.parse_lines(handle, 2026)
    alerts = records_to_alerts(records)

Field mapping:

    details["msg"]                -> message
    src_ip, dst_ip                -> source_IP, destination_IP
    src_port, dst_port            -> source_port, destination_port (-1 if none, as in ICMP)
    protocol                      -> protocol (upper case, such as "TCP")
    timestamp                     -> time_stamp (seconds since 1970)
    details["priority"]           -> priority (-1 if missing)
    details["class"]              -> classification ("" if missing)
    details["rule"] "1:1000002:1" -> sid 1000002 (or details["sid"] from alert_json)
"""

from datetime import datetime

from src.object_class.TrafficObject import SnortAlert
from src.parser_exporter import snort_parser

MISSING = -1  # SnortAlert's value for a number the alert didn't include


def _int(value, default=MISSING):
    """Return value as an int, or default if it's missing or invalid."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_sid(details):
    """Get the Snort rule ID (sid) from an alert's details.

    alert_fast gives "gid:sid:rev", such as "1:1000002:1", under "rule".
    alert_json can also give "sid" as its own field.

    Returns:
        The sid as an int, or -1 if the alert has none.
    """
    if "sid" in details:
        return _int(details["sid"])
    parts = str(details.get("rule", "")).split(":")
    return _int(parts[1]) if len(parts) == 3 else MISSING


def to_epoch(iso_timestamp):
    """Turn "2026-11-02T12:08:52.162130" into whole seconds since 1970.

    Snort logs the sensor's local time with no time zone, so the timestamp is
    read as this computer's local time.

    Returns:
        The time as an int, or -1 if the timestamp is missing or invalid.
    """
    try:
        return int(datetime.fromisoformat(iso_timestamp).timestamp())
    except (TypeError, ValueError, OSError):
        return MISSING


def record_to_alert(record):
    """Turn one parsed Snort alert into a SnortAlert."""
    details = record.get("details") or {}
    protocol = record.get("protocol")
    return SnortAlert(
        message=details.get("msg") or "",
        source_IP=record.get("src_ip"),
        destination_IP=record.get("dst_ip"),
        source_port=_int(record.get("src_port")),
        destination_port=_int(record.get("dst_port")),
        protocol=protocol.upper() if isinstance(protocol, str) else "",
        time_stamp=to_epoch(record.get("timestamp")),
        priority=_int(details.get("priority")),
        classification=details.get("class") or "",
        sid=parse_sid(details),
    )


def records_to_alerts(records):
    """Turn parsed Snort alerts (from snort_parser) into SnortAlert objects."""
    return [record_to_alert(record) for record in records]


def alerts_from_log(path, default_year=None):
    """Read a Snort alert log (alert_fast or alert_json) into SnortAlert objects.

    Args:
        path: The log file.
        default_year: Year for timestamps without one (alert_fast leaves it
            out). Defaults to this year.

    Returns:
        A tuple of (alerts, bad_lines). bad_lines is a list of
        (line_number, error_message) tuples for lines that couldn't be read.

    Raises:
        OSError: If the file can't be opened.
    """
    year = default_year or datetime.now().year
    with open(path, encoding="utf-8", errors="replace") as handle:
        records, bad_lines = snort_parser.parse_lines(handle, year)
    return records_to_alerts(records), bad_lines
