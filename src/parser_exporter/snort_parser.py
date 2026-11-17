"""Convert a Snort alert log (alert_fast or alert_json) to a JSON file.

Snort 2.9 can't write JSON directly, so this script reads its text alerts and
saves them in a format the rest of the app can load with json.load().

Usage:
    python3 snort_parser.py alert_fast.txt -o snort.json
"""

import argparse
import ipaddress
import json
import re
import sys
from datetime import datetime

# Pattern for one alert_fast line. Named groups, like (?P<ts>...), save each field.
FAST_LINE = re.compile(
    # Timestamp with an optional year and fractions of a second: 11/02-18:06:19.865936
    r"^(?P<ts>\d{2}/\d{2}(?:/\d{2,4})?-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    # Optional action word, such as: allow
    r"(?:(?P<action>\w+)\s+)?"
    # Rule ID and message between the [**] markers: [**] [1:1000002:1] Test alert [**]
    r"\[\*\*\]\s+\[(?P<rule>\d+:\d+:\d+)\]\s+\"?(?P<msg>.*?)\"?\s+\[\*\*\]"
    # Optional alert category: [Classification: Attempted Recon]
    r"(?:\s+\[Classification:\s*(?P<classification>[^\]]*)\])?"
    # Optional priority number: [Priority: 2]
    r"(?:\s+\[Priority:\s*(?P<priority>\d+)\])?"
    # Optional application ID: [AppID: http]
    r"(?:\s+\[AppID:\s*(?P<appid>[^\]]*)\])?"
    # Protocol, source and destination: {TCP} 127.0.0.1:58702 -> 127.0.0.1:8080
    r"\s+\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s*$"
)

# alert_json fields that get their own place in the output, not under "details".
COMMON_JSON_FIELDS = {
    "timestamp",
    "proto",
    "src_addr",
    "src_port",
    "src_ap",
    "dst_addr",
    "dst_port",
    "dst_ap",
}


def to_int(value):
    """Convert a value to an int.

    Args:
        value: The value to convert, such as "8080".

    Returns:
        The integer, or None if the value is missing or invalid.
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def split_endpoint(endpoint):
    """Split a network address into its IP and port.

    Args:
        endpoint: An address such as "10.0.0.1:80", "[2001:db8::1]:80" or "10.0.0.1".

    Returns:
        A tuple of (ip, port). The port is None if the address doesn't include one,
        and both are None if the address is empty.
    """
    if not endpoint:
        return None, None

    # IPv6 addresses with a port put the address in brackets.
    if endpoint.startswith("["):
        host, _, port = endpoint[1:].partition("]")
        return host, to_int(port.lstrip(":"))

    try:
        # A valid address on its own has no port, as in ICMP alerts.
        ipaddress.ip_address(endpoint)
        return endpoint, None
    except ValueError:
        # Otherwise, treat the text after the last colon as the port.
        host, _, port = endpoint.rpartition(":")
        return (host, to_int(port)) if to_int(port) is not None else (endpoint, None)


def parse_timestamp(raw, default_year):
    """Convert a Snort timestamp to ISO 8601 format.

    Snort usually leaves out the year and logs local time by default, so the
    result has no time zone.

    Args:
        raw: The Snort timestamp, such as "11/02-18:06:19.865936".
        default_year: The year to use if the timestamp doesn't include one.

    Returns:
        The timestamp as a string, such as "2026-11-02T18:06:19.865936".

    Raises:
        ValueError: If the date or time isn't valid.
    """
    date_part, _, time_part = raw.partition("-")
    pieces = date_part.split("/")

    # The date is either month/day or month/day/year.
    if len(pieces) == 3:
        year = int(pieces[2]) + 2000 if len(pieces[2]) == 2 else int(pieces[2])
    else:
        year = default_year

    # Fractions of a second are optional.
    time_format = "%H:%M:%S.%f" if "." in time_part else "%H:%M:%S"
    moment = datetime.strptime(time_part, time_format)
    return datetime(
        year,
        int(pieces[0]),
        int(pieces[1]),
        moment.hour,
        moment.minute,
        moment.second,
        moment.microsecond,
    ).isoformat()


def parse_fast(line, default_year):
    """Convert one alert_fast line to a dictionary.

    Args:
        line: The log line.
        default_year: The year for timestamps that don't include one.

    Returns:
        A dictionary with the alert's fields.

    Raises:
        ValueError: If the line doesn't match the alert_fast format.
    """
    match = FAST_LINE.match(line)
    if match is None:
        raise ValueError("does not match the alert_fast format")

    src_ip, src_port = split_endpoint(match["src"])
    dst_ip, dst_port = split_endpoint(match["dst"])

    # Every alert has a rule and message. Only add the optional fields it includes.
    details = {"rule": match["rule"], "msg": match["msg"]}
    if match["action"]:
        details["action"] = match["action"]
    if match["classification"]:
        details["class"] = match["classification"].strip()
    if match["priority"]:
        details["priority"] = int(match["priority"])
    if match["appid"]:
        details["appid"] = match["appid"].strip()

    return {
        "timestamp": parse_timestamp(match["ts"], default_year),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": match["proto"].lower(),
        "details": details,
    }


def parse_json_line(line, default_year):
    """Convert one alert_json line to the same dictionary format as parse_fast.

    Args:
        line: The log line, containing one JSON object.
        default_year: The year for timestamps that don't include one.

    Returns:
        A dictionary with the alert's fields.

    Raises:
        ValueError: If the line isn't valid JSON or has an invalid timestamp.
        TypeError: If the JSON isn't an object.
    """
    entry = json.loads(line)
    if not isinstance(entry, dict):
        raise TypeError("JSON line is not an object")

    # Snort can store the IP and port separately or together, as in "src_ap".
    src_ip, src_port = entry.get("src_addr"), to_int(entry.get("src_port"))
    dst_ip, dst_port = entry.get("dst_addr"), to_int(entry.get("dst_port"))
    if src_ip is None:
        src_ip, src_port = split_endpoint(entry.get("src_ap"))
    if dst_ip is None:
        dst_ip, dst_port = split_endpoint(entry.get("dst_ap"))

    timestamp, protocol = entry.get("timestamp"), entry.get("proto")
    has_timestamp = isinstance(timestamp, str)
    return {
        "timestamp": parse_timestamp(timestamp, default_year)
        if has_timestamp
        else None,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol.lower() if isinstance(protocol, str) else None,
        "details": {k: v for k, v in entry.items() if k not in COMMON_JSON_FIELDS},
    }


def parse_lines(lines, default_year):
    """Parse log lines, skipping any that are invalid.

    Args:
        lines: The log lines, such as an open file.
        default_year: The year for timestamps that don't include one.

    Returns:
        A tuple of (records, bad_lines). records is a list of alert dictionaries.
        bad_lines is a list of (line_number, error_message) tuples.
    """
    records, bad_lines = [], []
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue

        # Each line is checked separately, so a log can contain both formats.
        parse = parse_json_line if line.startswith("{") else parse_fast
        try:
            records.append(parse(line, default_year))
        except (ValueError, TypeError) as error:
            # One bad line shouldn't stop the rest of the log from being parsed.
            bad_lines.append((number, str(error)))
    return records, bad_lines


def main():
    """Run the command-line tool.

    Returns:
        The exit code: 0 for success, or 1 if the log couldn't be converted.
    """
    parser = argparse.ArgumentParser(description="Convert a Snort alert log to JSON.")
    parser.add_argument("log", help="the Snort log file")
    parser.add_argument("-o", "--output", required=True, help="JSON file to write")
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help="year for timestamps without one (default: this year)",
    )
    args = parser.parse_args()

    try:
        with open(args.log, encoding="utf-8", errors="replace") as handle:
            records, bad_lines = parse_lines(handle, args.year)

        # If every line failed, the file probably isn't a supported Snort log.
        if bad_lines and not records:
            print(
                f"error: no lines could be parsed; line {bad_lines[0][0]}: {bad_lines[0][1]}",
                file=sys.stderr,
            )
            return 1

        with open(args.output, "w", encoding="utf-8") as out:
            json.dump(records, out, indent=2)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(
        f"Wrote {len(records)} records to {args.output}; bad lines skipped: {len(bad_lines)}"
    )
    if bad_lines:
        print(f"First bad line {bad_lines[0][0]}: {bad_lines[0][1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
