"""Convert a Zeek log (TSV or JSON) to a JSON file.

Zeek writes tab-separated logs by default (conn.log, dns.log, http.log, ...),
or one JSON object per line when JSON output is turned on. This script reads
either kind and saves the entries in the same format as snort_parser.py, so the
rest of the app can load both with json.load().

Usage:
    python3 zeek_parser.py conn.log -o zeek.json
"""

import argparse
import json
import sys
from datetime import UTC, datetime

# Zeek fields that get their own place in the output, not under "details".
COMMON_FIELDS = {"ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"}

# Zeek types whose values are converted to numbers or booleans.
INT_TYPES = {"count", "int", "port"}
FLOAT_TYPES = {"double", "interval"}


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


def parse_timestamp(raw, use_utc):
    """Convert a Zeek timestamp to ISO 8601 format.

    Zeek logs time as seconds since 1970 (UTC), such as "1793642928.162130".
    JSON logs can also use an ISO 8601 string if Zeek is set up that way.

    Args:
        raw: The Zeek timestamp, as a number or a string.
        use_utc: If True, keep UTC. If False, use local time with no time zone,
            the same as Snort's timestamps.

    Returns:
        The timestamp as a string, such as "2026-11-02T12:08:52.162130".

    Raises:
        ValueError: If the timestamp isn't valid.
    """
    try:
        seconds = float(raw)
    except (TypeError, ValueError):
        # An ISO 8601 string, such as "2026-11-02T18:08:52.162130Z".
        moment = datetime.fromisoformat(str(raw))
        if moment.tzinfo is None:
            return moment.isoformat()
    else:
        moment = datetime.fromtimestamp(seconds, tz=UTC)

    if use_utc:
        return moment.astimezone(UTC).replace(tzinfo=None).isoformat()
    return moment.astimezone().replace(tzinfo=None).isoformat()


def convert_value(raw, zeek_type, header):
    """Convert one TSV field from text to the matching Python value.

    Args:
        raw: The field text.
        zeek_type: The field's type from the #types line, such as "count".
        header: The log's header settings (unset, empty and set separators).

    Returns:
        The converted value. Unset fields become None and empty sets become [].
    """
    if raw == header["unset_field"]:
        return None

    # Sets and vectors hold several values, as in "set[string]" or "vector[addr]".
    if zeek_type.startswith(("set[", "vector[")):
        if raw == header["empty_field"]:
            return []
        inner_type = zeek_type[zeek_type.index("[") + 1 : -1]
        return [
            convert_value(item, inner_type, header)
            for item in raw.split(header["set_separator"])
        ]

    if zeek_type in INT_TYPES:
        return to_int(raw)
    if zeek_type in FLOAT_TYPES:
        try:
            return float(raw)
        except ValueError:
            return raw
    if zeek_type == "bool":
        return raw == "T"
    return raw


def flatten(entry, prefix=""):
    """Turn nested JSON objects into dotted keys, as Zeek's TSV logs use.

    Some Zeek setups write {"id": {"orig_h": ...}} instead of {"id.orig_h": ...}.

    Args:
        entry: The JSON object.
        prefix: The key prefix for nested objects.

    Returns:
        A new dictionary with only dotted keys.
    """
    flat = {}
    for key, value in entry.items():
        if isinstance(value, dict):
            flat.update(flatten(value, f"{prefix}{key}."))
        else:
            flat[f"{prefix}{key}"] = value
    return flat


def build_record(fields, log_path, use_utc):
    """Put one Zeek entry into the same format as snort_parser.py.

    Args:
        fields: The entry as a dictionary with dotted keys, such as "id.orig_h".
        log_path: The log type, such as "conn", or None if it isn't known.
        use_utc: If True, keep timestamps in UTC instead of local time.

    Returns:
        A dictionary with the entry's fields.

    Raises:
        ValueError: If the timestamp isn't valid.
    """
    timestamp, protocol = fields.get("ts"), fields.get("proto")

    details = {k: v for k, v in fields.items() if k not in COMMON_FIELDS}
    if log_path:
        details["log"] = log_path

    return {
        "timestamp": parse_timestamp(timestamp, use_utc)
        if timestamp is not None
        else None,
        "src_ip": fields.get("id.orig_h"),
        "src_port": to_int(fields.get("id.orig_p")),
        "dst_ip": fields.get("id.resp_h"),
        "dst_port": to_int(fields.get("id.resp_p")),
        "protocol": protocol.lower() if isinstance(protocol, str) else None,
        "details": details,
    }


def read_header_line(line, header):
    """Save one "#" header setting from a TSV log.

    Args:
        line: The header line, such as "#fields\tts\tuid\t...".
        header: The settings found so far. This dictionary is updated.
    """
    if line.startswith("#separator"):
        # The separator is written as an escape code, such as "\x09" for a tab.
        header["separator"] = line.split(" ", 1)[1].encode().decode("unicode_escape")
        return

    name, _, rest = line[1:].partition(header["separator"])
    values = rest.split(header["separator"])
    if name == "fields":
        header["fields"] = values
    elif name == "types":
        header["types"] = values
    elif name == "path":
        header["path"] = values[0]
    elif name in ("set_separator", "empty_field", "unset_field"):
        header[name] = values[0]


def parse_lines(lines, use_utc=False):
    """Parse Zeek log lines, skipping any that are invalid.

    Args:
        lines: The log lines, such as an open file.
        use_utc: If True, keep timestamps in UTC instead of local time.

    Returns:
        A tuple of (records, bad_lines). records is a list of entry dictionaries.
        bad_lines is a list of (line_number, error_message) tuples.
    """
    header = {
        "separator": "\t",
        "set_separator": ",",
        "empty_field": "(empty)",
        "unset_field": "-",
        "fields": None,
        "types": None,
        "path": None,
    }
    records, bad_lines = [], []

    for number, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue

        # TSV header lines start with "#", such as #fields and #types.
        if line.startswith("#"):
            read_header_line(line, header)
            continue

        try:
            if line.lstrip().startswith("{"):
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    raise TypeError("JSON line is not an object")
                fields = flatten(entry)
                log_path = fields.pop("_path", None) or header["path"]
            else:
                if header["fields"] is None:
                    raise ValueError("data line before the #fields header")
                values = line.split(header["separator"])
                if len(values) != len(header["fields"]):
                    raise ValueError(
                        f"expected {len(header['fields'])} fields, found {len(values)}"
                    )
                types = header["types"] or ["string"] * len(values)
                fields = {
                    name: convert_value(value, zeek_type, header)
                    for name, value, zeek_type in zip(header["fields"], values, types)
                }
                log_path = header["path"]

            records.append(build_record(fields, log_path, use_utc))
        except (ValueError, TypeError) as error:
            # One bad line shouldn't stop the rest of the log from being parsed.
            bad_lines.append((number, str(error)))
    return records, bad_lines


def main():
    """Run the command-line tool.

    Returns:
        The exit code: 0 for success, or 1 if the log couldn't be converted.
    """
    parser = argparse.ArgumentParser(description="Convert a Zeek log to JSON.")
    parser.add_argument("log", help="the Zeek log file, such as conn.log")
    parser.add_argument("-o", "--output", required=True, help="JSON file to write")
    parser.add_argument(
        "--utc",
        action="store_true",
        help="keep timestamps in UTC (default: local time, like Snort)",
    )
    args = parser.parse_args()

    try:
        with open(args.log, encoding="utf-8", errors="replace") as handle:
            records, bad_lines = parse_lines(handle, args.utc)

        # If every line failed, the file probably isn't a Zeek log.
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
