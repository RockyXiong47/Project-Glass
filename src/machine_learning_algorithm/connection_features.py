"""Turn parsed Zeek connection records into numbers the ML models can learn from.

The models train on Zeek's conn.log, which has one line per network connection.
zeek_parser.py converts each line into a record like this:

    {"src_ip": "192.168.10.5", "dst_port": 443, "protocol": "tcp",
     "details": {"duration": 0.42, "orig_bytes": 742, "resp_bytes": 4821,
                 "orig_pkts": 9, "resp_pkts": 11, "conn_state": "SF", ...}}

extract_features() turns a list of those records into a 2-D NumPy array, one row
per connection and one column per entry in FEATURE_NAMES.
"""

import math

import numpy as np

# How much data and how many packets went each way, and how long it lasted.
NUMERIC_FIELDS = (
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "missed_bytes",
)

# Transport protocols get one 0/1 column each.
PROTOCOLS = ("tcp", "udp", "icmp")

# Zeek connection states that matter most for spotting attacks:
#   SF   - normal connection, opened and closed cleanly
#   S0   - SYN sent, no reply (typical of port scans)
#   REJ  - connection refused
#   RSTO / RSTR - reset by the sender / receiver
#   OTH  - no handshake seen (mid-stream traffic)
CONN_STATES = ("SF", "S0", "REJ", "RSTO", "RSTR", "OTH")

# Destination ports from 0 to 1023 are reserved for well-known services.
WELL_KNOWN_PORT_LIMIT = 1024

FEATURE_NAMES = (
    [f"log_{name}" for name in NUMERIC_FIELDS]
    + ["well_known_port"]
    + [f"proto_{name}" for name in PROTOCOLS]
    + [f"state_{name}" for name in CONN_STATES]
)


def _number(value):
    """Return value as a non-negative float, or 0.0 if it's missing or invalid.

    Zeek leaves fields such as duration unset ("-", which the parser turns into
    None) when a connection never completes, so missing values count as zero.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(number) or number < 0:
        return 0.0
    return number


def record_features(record):
    """Turn one parsed Zeek record into a list of numbers.

    Args:
        record: A dictionary from zeek_parser, with "dst_port", "protocol" and
            "details" keys.

    Returns:
        A list of floats, in the same order as FEATURE_NAMES.
    """
    details = record.get("details") or {}

    # Byte and packet counts range from 0 to millions. log1p squeezes that range
    # so one huge download doesn't drown out every other feature.
    row = [math.log1p(_number(details.get(name))) for name in NUMERIC_FIELDS]

    port = record.get("dst_port")
    row.append(
        1.0 if isinstance(port, int) and 0 <= port < WELL_KNOWN_PORT_LIMIT else 0.0
    )

    protocol = (record.get("protocol") or "").lower()
    row.extend(1.0 if protocol == name else 0.0 for name in PROTOCOLS)

    state = details.get("conn_state")
    row.extend(1.0 if state == name else 0.0 for name in CONN_STATES)
    return row


def is_connection(record):
    """Return True if the record came from conn.log.

    Other Zeek logs, such as dns.log, have no byte or packet counts, so they
    can't be compared with connections.
    """
    details = record.get("details") or {}
    return details.get("log", "conn") == "conn"


def extract_features(records):
    """Turn parsed Zeek connection records into a feature matrix.

    Args:
        records: A list of dictionaries from zeek_parser. Records that aren't
            from conn.log are skipped.

    Returns:
        A NumPy array with one row per connection and len(FEATURE_NAMES) columns.
    """
    rows = [record_features(record) for record in records if is_connection(record)]
    return np.array(rows, dtype=float).reshape(len(rows), len(FEATURE_NAMES))
