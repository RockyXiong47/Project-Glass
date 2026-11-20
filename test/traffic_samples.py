"""Made-up Zeek connection records for the ML tests.

They have the same shape zeek_parser produces for conn.log lines, so the tests
run the real feature extraction on them.
"""

import numpy as np


def make_connection(
    dst_port=443,
    protocol="tcp",
    duration=0.5,
    orig_bytes=700,
    resp_bytes=5000,
    orig_pkts=9,
    resp_pkts=11,
    conn_state="SF",
):
    """Build one parsed conn.log record."""
    return {
        "timestamp": "2017-07-03T09:00:00",
        "src_ip": "192.168.10.5",
        "src_port": 50000,
        "dst_ip": "192.168.10.50",
        "dst_port": dst_port,
        "protocol": protocol,
        "details": {
            "duration": duration,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
            "orig_pkts": orig_pkts,
            "resp_pkts": resp_pkts,
            "missed_bytes": 0,
            "conn_state": conn_state,
            "log": "conn",
        },
    }


def normal_traffic(count, seed=0):
    """Ordinary web and DNS traffic that opens and closes cleanly."""
    rng = np.random.default_rng(seed)
    records = []
    for _ in range(count):
        if rng.random() < 0.8:
            records.append(
                make_connection(
                    dst_port=int(rng.choice([80, 443])),
                    duration=float(rng.uniform(0.1, 3.0)),
                    orig_bytes=int(rng.integers(300, 2000)),
                    resp_bytes=int(rng.integers(2000, 50000)),
                    orig_pkts=int(rng.integers(5, 20)),
                    resp_pkts=int(rng.integers(5, 40)),
                )
            )
        else:
            records.append(
                make_connection(
                    dst_port=53,
                    protocol="udp",
                    duration=float(rng.uniform(0.001, 0.05)),
                    orig_bytes=int(rng.integers(30, 80)),
                    resp_bytes=int(rng.integers(60, 300)),
                    orig_pkts=1,
                    resp_pkts=1,
                )
            )
    return records


def port_scan(count, seed=1):
    """SYN scan: one packet to a random high port, no reply, no data."""
    rng = np.random.default_rng(seed)
    return [
        make_connection(
            dst_port=int(rng.integers(1024, 65535)),
            duration=None,
            orig_bytes=0,
            resp_bytes=0,
            orig_pkts=1,
            resp_pkts=0,
            conn_state="S0",
        )
        for _ in range(count)
    ]
