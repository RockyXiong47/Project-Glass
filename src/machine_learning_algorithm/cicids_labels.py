"""Label CICIDS2017 connections as attack or benign, from the published schedule.

The dataset's web page lists when each attack ran and which machines were the
attacker and victim. A Zeek connection counts as part of an attack when it
happened during that attack's time window and links the attacker to a victim,
in either direction.

The capture was taken inside the victim network, behind the firewall's NAT, so
attacks from outside usually show 172.16.0.1 (the firewall's inside address)
as the source, not the attacker's real address. Both are checked.

Times on the web page are local time in New Brunswick, Canada: Atlantic
Daylight Time in July, which is UTC-3. Zeek timestamps are UTC, so the windows
are converted with UTC_OFFSET_HOURS.
"""

from datetime import datetime, timedelta

UTC_OFFSET_HOURS = -3

BENIGN = "BENIGN"

FIREWALL_INSIDE = "172.16.0.1"
KALI = "205.174.165.73"
DDOS_ATTACKERS = {"205.174.165.69", "205.174.165.70", "205.174.165.71"}
WEB_SERVER = {"192.168.10.50", "205.174.165.68"}
UBUNTU12 = {"192.168.10.51", "205.174.165.66"}
VISTA = "192.168.10.8"
MAC = "192.168.10.25"
BOTNET_VICTIMS = {
    "192.168.10.15",
    "192.168.10.9",
    "192.168.10.14",
    "192.168.10.5",
    VISTA,
}
INTERNAL_PREFIX = "192.168.10."

# (name, day in July 2017, start, end, attacker addresses, victim addresses)
# victims=None means any machine on the internal network.
SCHEDULE = [
    ("FTP-Patator", 4, "09:20", "10:20", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("SSH-Patator", 4, "14:00", "15:00", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("DoS slowloris", 5, "09:47", "10:10", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("DoS Slowhttptest", 5, "10:14", "10:35", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("DoS Hulk", 5, "10:43", "11:00", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("DoS GoldenEye", 5, "11:10", "11:23", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("Heartbleed", 5, "15:12", "15:32", {KALI, FIREWALL_INSIDE}, UBUNTU12),
    (
        "Web Attack Brute Force",
        6,
        "09:20",
        "10:00",
        {KALI, FIREWALL_INSIDE},
        WEB_SERVER,
    ),
    ("Web Attack XSS", 6, "10:15", "10:35", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    (
        "Web Attack SQL Injection",
        6,
        "10:40",
        "10:42",
        {KALI, FIREWALL_INSIDE},
        WEB_SERVER,
    ),
    ("Infiltration", 6, "14:19", "14:21", {KALI, FIREWALL_INSIDE}, {VISTA}),
    ("Infiltration", 6, "14:33", "14:35", {KALI, FIREWALL_INSIDE}, {VISTA}),
    ("Infiltration", 6, "14:53", "15:00", {KALI, FIREWALL_INSIDE}, {MAC}),
    ("Infiltration", 6, "15:04", "15:45", {KALI, FIREWALL_INSIDE}, {VISTA}),
    ("Infiltration PortScan", 6, "15:04", "15:45", {VISTA}, None),
    ("Bot", 7, "10:02", "11:02", {KALI, FIREWALL_INSIDE}, BOTNET_VICTIMS),
    ("PortScan", 7, "13:55", "15:29", {KALI, FIREWALL_INSIDE}, WEB_SERVER),
    ("DDoS", 7, "15:56", "16:16", DDOS_ATTACKERS | {FIREWALL_INSIDE}, WEB_SERVER),
]


def _utc_window(day, start, end, utc_offset_hours):
    """Turn a local start and end time into a UTC window.

    The end time includes its whole minute: "10:20" runs until 10:20:59.
    """
    shift = timedelta(hours=-utc_offset_hours)

    def at(clock):
        hour, minute = map(int, clock.split(":"))
        return datetime(2017, 7, day, hour, minute) + shift

    return at(start), at(end) + timedelta(minutes=1)


def build_schedule(utc_offset_hours=UTC_OFFSET_HOURS):
    """Return the attack schedule with UTC windows.

    Returns:
        A list of (name, start, end, attackers, victims) tuples.
    """
    return [
        (name, *_utc_window(day, start, end, utc_offset_hours), attackers, victims)
        for name, day, start, end, attackers, victims in SCHEDULE
    ]


def _is_victim(address, victims):
    if victims is None:
        return address.startswith(INTERNAL_PREFIX)
    return address in victims


def label_record(record, schedule):
    """Return the attack a parsed Zeek record belongs to, or BENIGN.

    Args:
        record: A dictionary from zeek_parser, parsed with use_utc=True.
        schedule: The list from build_schedule().

    Returns:
        The attack name, such as "PortScan", or "BENIGN".
    """
    timestamp = record.get("timestamp")
    src, dst = record.get("src_ip"), record.get("dst_ip")
    if not timestamp or not src or not dst:
        return BENIGN

    moment = datetime.fromisoformat(timestamp)
    for name, start, end, attackers, victims in schedule:
        if not start <= moment < end:
            continue
        forward = src in attackers and dst != src and _is_victim(dst, victims)
        backward = dst in attackers and src != dst and _is_victim(src, victims)
        if forward or backward:
            return name
    return BENIGN


def label_records(records, utc_offset_hours=UTC_OFFSET_HOURS):
    """Label every record. Returns a list of attack names and "BENIGN"."""
    schedule = build_schedule(utc_offset_hours)
    return [label_record(record, schedule) for record in records]
