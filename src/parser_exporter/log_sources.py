import ipaddress
from datetime import datetime
from pathlib import Path

from src.object_class.TrafficObject import SnortAlert, TrafficObject
from src.parser_exporter import snort_parser, zeek_parser
from src.parser_exporter.log_directory_reader import LogSource, decode_json
from src.parser_exporter.snort_to_alerts import record_to_alert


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


def decode_snort_fast(line: bytes) -> dict | None:
    """One Snort 2.9 alert_fast text line -> snort_parser's dict, or None if it isn't one.

    alert_fast leaves the year out of its timestamps, so this year is used.
    """
    try:
        return snort_parser.parse_fast(line.decode("utf-8", errors="replace").strip(),
                                       datetime.now().year)
    except ValueError:
        return None


def snort_fast_record(record: dict, resolver) -> SnortAlert | None:
    """One parsed Snort 2.9 alert_fast record -> SnortAlert, named like snort_alert_record."""
    src, dst = record.get("src_ip"), record.get("dst_ip")
    if not src or not dst:
        return None
    alert = record_to_alert(record)
    local_ip = dst if (_is_private(dst) and not _is_private(src)) else src
    alert.device_name = resolver.resolve(local_ip) if resolver else ""
    return alert


class ZeekLineDecoder:
    """Decodes Zeek log lines in either format Zeek writes.

    JSON lines (LogAscii::use_json=T) are decoded as they are. Tab-separated lines (Zeek's
    default) need the file's "#fields" and "#types" header, so start_file() reads that header
    before any lines of the file are decoded, even when reading resumes mid-file. Each line
    becomes a dict keyed by Zeek's own field names ("id.orig_h", "ts", ...), the same as JSON.
    """

    HEADER_BYTES = 64 * 1024   # Zeek headers are a few hundred bytes

    def __init__(self):
        self._headers: dict[Path, dict] = {}
        self._path: Path | None = None

    @staticmethod
    def _new_header() -> dict:
        return {"separator": "\t", "set_separator": ",", "empty_field": "(empty)",
                "unset_field": "-", "fields": None, "types": None, "path": None}

    def start_file(self, path: Path) -> None:
        """Read the header at the top of the file (it changes when Zeek rotates the log)."""
        self._path = path
        header = self._new_header()
        try:
            with open(path, "rb") as f:
                top = f.read(self.HEADER_BYTES)
        except OSError:
            top = b""
        for raw in top.splitlines():
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not text.startswith("#"):
                break
            zeek_parser.read_header_line(text, header)
        self._headers[path] = header

    def __call__(self, line: bytes) -> dict | None:
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        if not text.strip():
            return None
        if text.lstrip().startswith("{"):
            return decode_json(line)

        header = self._headers.setdefault(self._path, self._new_header())
        if text.startswith("#"):
            zeek_parser.read_header_line(text, header)
            return None
        fields = header["fields"]
        if not fields:
            return None   # no header seen: not a tab-separated Zeek log
        values = text.split(header["separator"])
        if len(values) != len(fields):
            return None
        types = header["types"] or ["string"] * len(values)
        record = {}
        for name, value, zeek_type in zip(fields, values, types):
            converted = zeek_parser.convert_value(value, zeek_type, header)
            if zeek_type == "time" and isinstance(converted, str):
                # epoch seconds, as in Zeek's JSON logs
                try:
                    converted = float(converted)
                except ValueError:
                    pass
            record[name] = converted
        return record


# ---- sources: which folder and files each converter reads ----

def zeek_sources(directory) -> list[LogSource]:
    directory = Path(directory)
    return [
        # dhcp.log first, so device names are known before conn.log lines are converted
        # Zeek writes tab-separated logs by default, or JSON with LogAscii::use_json=T
        LogSource(
            name="zeek-dhcp",
            directory=directory,
            file_pattern="dhcp.log",
            convert=dhcp_record,
            decode=ZeekLineDecoder()),
        LogSource(
            name="zeek-conn",
            directory=directory,
            file_pattern="conn.log",
            convert=zeek_conn_record,
            decode=ZeekLineDecoder()),
    ]


def snort_sources(directory) -> list[LogSource]:
    directory = Path(directory)
    return [
        # Snort 3: alert_json plugin, one JSON object per line
        LogSource("snort-alerts", directory, "alert_json.txt", snort_alert_record),
        # Snort 2.9 (what we run): alert_fast text. -A fast writes "alert"; our configs
        # use "output alert_fast: alert.log" or alert_fast.txt.
        LogSource("snort-fast", directory, "alert", snort_fast_record, decode_snort_fast),
        LogSource("snort-fast", directory, "alert.log", snort_fast_record, decode_snort_fast),
        LogSource("snort-fast", directory, "alert_fast*.txt", snort_fast_record, decode_snort_fast),
    ]
