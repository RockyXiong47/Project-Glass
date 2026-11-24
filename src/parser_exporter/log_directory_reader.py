import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# (record, resolver) -> an object to keep, or None to skip the record
Converter = Callable[[dict, Any], Any]

DEFAULT_CHUNK_BYTES = 8 * 1024 * 1024


def decode_json(line: bytes) -> dict | None:
    """One JSON Lines record (Zeek JSON logs, Snort 3 alert_json) -> dict, or None."""
    try:
        record = json.loads(line.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    return record if isinstance(record, dict) else None


@dataclass(frozen=True)
class LogSource:
    """A folder of logs, which files in it to read, and how to turn each record into an object.

    decode turns one raw line into a dict (or None to skip it). The default reads JSON
    lines; text formats such as Snort 2.9's alert_fast pass their own.
    """

    name: str
    directory: Path
    file_pattern: str
    convert: Converter
    decode: Callable[[bytes], dict | None] = decode_json


class LogDirectoryReader:
    """Scans each source's folder and returns what was added to its log files since last time.

    Each file is read from a remembered byte position, so a poll only sees new lines.
    The position can be saved (state) and restored, so a restart neither re-reads
    old lines nor skips new ones.

    Sources are processed in order, so list dhcp.log before conn.log and device
    names are known by the time the connections are converted.
    """

    def __init__(self, sources: Iterable[LogSource], resolver=None,
                 from_start: bool = True, chunk_bytes: int = DEFAULT_CHUNK_BYTES):
        self.sources = list(sources)
        self.resolver = resolver
        self.from_start = from_start      # False = ignore lines already in the files at startup
        self.chunk_bytes = chunk_bytes    # most bytes read from one file per poll
        self._state: dict[Path, tuple[int, int]] = {}   # path -> (inode, byte offset)

    # ---- saving and restoring read positions ----
    @property
    def state(self) -> dict[str, list[int]]:
        return {str(path): [inode, offset] for path, (inode, offset) in list(self._state.items())}

    def restore_state(self, state: dict | None) -> None:
        for path, value in (state or {}).items():
            try:
                inode, offset = value
                self._state[Path(path)] = (int(inode), int(offset))
            except (TypeError, ValueError):
                continue

    # ---- reading ----
    def read_new(self) -> list:
        results = []
        for source in self.sources:
            if not source.directory.is_dir():
                continue
            for path in sorted(source.directory.glob(source.file_pattern)):
                # Decoders for formats with a header (Zeek's tab-separated logs) read it first,
                # so lines can be decoded even when reading resumes mid-file.
                start_file = getattr(source.decode, "start_file", None)
                if start_file is not None:
                    start_file(path)
                for line in self._read_new_lines(path):
                    record = source.decode(line)
                    if record is None:
                        continue
                    try:
                        item = source.convert(record, self.resolver)
                    except Exception:
                        logger.warning("Skipping a %s record that failed to convert",
                                       source.name, exc_info=True)
                        continue
                    if item is not None:
                        results.append(item)
        return results

    def _read_new_lines(self, path: Path) -> list[bytes]:
        try:
            st = path.stat()
        except OSError:
            return []

        if path in self._state:
            inode, offset = self._state[path]
            if st.st_ino != inode or st.st_size < offset:
                offset = 0   # file was rotated or truncated: start over
        else:
            offset = 0 if self.from_start else st.st_size

        if st.st_size <= offset:
            self._state[path] = (st.st_ino, offset)
            return []

        try:
            with open(path, "rb") as f:
                f.seek(offset)
                data = f.read(self.chunk_bytes)
        except OSError:
            return []

        # Only consume complete lines. A half-written last line stays unread and is
        # picked up whole on the next poll instead of being lost.
        end = data.rfind(b"\n")
        if end == -1:
            if len(data) >= self.chunk_bytes:
                # one line longer than a whole chunk: skip it rather than stall forever
                self._state[path] = (st.st_ino, offset + len(data))
            else:
                self._state[path] = (st.st_ino, offset)
            return []

        self._state[path] = (st.st_ino, offset + end + 1)
        return data[:end].splitlines()
