from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from src.Directory import Directory
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser


@dataclass
class Config:
    # Input: where to read logs from - user-supplied varies per machine

    def __init__(
            self,
            zeek_log_dir: Path = Path("/opt/zeek/logs/current"),
            snort_log_dir: Path = Path("/var/snort/logs/current"),
            zeek_poll_interval_seconds: int = 60,
            snort_poll_interval_seconds: int = 60,
            auto_block: bool = False,
    ):
        self.zeek_log_dir: Path = zeek_log_dir
        self.snort_log_dir: Path = snort_log_dir
        self.zeek_poll_interval_seconds: int = zeek_poll_interval_seconds
        self.snort_poll_interval_seconds: int = snort_poll_interval_seconds

        self.auto_block: bool = auto_block


    def to_dict(self) -> dict:
        # Same keys as from_dict() reads. Paths are saved as text, since JSON has no Path type.
        return {
            "zeek_log_dir": str(self.zeek_log_dir),
            "snort_log_dir": str(self.snort_log_dir),
            "zeek_poll_interval_seconds": self.zeek_poll_interval_seconds,
            "snort_poll_interval_seconds": self.snort_poll_interval_seconds,
            "auto_block": self.auto_block,
        }

    @classmethod
    def from_dict(cls, data: dict | None) -> Config:
        data = data or {}
        return cls(
            zeek_log_dir=Path(data.get("zeek_log_dir") or Path("/opt/zeek/logs/current")),
            snort_log_dir=Path(data.get("snort_log_dir") or Path("/var/snort/logs/current")),
            zeek_poll_interval_seconds=data.get("zeek_poll_interval_seconds", 60),
            snort_poll_interval_seconds=data.get("snort_poll_interval_seconds", 60),
            auto_block=data.get("auto_block", False),
        )

    def load(self):
        config_path = Directory.EXPORT_CONFIG.get_dir() / "config.json"
        if not config_path.exists():
            return  # first run: keep the defaults

        loaded = self.from_dict(JsonParser.parse(config_path))
        # from_dict() builds a new Config; copy its values onto this one.
        self.__dict__.update(loaded.__dict__)

    def export(self) -> None:
        config_path = Directory.EXPORT_CONFIG.get_dir() / "config.json"
        JsonExporter.export(self.to_dict(), config_path)


    def set_zeek_log_dir(self, zeek_log_dir: Path) -> None:
        self.zeek_log_dir = zeek_log_dir

    def set_snort_log_dir(self, snort_log_dir: Path) -> None:
        self.snort_log_dir = snort_log_dir

    def set_zeek_poll_interval_seconds(self, zeek_poll_interval_seconds: int) -> None:
        self.zeek_poll_interval_seconds = zeek_poll_interval_seconds

    def set_snort_poll_interval_seconds(self, snort_poll_interval_seconds: int) -> None:
        self.snort_poll_interval_seconds = snort_poll_interval_seconds

    def set_auto_block(self, auto_block: bool) -> None:
        self.auto_block = auto_block