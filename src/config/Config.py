from dataclasses import dataclass
from pathlib import Path

from src.Directory import Directory
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser


@dataclass
class Config:
    # Input directories
    zeek_log_dir: Path = Path("/opt/zeek/logs/current")
    snort_log_dir: Path = Path("/var/snort/logs/current")

    # Polling intervals
    zeek_poll_interval_seconds: int = 60
    snort_poll_interval_seconds: int = 60

    # Security settings
    auto_block: bool = False

    def to_dict(self) -> dict:
        return {
            "zeek_log_dir": str(self.zeek_log_dir),
            "snort_log_dir": str(self.snort_log_dir),
            "zeek_poll_interval_seconds": self.zeek_poll_interval_seconds,
            "snort_poll_interval_seconds": self.snort_poll_interval_seconds,
            "auto_block": self.auto_block,
        }

    @classmethod
    def from_dict(cls, data: dict | None) -> "Config":
        data = data or {}

        return cls(
            zeek_log_dir=Path(
                data.get("zeek_log_dir") or "/opt/zeek/logs/current"
            ),
            snort_log_dir=Path(
                data.get("snort_log_dir") or "/var/snort/logs/current"
            ),
            zeek_poll_interval_seconds=int(
                data.get("zeek_poll_interval_seconds", 60)
            ),
            snort_poll_interval_seconds=int(
                data.get("snort_poll_interval_seconds", 60)
            ),
            auto_block=bool(data.get("auto_block", False)),
        )

    def load(self) -> None:
        config_path = Directory.EXPORT_CONFIG.get_dir() / "config.json"

        if not config_path.exists():
            return

        config_dict = JsonParser.parse(config_path)
        loaded_config = self.from_dict(config_dict)

        self.zeek_log_dir = loaded_config.zeek_log_dir
        self.snort_log_dir = loaded_config.snort_log_dir
        self.zeek_poll_interval_seconds = loaded_config.zeek_poll_interval_seconds
        self.snort_poll_interval_seconds = loaded_config.snort_poll_interval_seconds
        self.auto_block = loaded_config.auto_block

    def export(self) -> None:
        config_path = Directory.EXPORT_CONFIG.get_dir() / "config.json"
        JsonExporter.export(self.to_dict(), config_path)

    # Setters

    def set_zeek_log_dir(self, zeek_log_dir: Path) -> None:
        self.zeek_log_dir = Path(zeek_log_dir)

    def set_snort_log_dir(self, snort_log_dir: Path) -> None:
        self.snort_log_dir = Path(snort_log_dir)

    def set_zeek_poll_interval_seconds(self, seconds: int) -> None:
        if seconds <= 0:
            raise ValueError("Zeek polling interval must be positive")
        self.zeek_poll_interval_seconds = seconds

    def set_snort_poll_interval_seconds(self, seconds: int) -> None:
        if seconds <= 0:
            raise ValueError("Snort polling interval must be positive")
        self.snort_poll_interval_seconds = seconds

    def set_auto_block(self, auto_block: bool) -> None:
        self.auto_block = bool(auto_block)