import json
from dataclasses import dataclass, field
from pathlib import Path

from _pytest.config import Config


@dataclass
class Config:
    # Input: where to read logs from - user-supplied varies per machine
    zeek_log_dir: Path
    snort_log_dir: Path
    zeek_open_dir: Path
    snort_open_dir: Path

    #User-configured settings
    poll_interval_seconds: int = 5
    confidence_threshold: float = 0.7
    auto_block: bool = True
    log_level: str = 'INFO'
    monitored_devices: list[str] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: str | Path) -> Config:
        with open(path, 'r') as f:
            data = json.load(f)
        data["zeek_log_dir"] = Path(data["zeek_log_dir"])
        data["snort_log_dir"] = Path(data["snort_log_dir"])
        data["poll_interval_seconds"] = data["poll_interval_seconds"]
        data["confidence_threshold"] = data["confidence_threshold"]
        data["auto_block"] = data["auto_block"]
        data["log_level"] = data["log_level"]
        data["monitored_devices"] = data["monitored_devices"]
        return cls(**data)


    def set_zeek_log_dir(self, zeek_log_dir: Path) -> None:
        self.zeek_log_dir = zeek_log_dir

    def set_snort_log_dir(self, snort_log_dir: Path) -> None:
        self.snort_log_dir = snort_log_dir

    def to_dict(self) -> dict:
        return {
            "zeek_log_dir": self.zeek_log_dir,
            "snort_log_dir": self.snort_log_dir,
            "poll_interval_seconds": self.poll_interval_seconds,
            "confidence_threshold": self.confidence_threshold,
            "auto_block": self.auto_block,
            "log_level": self.log_level,
            "monitored_devices": self.monitored_devices,
        }