import logging
import os
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from src.config.Config import Config
from src.Directory import Directory
from src.machine_learning_algorithm.anomaly_scorer import AnomalyScorer
from src.machine_learning_algorithm.MLReference3 import MLReferenceModel3
from src.object_class.TrafficObject import SnortAlert, TrafficObject
from src.object_class.TrafficRepository import TrafficRepository
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser
from src.parser_exporter.log_directory_reader import LogDirectoryReader
from src.parser_exporter.log_sources import snort_sources, zeek_sources

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class FolderDiff:
    added: list [str]
    removed: list [str]
    modified: list [str]

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.modified)

class ViewModel:

    def __init__(
            self,
            config: Config | None = None,
            traffic_repo: TrafficRepository | None = None,
            anomaly_scorer: AnomalyScorer | None = None,
    ):
        self._traffic_repo = traffic_repo or TrafficRepository()
        self._config = config or Config()

        # Scores new traffic with the trained per-device model (see train_per_device.py).
        # With no saved model it does nothing, and anomaly scores stay at their default.
        self._scorer = anomaly_scorer.load() if anomaly_scorer is not None else AnomalyScorer(
            model=MLReferenceModel3(), # keep this part in mind maybe we may want to make it so that we can config this part
        )
        self._anomalies: deque = deque(maxlen=1000) # newest flagged windows
        self.train_interval_check: float = 1000
        self.traffic_addition = 0

        # Directories
        self.zeek_directory: Path = Path(self._config.zeek_log_dir)
        self.snort_directory: Path = Path(self._config.snort_log_dir)

        # Polling intervals
        self.zeek_poll_interval: int = self._config.zeek_poll_interval_seconds
        self.snort_poll_interval: int = self._config.snort_poll_interval_seconds

        # Directory snapshots
        self._zeek_snapshot: dict[str, tuple[int, int]] = {}
        self._snort_snapshot: dict[str, tuple[int, int]] = {}

        # Current file lists
        self.zeek_files: list[str] = []
        self.snort_files: list[str] = []

        # Listeners
        self._listeners = []          # folder changes: (source, diff, files)
        self._data_listeners = []     # new log data: (new_traffic, new_alerts)

        # Thread management
        self._stop_event = threading.Event()
        self._threads = []

        # Live log readers, one per source. They share the repository's resolver, so
        # names learned from dhcp.log are available to both.
        resolver = self._traffic_repo.device_resolver
        self._readers = {
            "zeek": LogDirectoryReader(zeek_sources(self.zeek_directory), resolver),
            "snort": LogDirectoryReader(snort_sources(self.snort_directory), resolver),
        }
        self._restore_reader_state()

        # Initial directory scans
        self._zeek_snapshot = self._scan(self.zeek_directory)
        self._snort_snapshot = self._scan(self.snort_directory)

        self.zeek_files = sorted(self._zeek_snapshot.keys())
        self.snort_files = sorted(self._snort_snapshot.keys())

        # source of the column headers where {attr_name: (Header, Width)}
        self.column_config: dict[str, tuple[str, int]] = {
            "time_stamp": ("Timestamp", 120),
            "device_name": ("Device", 120),
            "source_IP": ("Source IP", 120),
            "destination_IP": ("Destination IP", 120),
            "protocol": ("Protocol", 80),
            "anomaly_score": ("Anomaly Score", 70),
        }

    """---- Data for the View ----"""
    def get_recent_traffic(self, limit: int = 500) -> list[TrafficObject]:
        """Newest traffic, oldest first."""
        return self._traffic_repo.get_recent_traffic(limit)

    def get_alerts(self) -> list[SnortAlert]:
        return self._traffic_repo.get_alerts()

    @property
    def model_loaded(self) -> bool:
        """True if a trained model is scoring traffic."""
        return self._scorer.is_ready

    def get_anomalies(self) -> list:
        """Flagged windows, oldest first: WindowScore(device_name, window_start,
        anomaly_score, is_anomaly). window_start is in seconds since 1970."""
        return list(self._anomalies)

    def row_values(self, traffic: TrafficObject) -> tuple[str, ...]:
        """Display strings for one table row, in column_config order."""
        values = []
        for attr in self.column_config:
            value = getattr(traffic, attr, "")
            if isinstance(value, float):
                value = f"{value:.2f}"
            values.append("" if value is None else str(value))
        return tuple(values)

    """---- Threading Core ----"""
    def subscribe(
            self,
            callback: Callable[[str, FolderDiff, list[str]], None]
    ) -> None:
        """
        Register a View callback to receive (diff, current_file_list
        """
        self._listeners.append(callback)

    def subscribe_data_changed(
            self,
            callback,
    ):
        """
        Register a callback to receive (new_traffic, new_alerts) whenever new log lines arrive.

        It runs on a polling thread, so don't touch widgets in it: hand the data to the
        UI thread (for example by putting it on a queue that the View drains with after()).
        """

        self._data_listeners.append(callback)

        def unsubscribe():
            if callback in self._data_listeners:
                self._data_listeners.remove(callback)

        return unsubscribe

    def _scan(self, directory: Path) -> dict[str, tuple[int, int]]:
        if not directory.exists():
            return {}

        if not directory.is_dir():
            raise NotADirectoryError(directory)

        current = {}

        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        stat = entry.stat(follow_symlinks=False)

                        current[entry.name] = (
                            stat.st_mtime_ns,
                            stat.st_size
                        )

                except (FileNotFoundError, PermissionError):
                    continue

        return current

    def poll_once(self, source: str) -> FolderDiff:
        """
        Checks the folder for changed files, and reads any new log lines into the repository
        :param source:
        :return: FolderDiff diff when anything changed in the directory/folder
        """
        if source == "zeek":
            directory = self.zeek_directory
            old_snapshot = self._zeek_snapshot

        elif source == "snort":
            directory = self.snort_directory
            old_snapshot = self._snort_snapshot

        else:
            raise ValueError("Source must be 'zeek' or 'snort'")

        new_snapshot = self._scan(directory)

        old_keys = set(old_snapshot.keys())
        new_keys = set(new_snapshot.keys())

        added = sorted(new_keys - old_keys)
        removed = sorted(old_keys - new_keys)

        modified = sorted(
            name
            for name in old_keys & new_keys
            if old_snapshot[name] != new_snapshot[name]
        )

        diff = FolderDiff(
            added=added,
            removed=removed,
            modified=modified,
        )

        # Update snapshot
        if source == "zeek":
            self._zeek_snapshot = new_snapshot
            self.zeek_files = sorted(new_keys)

        else:
            self._snort_snapshot = new_snapshot
            self.snort_files = sorted(new_keys)

        # Read new log lines. This doesn't depend on the diff: the reader keeps its own
        # position in each file, which also covers files that already existed at startup.
        new_traffic, new_alerts = self._ingest(source)
        if new_traffic or new_alerts:
            self._notify_data(new_traffic, new_alerts)

        # Notify listeners
        if diff.has_changes:

            current_files = (
                self.zeek_files if source == "zeek" else self.snort_files
            )

            for listener in self._listeners:
                try:
                    listener(source, diff, current_files.copy())

                except Exception:  # one bad listener must not stop polling
                    logger.exception("Folder listener failed")

        return diff

    def _ingest(self, source: str) -> tuple[list[TrafficObject], list[SnortAlert]]:
        """Read the new lines for one source and store them in the repository."""
        items = self._readers[source].read_new()
        traffic = []
        for item in items:
            if isinstance(item, TrafficObject):
                traffic =[item]
                self.traffic_addition += 1 # this is to count the additional items

        alerts = [item for item in items if isinstance(item, SnortAlert)]

        # Score before storing and notifying, so the View gets traffic with its scores.
        if traffic:
            try:
                flagged = [w for w in self._scorer.score(traffic) if w.is_anomaly]
                self._anomalies.extend(flagged)
            except Exception:  # a scoring problem must not stop logs from being read
                logger.exception("Scoring new traffic failed")
                print("Scoring new traffic failed")

        if traffic:
            self._traffic_repo.add_many(traffic)
        if alerts:
            self._traffic_repo.add_alerts(alerts)

        return traffic, alerts

    def _notify_data(self, traffic: list[TrafficObject], alerts: list[SnortAlert]) -> None:
        for listener in list(self._data_listeners):
            try:
                listener(traffic, alerts)
            except Exception:  # one bad listener must not stop polling
                logger.exception("Data listener failed")


    # Background thread runner
    def _run_loop(
            self,
            source: str,
            interval: float
    ) -> None:
        """
        starts the loop for listeners
        :param source:
        :param interval:
        :return:
        """
        while not self._stop_event.is_set():
            try:
                self.poll_once(source)
            except Exception:  # keep polling even if one pass fails (e.g. folder briefly unavailable)
                logger.exception("Polling %s failed; will retry", source)
            self._stop_event.wait(interval)

    def train_model_button(self):
        traffic_list = self._traffic_repo.get_all_traffic()
        self._scorer.train_scorer_model(traffic_list)

    def score_all_button(self):
        traffic_list = self._traffic_repo.get_all_traffic()
        self._scorer.model.score(traffic_list)

    def train_model(
            self,
            interval: float,
    ):
        while not self._stop_event.is_set():
            try:
                if self.traffic_addition >= 500:
                    traffic_list = self._traffic_repo.get_all_traffic()
                    self._scorer.train_scorer_model(traffic_list)
                    self.traffic_addition = 0 # reset so it can train after 500 traffic
            except Exception:
                logger.exception("Traffic model training failed")

            self._stop_event.wait(interval)


    # Start background polling
    def start_background_polling(self) -> None:
        """
        makes a thread check for every interval
        :return:
        """
        if any(thread.is_alive() for thread in self._threads):
            return

        self._stop_event.clear()

        zeek_thread = threading.Thread(
            target=self._run_loop,
            args=("zeek", self.zeek_poll_interval),
            daemon=True,
            name="zeek-polling-thread"
        )

        snort_thread = threading.Thread(
            target=self._run_loop,
            args=("snort", self.snort_poll_interval),
            daemon=True,
            name="snort-polling-thread"
        )

        ml_model_thread = threading.Thread(
            target=self.train_model,
            args=(self.train_interval_check, ),
            daemon=True,
            name="train-model-thread"
        )

        self._threads = [zeek_thread, snort_thread, ml_model_thread]

        for thread in self._threads:
            thread.start()

    def stop_background_polling(self) -> None:

        self._stop_event.set()

        for thread in self._threads:
            if thread.is_alive():
                thread.join(timeout=2.0)

    """---- Saving and restoring ----"""
    def _reader_state_path(self) -> Path:
        return Directory.EXPORT_LOG.get_dir() / "reader_state.json"

    def _restore_reader_state(self) -> None:
        """Pick up reading where the last session stopped, so a restart doesn't re-add
        traffic that was already saved, or skip lines written while the app was closed."""
        path = self._reader_state_path()
        if not path.exists():
            return   # first run: the existing log files are read from the start

        state = JsonParser.parse(path)
        if not isinstance(state, dict):
            return

        for source, reader in self._readers.items():
            reader.restore_state(state.get(source))

    def shutdown(self) -> None:
        """Stop polling, then save traffic, alerts, device names and the read positions."""
        self.stop_background_polling()
        self._traffic_repo.export()   # traffic first, then positions: a crash in between
                                      # re-reads a few lines instead of losing them


        self._scorer.save()

        JsonExporter.export(
            {source: reader.state for source, reader in self._readers.items()},
            self._reader_state_path(),
        )
