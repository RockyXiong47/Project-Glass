"""Score live traffic with a trained per-device model.

The ViewModel's log readers bring in new TrafficObjects every poll. AnomalyScorer
takes each batch, works out which (device, time window) groups it touches, and
scores those windows with the trained model, using every connection it has seen
in them, so a window split across two polls is still scored whole. Each
TrafficObject's anomaly_score is set in place, which is what the UI shows.

Train and save a model first (see train_per_device.py):

    py -m src.machine_learning_algorithm.train_per_device monday\\conn.log

then the app loads it at startup:

    scorer = AnomalyScorer.load()      # no saved model: scorer.is_ready is False
    flagged = scorer.score(new_traffic)

Works with either per-device model: MLReferenceModel3 (one-class SVM) or
PerDeviceIsoForest. Both score windows the same way and return WindowScore.
"""

from datetime import datetime, timedelta
from pathlib import Path
from threading import Lock

import joblib

from src.Directory import Directory
from src.machine_learning_algorithm.features import build_windows
from src.machine_learning_algorithm.MLReference3 import MLReferenceModel3
from src.object_class.TrafficObject import TrafficObject

MODEL_FILE_NAME = "per_device_model.joblib"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def model_path() -> Path:
    """Where the trained per-device model is saved."""
    return Path(Directory.EXPORT_MODEL.get_dir()) / MODEL_FILE_NAME


def save_model(model) -> Path:
    """Save a trained per-device model where AnomalyScorer.load() finds it.

    Returns:
        The path of the saved file.
    """
    path = model_path()
    joblib.dump(model, path)
    return path


def _parse(time_stamp):
    try:
        return datetime.strptime(time_stamp, TIME_FORMAT)
    except (TypeError, ValueError):
        return None


class AnomalyScorer:
    """Scores batches of live traffic, window by window, with a trained per-device model."""

    def __init__(self, model=None, buffer_minutes: int = 10):
        """
        Args:
            model: A trained MLReferenceModel3 or PerDeviceIsoForest, or None.
            buffer_minutes: How much recent traffic to keep, so windows that span
                two polls are scored with all their connections.
        """
        self.model: MLReferenceModel3 = model
        self.buffer_minutes = buffer_minutes
        self._buffer = []  # recent TrafficObjects, oldest first
        self._lock = Lock()

    @classmethod
    def load(cls, buffer_minutes: int = 10) -> "AnomalyScorer":
        """Load the saved model. If none was saved yet, the scorer does nothing.

        Only load files this app saved: joblib files can run code when loaded.
        """
        path = model_path()
        model = joblib.load(path) if path.exists() else None
        return cls(model, buffer_minutes)

    def save(self):
        self.model.export()

    def load_from_file(self, file_path: Path):
        self.model = MLReferenceModel3.load_svm_model()

    @property
    def is_ready(self) -> bool:
        """True once a trained model is loaded."""
        return self.model is not None

    def _trim(self) -> None:
        """Drop buffered traffic older than buffer_minutes before the newest connection."""
        times = [_parse(t.time_stamp) for t in self._buffer]
        known = [t for t in times if t is not None]
        if not known:
            self._buffer = []
            return
        cutoff = max(known) - timedelta(minutes=self.buffer_minutes)
        self._buffer = [
            traffic
            for traffic, when in zip(self._buffer, times)
            if when is not None and when >= cutoff
        ]

    def score(self, new_traffic) -> list:
        """Score the windows this batch touches and set each connection's anomaly_score.

        Args:
            new_traffic: TrafficObjects that just arrived.

        Returns:
            WindowScore results for the touched windows (empty if no model is
            loaded). WindowScore.is_anomaly marks flagged windows.
        """
        if not self.is_ready or not new_traffic:
            return []

        window_seconds = self.model.window_seconds
        with self._lock:
            self._buffer.extend(new_traffic)
            self._trim()
            touched = set(build_windows(new_traffic, window_seconds))
            to_score = [
                traffic
                for key, items in build_windows(self._buffer, window_seconds).items()
                if key in touched
                for traffic in items
            ]
            # The model sets anomaly_score on every object it's given (None for
            # devices it has no baseline for).
            return self.model.score(to_score)

    def train_scorer_model(self, traffic_objects: list[TrafficObject]) -> None:
        with self._lock:
            if isinstance(self.model, MLReferenceModel3):
                self.model.train(traffic_objects)
            else:
                print("There is no currently attached Model")
