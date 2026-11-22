"""Per-device Isolation Forest: one model per device, trained on that device's traffic.

Works the same way as MLReferenceModel3 (the per-device One-Class SVM), so the
two can be swapped:

    model = PerDeviceIsoForest()
    model.train(traffic_objects)            # benign traffic only
    scores = model.score(new_traffic)       # list of WindowScore

Traffic is grouped into time windows per device with build_windows(), and each
window becomes one feature row with window_features(), both from features.py.

Differences from MLReferenceModel3:
    - Isolation Forest instead of a One-Class SVM. Trees don't compare
      distances, so no StandardScaler is needed, and training is much faster.
    - A shared model, trained on every device's windows, scores devices that
      didn't have enough windows for their own baseline. MLReferenceModel3
      skips those devices. Turn it off with shared_fallback=False.
    - export_model() and load_model() save and load all the models in one file.
"""

from collections import defaultdict
from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest

from src.Directory import Directory
from src.machine_learning_algorithm.features import build_windows, window_features
from src.machine_learning_algorithm.MLReference3 import WindowScore


class PerDeviceIsoForest:
    """One Isolation Forest per device, plus a shared fallback model."""

    model_file_name = "per_device_iso_forest.joblib"

    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = 0.05,
        window_seconds: int = 60,
        min_windows: int = 20,
        time_of_day: bool = False,
        threshold: float = 0.0,
        shared_fallback: bool = True,
        random_state: int = 42,
    ):
        """Create an untrained model.

        Args:
            n_estimators: Number of trees in each forest.
            contamination: Share of each device's training windows treated as
                unusual. Sets where "normal" ends.
            window_seconds: Length of each time window. Must be the same when
                scoring.
            min_windows: Windows a device needs before it gets its own model.
            time_of_day: Add hour-of-day features (see features.py).
            threshold: Windows scoring above this are flagged. Scores above 0
                are on the anomaly side of the forest's cut-off.
            shared_fallback: Score devices without their own model with a
                model trained on all devices.
            random_state: Seed, so training gives the same result every time.
        """
        if not 0 < contamination <= 0.5:
            raise ValueError("contamination must be greater than 0 and at most 0.5")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0")
        if min_windows < 1:
            raise ValueError("min_windows must be at least 1")

        self.n_estimators = n_estimators
        self.contamination = contamination
        self.window_seconds = window_seconds
        self.min_windows = min_windows
        self.time_of_day = time_of_day
        self.threshold = threshold
        self.shared_fallback = shared_fallback
        self.random_state = random_state

        self.models: dict[str, IsolationForest] = {}
        self.shared_model: IsolationForest | None = None

    def _new_forest(self):
        return IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )

    def is_trained(self) -> bool:
        """Return True once at least one model has been trained or loaded."""
        return bool(self.models) or self.shared_model is not None

    def train(self, traffic_objects) -> dict[str, int]:
        """Fit a baseline per device, plus the shared fallback model.

        Args:
            traffic_objects: TrafficObjects of normal traffic. Objects without a
                device name or a valid time stamp are skipped.

        Returns:
            The devices that got their own model, with the number of windows
            each was trained on.

        Raises:
            ValueError: If there are no usable windows at all.
        """
        rows_by_device = defaultdict(list)
        windows = build_windows(traffic_objects, self.window_seconds)
        for (device, start), items in windows.items():
            if device:
                rows_by_device[device].append(
                    window_features(start, items, self.time_of_day)
                )

        all_rows = [row for rows in rows_by_device.values() for row in rows]
        if not all_rows:
            raise ValueError(
                "no training windows: traffic needs device names and time stamps"
            )

        self.models = {}
        trained = {}
        for device, rows in rows_by_device.items():
            if len(rows) >= self.min_windows:
                self.models[device] = self._new_forest().fit(rows)
                trained[device] = len(rows)

        self.shared_model = (
            self._new_forest().fit(all_rows) if self.shared_fallback else None
        )
        return trained

    def model_for(self, device):
        """Return the model that scores this device, or None if there isn't one."""
        return self.models.get(device, self.shared_model)

    def score(self, traffic_objects) -> list[WindowScore]:
        """Score each device's traffic windows.

        Also sets each TrafficObject's anomaly_score. Objects in windows with no
        model are set to None.

        Returns:
            One WindowScore per scored window, sorted by device and time. A
            bigger anomaly_score means more unusual.
        """
        for traffic in traffic_objects:
            traffic.anomaly_score = None

        results = []
        windows = build_windows(traffic_objects, self.window_seconds)
        for (device, start), items in windows.items():
            if not device:
                continue
            model = self.model_for(device)
            if model is None:
                continue
            row = window_features(start, items, self.time_of_day)
            # decision_function is negative for outliers; flip it so a bigger
            # number means more unusual, the same as MLReferenceModel3.
            anomaly = -float(model.decision_function([row])[0])
            for traffic in items:
                traffic.anomaly_score = anomaly
            results.append(
                WindowScore(device, start, anomaly, anomaly > self.threshold)
            )
        return sorted(results, key=lambda r: (r.device_name, r.window_start))

    def _file_path(self):
        return Path(Directory.EXPORT_MODEL.get_dir()) / self.model_file_name

    def export_model(self):
        """Save every model and the settings to the project's model folder.

        Returns:
            The path of the saved file.

        Raises:
            ValueError: If the model hasn't been trained yet.
        """
        if not self.is_trained():
            raise ValueError("train the model before exporting it")
        file_path = self._file_path()
        joblib.dump(
            {
                "settings": {
                    "window_seconds": self.window_seconds,
                    "time_of_day": self.time_of_day,
                    "threshold": self.threshold,
                    "min_windows": self.min_windows,
                },
                "models": self.models,
                "shared_model": self.shared_model,
            },
            file_path,
        )
        return file_path

    def load_model(self):
        """Load models saved by export_model().

        The saved window length and time-of-day setting replace this object's,
        since scoring has to match training. Only load files this app saved:
        joblib files can run code when loaded.

        Returns:
            This model, so calls can be chained.

        Raises:
            FileNotFoundError: If no model has been exported yet.
        """
        saved = joblib.load(self._file_path())
        for name, value in saved["settings"].items():
            setattr(self, name, value)
        self.models = saved["models"]
        self.shared_model = saved["shared_model"]
        return self
