from collections import defaultdict
from dataclasses import dataclass

from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from src.machine_learning_algorithm.features import build_windows, window_features

@dataclass(frozen=True)
class WindowScore:
    device_name: str
    window_start: int           # epoch seconds
    anomaly_score: float   # bigger = more unusual; flagged when above the model's threshold
    is_anomaly: bool

class MLReferenceModel3:
    """ One scaler + One-Class SVM per device, trained on that device's normal traffic"""
    def __init__(
            self,
            nu: float = 0.05,
            gamma="scale",
            window_seconds: int = 60,
            min_windows: int = 20,
            time_of_day: bool = False,
            threshold: float = 0.5,
    ):
        if not 0 < nu <=1:
            raise ValueError("nu must be between 0 and 1")


        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0")

        if min_windows < 1:
            raise ValueError("min_windows must be at least 1")


        self.nu = nu
        self.gamma = gamma
        self.window_seconds = window_seconds        # must be the same when scoring
        self.min_windows = min_windows              # need this many windows before a device gets a baseline
        self.time_of_day = time_of_day              # add hour-of-day features
        # Flag windows scoring above this. A small margin keeps windows sitting right on the
        # SVM boundary from being flagged by numerical noise; tune it on held-out normal traffic.
        self.threshold = threshold
        self.models: dict[str, Pipeline] = {}


    def train(self, traffic_objects) -> dict[str, int]:
        """
        Fit a baseline per device.

        :param traffic_objects:
        :return:
            Dictionary containing device names and
            the number of windows used for training
        """

        rows_by_device = defaultdict(list)

        windows = build_windows(traffic_objects, self.window_seconds)

        for (device, start), items in windows.items():

            if not device:
                continue

            features = window_features(start, items, self.time_of_day)

            rows_by_device[device].append(window_features(start, items, self.time_of_day))

        self.models = {}

        trained = {}

        for device, rows in rows_by_device.items():
            if len(rows) < self.min_windows:
                continue

            model = make_pipeline(
                StandardScaler(),
                OneClassSVM (
                    nu=self.nu,
                    gamma=self.gamma
                )
            )


            model.fit(rows)

            self.models[device] = model
            trained[device] = len(rows)

        return trained

    def score(self, traffic_objects) -> list[WindowScore]:
        """
        Score each device's traffic windows.

        Also updates each TrafficObject's anomaly_score
        :param traffic_objects:
        :return:
        """

        results = []

        # Mark Objects as unscored before processing.
        for traffic in traffic_objects:
            traffic.anomaly_score = None

        windows = build_windows(
            traffic_objects,
            self.window_seconds
        )

        for (device, start), items in windows.items():

            model = self.models.get(device)

            if model is None:
                continue    # no baseline for this device

            # sklearn's decision_function is negative for outliers; flip it so
            # a bigger number means more unusual
            anomaly = -float(
                model.decision_function(
                    [window_features(start, items, self.time_of_day)]
                )[0]
            )
            for t in items:
                t.anomaly_score = anomaly
            results.append(WindowScore(device, start, anomaly, anomaly > self.threshold))
        return sorted(results, key=lambda r: (r.device_name, r.window_start))
