from collections import defaultdict
from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from src.Directory import Directory
from src.machine_learning_algorithm.features import build_windows, window_features
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser


@dataclass(frozen=True)
class WindowScore:
    device_name: str
    window_start: int           # epoch seconds
    anomaly_score: float   # bigger = more unusual; flagged when above the model's threshold
    is_anomaly: bool

class FrozenOneClassSVM:
    """Inference-only scaler + RBF One-Class SVM that saves to / loads from plain JSON."""

    def __init__(self, mean, scale, support_vectors, dual_coef, intercept, gamma):
        self.mean = np.asarray(mean, dtype=np.float64)
        self.scale = np.asarray(scale, dtype=np.float64)
        self.support_vectors = np.asarray(support_vectors, dtype=np.float64)
        self.dual_coef = np.asarray(dual_coef, dtype=np.float64)   # shape (n_sv,)
        self.intercept = float(intercept)
        self.gamma = float(gamma)

    @classmethod
    def from_pipeline(cls, pipeline):
        scaler = pipeline.named_steps["standardscaler"]
        svm = pipeline.named_steps["oneclasssvm"]
        if svm.kernel != "rbf":
            raise ValueError("only the rbf kernel is supported")
        return cls(
            mean=scaler.mean_,
            scale=scaler.scale_,
            support_vectors=svm.support_vectors_,
            dual_coef=svm.dual_coef_[0],
            intercept=svm.intercept_[0],
            gamma=svm._gamma,      # the value computed from gamma="scale" at fit time
        )

    def decision_function(self, X):
        X = (np.atleast_2d(np.asarray(X, dtype=np.float64)) - self.mean) / self.scale
        # squared distance from each row to every support vector
        d2 = ((X[:, None, :] - self.support_vectors[None, :, :]) ** 2).sum(axis=2)
        return np.exp(-self.gamma * d2) @ self.dual_coef + self.intercept

    def to_dict(self):
        return {
            "mean": self.mean.tolist(),
            "scale": self.scale.tolist(),
            "support_vectors": self.support_vectors.tolist(),
            "dual_coef": self.dual_coef.tolist(),
            "intercept": self.intercept,
            "gamma": self.gamma,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(**data)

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
            models=None,
    ):
        if models is None:
            models = {}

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
        self.models: dict[str, Pipeline | FrozenOneClassSVM] = models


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

    # -----------------------------------------------
    # Saving and Exporting Models
    # -----------------------------------------------
    def model_to_dict(self) -> dict:
        serialized_models = {}

        for device_name, model in self.models.items():

            # Convert sklearn Pipeline into an inference-only model
            if isinstance(model, Pipeline):
                frozen_model = FrozenOneClassSVM.from_pipeline(model)

            elif isinstance(model, FrozenOneClassSVM):
                frozen_model = model

            else:
                raise TypeError(
                    f"Unsupported model type for {device_name}: "
                    f"{type(model).__name__}"
                )

            serialized_models[device_name] = frozen_model.to_dict()

        return serialized_models

    def to_dict(self) -> dict[str, Any]:
        return {
            "nu": self.nu,
            "gamma": self.gamma,
            "window_seconds": self.window_seconds,
            "min_windows": self.min_windows,
            "time_of_day": self.time_of_day,
            "threshold": self.threshold,
            "models": self.model_to_dict(), # call the models to dict to convert it
        }

    @classmethod
    def _from_dict(cls, data):

        if not isinstance(data, dict):
            raise ValueError("Invalid SVM model data")

        trained_models = {}

        for device, item in data.get("models", {}).items():
            trained_models[device] = FrozenOneClassSVM.from_dict(item)

        return cls(
            nu=data["nu"],
            gamma=data["gamma"],
            window_seconds=data["window_seconds"],
            min_windows=data["min_windows"],
            time_of_day=data["time_of_day"],
            threshold=data["threshold"],
            models=trained_models,
        )

    def export(self):
        file_path = Directory.EXPORT_MODEL.get_dir() / "svmmodel.json"

        JsonExporter.export(
            data=self.to_dict(),
            filename=file_path,
        )

        return file_path

    @classmethod
    def load_svm_model(cls) -> "MLReferenceModel3":

        file_path = Directory.EXPORT_MODEL.get_dir() / "svmmodel.json"

        data = JsonParser.parse(file_path)

        if data is None:
            raise FileNotFoundError(
                f"Could not load SVM model: {file_path}"
            )

        if not isinstance(data, dict):
            raise ValueError("Invalid SVM model JSON structure")

        return cls._from_dict(data)