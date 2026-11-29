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
        self.models: dict[str, Pipeline] = models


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
        """

        :return: a list of all the models that have been trained
        """
        serialized_models = {}

        for device_name, model in self.models.values():
            scaler = model.named_steps["standardscaler"]
            svm = model.named_steps['oneclasssvm']

            serialized_models[device_name] = {
                model: {
                    "scaler": {
                        "mean": scaler.mean_.tolist(),
                        "scale": scaler.scale_.tolist(),
                        "var": scaler.var_.tolist(),
                        "n_features_in": int(scaler.n_features_in_),
                        "with_mean": scaler.with_mean,
                        "with_std": scaler.with_std,
                    },
                    "svm": {
                        # Hyperparameters
                        "kernel": svm.kernel,
                        "degree": int(svm.degree),
                        "gamma": svm.gamm if isinstance(svm.gamm, str) else float(svm.gamma),
                        "coef0": float(svm.coef0),
                        "nu": float(svm.nu),
                        # Fitted attributes required for inference
                        "support_vectors": svm.support_vectors_.tolist(),
                        "dual_coef": svm.dual_coef_.tolist(),
                        "intercept": svm.intercept_.tolist(),
                        "support": svm.support_.tolist(),
                        "n_support": svm.n_support_.tolist(),
                        "gamma_computed": float(svm._gamma),
                        "offset": float(svm.offset_),
                        "n_features_in": int(svm.n_features_in_),
                        "probA": svm.probA_.tolist(),
                        "probB": svm.probB_.tolist(),
                        "shape_fit": list(svm.shape_fit_),

                    }
                }
            }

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
    def _from_dict(cls, data: dict[str, Any]) -> "MLReferenceModel3":
        trained_models = {}

        for device_name, item in data.get("models", {}).items():
            # 1. Reconstruct StandardScaler
            s_data = item["scaler"]
            scaler = StandardScaler(
                with_mean=s_data["with_mean"],
                with_std=s_data["with_std"],
            )
            scaler.mean_ = np.array(s_data["mean"], dtype=np.float64)
            scaler.scale_ = np.array(s_data["scale"], dtype=np.float64)
            scaler.var_ = np.array(s_data["var"], dtype=np.float64)
            scaler.n_features_in_ = s_data["n_features_in"]

            # 2. Reconstruct OneClassSVM
            m_data = item["svm"]
            svm = OneClassSVM(
                kernel=m_data["kernel"],
                degree=m_data["degree"],
                gamma=m_data["gamma"],
                coef0=m_data["coef0"],
                nu=m_data["nu"],
            )
            svm.support_vectors_ = np.array(m_data["support_vectors"], dtype=np.float64)
            svm.dual_coef_ = np.array(m_data["dual_coef"], dtype=np.float64)
            svm.intercept_ = np.array(m_data["intercept"], dtype=np.float64)
            svm.support_ = np.array(m_data["support"], dtype=np.int32)
            svm.n_support_ = np.array(m_data["n_support"], dtype=np.int32)
            svm._gamma = m_data["gamma_computed"]
            svm.offset_ = m_data["offset"]
            svm.n_features_in_ = m_data["n_features_in"]
            svm.probA_ = np.array(m_data["probA"], dtype=np.float64)
            svm.probB_ = np.array(m_data["probB"], dtype=np.float64)
            svm.shape_fit_ = tuple(m_data["shape_fit"])
            svm._sparse = False

            # 3. Combine scaler and svm into the pipeline
            trained_models[device_name] = make_pipeline(scaler, svm)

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


    @staticmethod
    def load_svm_model() -> MLReferenceModel3:
        file_path = Directory.EXPORT_MODEL.get_dir() / "svmmodel.json"

        data = JsonParser.parse(file_path)
        models = MLReferenceModel3._from_dict(data)
        return models