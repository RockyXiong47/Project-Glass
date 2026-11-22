"""Tests for the per-device models: PerDeviceIsoForest and MLReferenceModel3.

Task sheet row 28: "test for ML Model".

Both models learn each device's normal traffic, then have to flag a minute in
which that device is hit by a port scan.
"""

from datetime import timedelta

import pytest
from traffic_samples import MONDAY_9AM, device_traffic, scanned_minute

from src.Directory import Directory
from src.machine_learning_algorithm.MLReference3 import MLReferenceModel3, WindowScore
from src.machine_learning_algorithm.per_device_iso_forest import PerDeviceIsoForest

MODELS = [PerDeviceIsoForest, MLReferenceModel3]
TEST_START = MONDAY_9AM + timedelta(hours=2)


@pytest.fixture(scope="module")
def train_traffic():
    """Two hours of normal traffic for a laptop and a server, plus a quiet printer."""
    return (
        device_traffic("laptop", 120, seed=0)
        + device_traffic("server", 120, seed=1)
        + device_traffic("printer", 5, seed=2)
    )


def attack_traffic():
    """Ten more normal minutes for the laptop, with a port scan in minute 5."""
    normal = device_traffic("laptop", 10, start=TEST_START, seed=3)
    scan = scanned_minute("laptop", TEST_START + timedelta(minutes=5))
    return normal + scan


def scan_window(scores):
    scan_start = TEST_START + timedelta(minutes=5)
    return next(s for s in scores if s.window_start == int(scan_start.timestamp()))


@pytest.mark.parametrize("model_class", MODELS)
def test_train_gives_baselines_to_busy_devices_only(model_class, train_traffic):
    trained = model_class().train(train_traffic)

    assert set(trained) == {"laptop", "server"}
    assert trained["laptop"] == 120


@pytest.mark.parametrize("model_class", MODELS)
def test_score_returns_window_scores(model_class, train_traffic):
    model = model_class()
    model.train(train_traffic)

    scores = model.score(attack_traffic())

    assert all(isinstance(s, WindowScore) for s in scores)
    assert {s.device_name for s in scores} == {"laptop"}
    assert len(scores) == 10
    assert scores == sorted(scores, key=lambda s: (s.device_name, s.window_start))


@pytest.mark.parametrize("model_class", MODELS)
def test_port_scan_window_is_flagged(model_class, train_traffic):
    model = model_class()
    model.train(train_traffic)

    scores = model.score(attack_traffic())

    assert scan_window(scores).is_anomaly


def test_svm_scores_scan_far_above_normal(train_traffic):
    # The One-Class SVM's score keeps growing the further a window is from normal.
    # Isolation Forest's doesn't: anything past the edge of the training data takes
    # about as few splits to isolate, so a huge scan can score close to a slightly
    # odd minute. Both flag the scan; only the SVM ranks it clearly on top.
    model = MLReferenceModel3()
    model.train(train_traffic)

    scores = model.score(attack_traffic())

    scan = scan_window(scores)
    others = [s.anomaly_score for s in scores if s is not scan]
    assert scan.anomaly_score > 5 * max(others)


@pytest.mark.parametrize("model_class", MODELS)
def test_most_normal_windows_are_not_flagged(model_class, train_traffic):
    model = model_class()
    model.train(train_traffic)

    normal = device_traffic("laptop", 30, start=TEST_START, seed=4)
    scores = model.score(normal)

    assert sum(s.is_anomaly for s in scores) <= 0.2 * len(scores)


@pytest.mark.parametrize("model_class", MODELS)
def test_score_sets_traffic_anomaly_score(model_class, train_traffic):
    model = model_class()
    model.train(train_traffic)
    traffic = attack_traffic()

    scores = model.score(traffic)

    scan = scan_window(scores)
    scanned = [t for t in traffic if t.destination_port >= 1000]
    assert all(t.anomaly_score == scan.anomaly_score for t in scanned)


# ------------------------------------------------- PerDeviceIsoForest only


def test_shared_model_scores_devices_without_baseline(train_traffic):
    model = PerDeviceIsoForest()
    model.train(train_traffic)

    scores = model.score(device_traffic("printer", 3, start=TEST_START, seed=5))

    assert len(scores) == 3
    assert model.model_for("printer") is model.shared_model


def test_without_shared_model_unknown_devices_are_skipped(train_traffic):
    model = PerDeviceIsoForest(shared_fallback=False)
    model.train(train_traffic)
    traffic = device_traffic("printer", 3, start=TEST_START, seed=5)

    assert model.score(traffic) == []
    assert all(t.anomaly_score is None for t in traffic)


def test_train_without_usable_traffic_fails():
    with pytest.raises(ValueError):
        PerDeviceIsoForest().train([])


@pytest.mark.parametrize(
    "settings",
    [
        {"contamination": 0},
        {"contamination": 0.6},
        {"window_seconds": 0},
        {"min_windows": 0},
    ],
)
def test_bad_settings_are_rejected(settings):
    with pytest.raises(ValueError):
        PerDeviceIsoForest(**settings)


def test_export_and_load_give_same_scores(tmp_path, monkeypatch, train_traffic):
    monkeypatch.setattr(Directory, "get_dir", lambda self: tmp_path)
    trained = PerDeviceIsoForest(window_seconds=120)
    trained.train(train_traffic)

    path = trained.export_model()
    loaded = PerDeviceIsoForest().load_model()

    assert path == tmp_path / "per_device_iso_forest.joblib"
    assert loaded.window_seconds == 120
    assert set(loaded.models) == {"laptop", "server"}
    assert loaded.score(attack_traffic()) == trained.score(attack_traffic())


def test_export_before_training_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(Directory, "get_dir", lambda self: tmp_path)

    with pytest.raises(ValueError):
        PerDeviceIsoForest().export_model()
