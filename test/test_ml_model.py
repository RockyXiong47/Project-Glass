"""Tests for the ML models in src/machine_learning_algorithm.

Task sheet row 28: "test for ML Model".

The models train on made-up normal traffic (web and DNS), then have to flag a
port scan they've never seen.
"""

import numpy as np
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from traffic_samples import normal_traffic, port_scan

from src.machine_learning_algorithm.connection_features import extract_features
from src.machine_learning_algorithm.MLAlgorithm import O_C_SVM, Iso_Forest
from src.machine_learning_algorithm.MLReference import OCSVM

MODELS = [O_C_SVM, Iso_Forest]


@pytest.fixture(scope="module")
def data():
    """Training traffic, unseen normal traffic and a port scan, as features."""
    return {
        "train": extract_features(normal_traffic(400, seed=0)),
        "normal": extract_features(normal_traffic(100, seed=1)),
        "scan": extract_features(port_scan(50)),
    }


def test_o_c_svm_wraps_one_class_svm():
    model = O_C_SVM(nu=0.1)

    svm = model.model.named_steps["svm"]
    assert isinstance(svm, OneClassSVM)
    assert svm.nu == 0.1


def test_iso_forest_wraps_isolation_forest():
    assert isinstance(Iso_Forest().model, IsolationForest)


@pytest.mark.parametrize("model_class", MODELS)
def test_new_model_is_untrained(model_class):
    assert not model_class().is_trained()


@pytest.mark.parametrize("model_class", MODELS)
def test_train_returns_trained_model(model_class, data):
    model = model_class()

    assert model.train(data["train"]) is model
    assert model.is_trained()


@pytest.mark.parametrize("model_class", MODELS)
def test_train_rejects_empty_data(model_class, data):
    with pytest.raises(ValueError):
        model_class().train(data["train"][:0])


@pytest.mark.parametrize("model_class", MODELS)
def test_predict_returns_one_label_per_connection(model_class, data):
    model = model_class().train(data["train"])

    labels = model.predict(data["normal"])

    assert labels.shape == (len(data["normal"]),)
    assert set(labels) <= {1, -1}


@pytest.mark.parametrize("model_class", MODELS)
def test_flags_port_scan(model_class, data):
    model = model_class().train(data["train"])

    scan_flagged = np.mean(model.predict(data["scan"]) == -1)

    assert scan_flagged >= 0.9


@pytest.mark.parametrize("model_class", MODELS)
def test_accepts_most_unseen_normal_traffic(model_class, data):
    model = model_class().train(data["train"])

    normal_flagged = np.mean(model.predict(data["normal"]) == -1)

    assert normal_flagged <= 0.2


@pytest.mark.parametrize("model_class", MODELS)
def test_score_is_lower_for_scan_than_normal(model_class, data):
    model = model_class().train(data["train"])

    assert model.score(data["scan"]).mean() < model.score(data["normal"]).mean()


@pytest.mark.parametrize("model_class", MODELS)
def test_score_agrees_with_predict(model_class, data):
    model = model_class().train(data["train"])
    X = np.vstack([data["normal"], data["scan"]])

    expected = np.where(model.score(X) < 0, -1, 1)

    np.testing.assert_array_equal(model.predict(X), expected)


def test_iso_forest_same_seed_same_result(data):
    first = Iso_Forest(random_state=7).train(data["train"]).score(data["scan"])
    second = Iso_Forest(random_state=7).train(data["train"]).score(data["scan"])

    np.testing.assert_array_equal(first, second)


# ------------------------------------------------------- OCSVM (reference)


@pytest.fixture
def reference_model(capsys):
    np.random.seed(0)  # OCSVM uses NumPy's global random generator
    model = OCSVM()
    model.train()
    capsys.readouterr()  # train() prints its data; keep test output clean
    return model


def test_reference_predict_returns_one_label_per_sample(reference_model):
    predictions = reference_model.predict()

    assert predictions.shape == (30,)
    assert set(predictions) <= {1, -1}


def test_reference_score_matches_prediction(reference_model):
    scores = reference_model.score()

    assert scores.shape == (30,)
    np.testing.assert_array_equal(
        np.where(scores >= 0, 1, -1), reference_model.predict()
    )
