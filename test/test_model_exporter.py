"""Tests for saving and loading trained models (export_model and load_model).

Task sheet row 24: "test for Model Exporter".
"""

import numpy as np
import pytest
from traffic_samples import normal_traffic, port_scan

from src.Directory import Directory
from src.machine_learning_algorithm.connection_features import extract_features
from src.machine_learning_algorithm.MLAlgorithm import O_C_SVM, Iso_Forest

MODELS = [O_C_SVM, Iso_Forest]


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    """Send exported models to a temporary folder, not the project's model/ folder."""
    monkeypatch.setattr(Directory, "get_dir", lambda self: tmp_path)
    return tmp_path


@pytest.fixture(scope="module")
def X_train():
    return extract_features(normal_traffic(300))


@pytest.fixture(scope="module")
def X_check():
    """Normal traffic plus a scan, to compare predictions before and after saving."""
    return np.vstack(
        [extract_features(normal_traffic(50, seed=5)), extract_features(port_scan(20))]
    )


@pytest.mark.parametrize(
    ("model_class", "file_name"),
    [(O_C_SVM, "oc_svm.joblib"), (Iso_Forest, "iso_forest.joblib")],
)
def test_export_saves_file_in_model_folder(model_dir, X_train, model_class, file_name):
    path = model_class().train(X_train).export_model()

    assert path == model_dir / file_name
    assert path.exists()


@pytest.mark.parametrize("model_class", MODELS)
def test_export_returns_path_of_saved_file(model_dir, X_train, model_class):
    path = model_class().train(X_train).export_model()

    assert list(model_dir.iterdir()) == [path]


@pytest.mark.parametrize("model_class", MODELS)
def test_loaded_model_gives_same_predictions(model_dir, X_train, X_check, model_class):
    trained = model_class().train(X_train)
    trained.export_model()

    loaded = model_class().load_model()

    assert loaded.is_trained()
    np.testing.assert_array_equal(loaded.predict(X_check), trained.predict(X_check))
    np.testing.assert_allclose(loaded.score(X_check), trained.score(X_check))


@pytest.mark.parametrize("model_class", MODELS)
def test_export_overwrites_previous_model(model_dir, X_train, model_class):
    model_class().train(X_train[:50]).export_model()
    newer = model_class().train(X_train)
    newer.export_model()

    loaded = model_class().load_model()

    np.testing.assert_allclose(loaded.score(X_train), newer.score(X_train))


@pytest.mark.parametrize("model_class", MODELS)
def test_export_before_training_fails(model_dir, model_class):
    with pytest.raises(ValueError):
        model_class().export_model()

    assert list(model_dir.iterdir()) == []


@pytest.mark.parametrize("model_class", MODELS)
def test_load_without_export_fails(model_dir, model_class):
    with pytest.raises(FileNotFoundError):
        model_class().load_model()


def test_models_save_to_different_files(model_dir, X_train):
    O_C_SVM().train(X_train).export_model()
    Iso_Forest().train(X_train).export_model()

    assert {path.name for path in model_dir.iterdir()} == {
        "oc_svm.joblib",
        "iso_forest.joblib",
    }
