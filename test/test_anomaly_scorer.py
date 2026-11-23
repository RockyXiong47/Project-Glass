"""Tests for AnomalyScorer (live scoring) and train_per_device (saving the model it loads)."""

from datetime import timedelta

import pytest
from test_train import write_conn_log
from traffic_samples import MONDAY_9AM, device_traffic, normal_traffic, scanned_minute

from src.Directory import Directory
from src.machine_learning_algorithm import train_per_device
from src.machine_learning_algorithm.anomaly_scorer import (
    AnomalyScorer,
    model_path,
    save_model,
)
from src.machine_learning_algorithm.MLReference3 import MLReferenceModel3
from src.machine_learning_algorithm.per_device_iso_forest import PerDeviceIsoForest

LATER = MONDAY_9AM + timedelta(hours=3)


@pytest.fixture(autouse=True)
def model_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(Directory, "get_dir", lambda self: tmp_path)
    return tmp_path


@pytest.fixture(scope="module", params=[MLReferenceModel3, PerDeviceIsoForest])
def trained(request):
    model = request.param()
    model.train(device_traffic("laptop", 120, seed=0))
    return model


def test_without_model_does_nothing():
    scorer = AnomalyScorer()
    traffic = device_traffic("laptop", 2, start=LATER)

    assert not scorer.is_ready
    assert scorer.score(traffic) == []
    assert all(t.anomaly_score == 0.0 for t in traffic)


def test_load_without_saved_model_is_not_ready():
    assert not AnomalyScorer.load().is_ready


def test_save_then_load(trained):
    path = save_model(trained)

    scorer = AnomalyScorer.load()

    assert path == model_path()
    assert scorer.is_ready
    assert type(scorer.model) is type(trained)


def test_scores_new_traffic_and_flags_scan(trained):
    scorer = AnomalyScorer(trained)
    traffic = device_traffic("laptop", 3, start=LATER, seed=1) + scanned_minute(
        "laptop", LATER + timedelta(minutes=3)
    )

    scores = scorer.score(traffic)

    assert len(scores) == 4
    assert all(t.anomaly_score is not None for t in traffic)
    assert scores[-1].is_anomaly  # the scan minute


def test_window_split_across_polls_is_scored_whole(trained):
    scorer = AnomalyScorer(trained)
    scan = scanned_minute("laptop", LATER)
    first_half, second_half = scan[:150], scan[150:]

    scorer.score(first_half)
    (window,) = scorer.score(second_half)

    # Scoring the second half re-scores the whole minute, first half included.
    whole = AnomalyScorer(trained).score(scan)[0]
    assert window.anomaly_score == pytest.approx(whole.anomaly_score)
    assert first_half[0].anomaly_score == pytest.approx(whole.anomaly_score)


def test_only_touched_windows_are_rescored(trained):
    scorer = AnomalyScorer(trained)
    scorer.score(device_traffic("laptop", 3, start=LATER, seed=2))

    scores = scorer.score(
        device_traffic("laptop", 1, start=LATER + timedelta(minutes=5), seed=3)
    )

    assert len(scores) == 1


def test_old_traffic_leaves_the_buffer(trained):
    scorer = AnomalyScorer(trained, buffer_minutes=10)
    scorer.score(device_traffic("laptop", 1, start=LATER, seed=4))

    scorer.score(
        device_traffic("laptop", 1, start=LATER + timedelta(minutes=30), seed=5)
    )

    assert len(scorer._buffer) < 20  # the first minute was dropped


# ------------------------------------------------------------ train_per_device


@pytest.fixture
def monday_log(tmp_path):
    # 600 connections, one second apart, from one device: 10 one-minute windows
    records = normal_traffic(600)
    for record in records:
        record["src_ip"], record["dst_ip"] = "192.168.10.5", "8.8.8.8"
    return write_conn_log(tmp_path / "monday.log", records)


@pytest.mark.parametrize("model", ["ocsvm", "iso_forest"])
def test_train_per_device_saves_model_the_app_loads(monday_log, capsys, model):
    exit_code = train_per_device.main(
        [str(monday_log), "--model", model, "--min-windows", "5"]
    )

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Baselines for 1 devices: Unknown (192.168.10.5)" in output
    scorer = AnomalyScorer.load()
    assert scorer.is_ready
    assert "Unknown (192.168.10.5)" in scorer.model.models


def test_train_per_device_needs_enough_windows(monday_log, capsys):
    assert train_per_device.main([str(monday_log)]) == 1  # 10 windows < default 20
    assert "no device had 20 windows" in capsys.readouterr().err
    assert not model_path().exists()


def test_train_per_device_missing_file(tmp_path, capsys):
    assert train_per_device.main([str(tmp_path / "nope.log")]) == 1
    assert "error" in capsys.readouterr().err
