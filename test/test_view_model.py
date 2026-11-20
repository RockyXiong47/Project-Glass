"""Tests for the ViewModel, the part of the UI that holds the app's data.

Task sheet row 27: "test for View Model".
"""

from src.object_class.TrafficObject import TrafficObject
from src.view import ViewModel as view_model_module
from src.view.ViewModel import ViewModel


def test_new_view_model_has_no_traffic():
    view_model = ViewModel()

    assert view_model.traffic_objects == []


def test_new_view_model_has_no_log_folders_yet():
    view_model = ViewModel()

    assert view_model.zeek_directory is None
    assert view_model.snort_directory is None


def test_view_models_do_not_share_traffic_lists():
    first, second = ViewModel(), ViewModel()

    first.traffic_objects.append("traffic")

    assert second.traffic_objects == []


def test_view_model_holds_traffic_objects():
    view_model = ViewModel()
    traffic = TrafficObject(
        None, "192.168.1.10", "192.168.1.20", 443, "TCP", "2026-11-01"
    )

    view_model.traffic_objects.append(traffic)

    assert view_model.traffic_objects[0].to_dict()["source_IP"] == "192.168.1.10"


def test_sample_traffic_object():
    sample = view_model_module.test_traffic

    assert isinstance(sample, TrafficObject)
    assert sample.source_IP == "192.168.1.10"
    assert sample.destination_IP == "192.168.1.20"
    assert sample.port == 443
    assert sample.protocol == "TCP"
    # TrafficObject ignores the device_name it's given until DHCP lookup is added.
    assert sample.device_name is None
