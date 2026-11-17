from src.object_class.TrafficObject import TrafficObject

test_traffic = TrafficObject(
    device_name = "Device 1",
    source_IP = "192.168.1.10",
    destination_IP = "192.168.1.20",
    port = 443,
    protocol = "TCP",
    time_stamp = "2026-11-01 08:30:00"
)


class ViewModel:

    def __init__(self):
        self.traffic_objects = []
        self.zeek_directory = None
        self.snort_directory = None

