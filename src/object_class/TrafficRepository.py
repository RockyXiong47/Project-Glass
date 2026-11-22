from threading import Lock

from src.Directory import Directory
from src.object_class.TrafficObject import TrafficObject
from src.object_class.dhcp_resolver import DeviceResolver
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser


class TrafficRepository:

    def __init__(self):
        self._traffic_objects: list[TrafficObject] = []
        self._device_resolver: DeviceResolver = DeviceResolver()
        self._lock = Lock()

    def add(self, traffic_object):
        with self._lock:
            self._traffic_objects.append(traffic_object)

    # Add multiple traffic objects
    def add_many(self, traffic_objects):
        with self._lock:
            self._traffic_objects.extend(traffic_objects)

    # Get traffic by device
    def get_by_device(self, device_name):
        with self._lock:
            return [
                traffic 
                for traffic in self._traffic_objects
                if traffic.device_name == device_name
            ]

    # Get traffic by source IP
    def get_by_source(self, source_ip):
        with self._lock:
            return [
                traffic for traffic in self._traffic_objects
                if traffic.source_IP == source_ip
            ]


    def count(self, traffic_list):
        with self._lock:
            return len(traffic_list)

    # Clear stored traffic !!!USE THIS WITH CAUTION!!!
    def clear(self):
        with self._lock:
            self._traffic_objects.clear()

    def export(self):
        with self._lock:
            # convert to dict for exporter
            traffic_data = [
                traffic_object.to_dict()
                for traffic_object in self._traffic_objects
            ]

            resolver_data = self._device_resolver.to_dict()

            # create path with Directory.py
            traffic_path = Directory.EXPORT_LOG.get_dir() / "traffic_objects.json"
            resolver_path = Directory.EXPORT_DEVICE_NAME.get_dir() / "dhcp_resolver.json"

            JsonExporter.export(traffic_data, traffic_path)
            JsonExporter.export(resolver_data, resolver_path)

    def load(self) -> None:
        """
        loads the traffic object from saved json file
        loads device names and override from saved json file
        :return:
        """
        with self._lock:
            traffic_path = Directory.EXPORT_LOG.get_dir() / "traffic_objects.json"
            resolver_path = Directory.EXPORT_DEVICE_NAME.get_dir() / "dhcp_resolver.json"

            traffic_data = JsonParser.parse(traffic_path)

            if traffic_data is not None:
                if not isinstance(traffic_data, list):
                    raise ValueError("Traffic JSON must be a list")

                loaded_traffic = [
                    TrafficObject.from_dict(data)
                    for data in traffic_data
                ]

            with self._lock:
                self._traffic_objects = loaded_traffic

            # load resolver data
            resolver_data = JsonParser.parse(resolver_path)

            if resolver_data is not None:
                if not isinstance(resolver_data, dict):
                    raise ValueError("Resolver JSON must be a dict")

                self._device_resolver = DeviceResolver.from_dict(resolver_data)