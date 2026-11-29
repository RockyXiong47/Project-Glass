from threading import Lock

from src.Directory import Directory
from src.object_class.dhcp_resolver import DeviceResolver
from src.object_class.TrafficObject import SnortAlert, TrafficObject
from src.parser_exporter.json_exporter import JsonExporter
from src.parser_exporter.json_parser import JsonParser


class TrafficRepository:

    def __init__(self, max_traffic: int | None = 50_000, max_alerts: int | None = 10_000):
        self._traffic_objects: list[TrafficObject] = []
        self._snort_alerts: list[SnortAlert] = []
        self._device_resolver: DeviceResolver = DeviceResolver()
        # Oldest entries are dropped past these limits so memory (and the exported
        # JSON files) don't grow forever. None means unlimited.
        self._max_traffic = max_traffic
        self._max_alerts = max_alerts
        self._lock = Lock()

    @property
    def device_resolver(self) -> DeviceResolver:
        """The one resolver shared by the log readers; load() updates it in place."""
        return self._device_resolver

    @staticmethod
    def _trim(items: list, limit: int | None) -> None:
        if limit is not None and limit > 0 and len(items) > limit:
            del items[:-limit]

    def add(self, traffic_object):
        with self._lock:
            self._traffic_objects.append(traffic_object)
            self._trim(self._traffic_objects, self._max_traffic)

    # Add multiple traffic objects
    def add_many(self, traffic_objects):
        with self._lock:
            self._traffic_objects.extend(traffic_objects)
            self._trim(self._traffic_objects, self._max_traffic)

    # Add Snort alerts
    def add_alert(self, alert: SnortAlert):
        with self._lock:
            self._snort_alerts.append(alert)
            self._trim(self._snort_alerts, self._max_alerts)

    def add_alerts(self, alerts: list[SnortAlert]):
        with self._lock:
            self._snort_alerts.extend(alerts)
            self._trim(self._snort_alerts, self._max_alerts)

    def get_all_traffic(self) -> list[TrafficObject]:
        with self._lock:
            return self._traffic_objects

    # Get the newest traffic (oldest first), as a copy that is safe to loop over
    def get_recent_traffic(self, limit: int = 500) -> list[TrafficObject]:
        with self._lock:
            return self._traffic_objects[-limit:] if limit > 0 else []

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

    def get_alerts(self):
        with self._lock:
            return list(self._snort_alerts)   # a copy: other threads keep appending

    def count(self):
        with self._lock:
            return len(self._traffic_objects)

    def count_alerts(self):
        with self._lock:
            return len(self._snort_alerts)

    # Clear stored traffic !!!USE THIS WITH CAUTION!!!
    def clear(self):
        with self._lock:
            self._traffic_objects.clear()

    def clear_alerts(self):
        with self._lock:
            self._snort_alerts.clear()

    def export(self):
        # Convert under the lock, but write to disk outside it so the log-reading
        # threads aren't blocked while the files are written.
        with self._lock:
            traffic_data = [
                traffic_object.to_dict()
                for traffic_object in self._traffic_objects
            ]

            alert_data = [
                alerts.to_dict()
                for alerts in self._snort_alerts
            ]

        resolver_data = self._device_resolver.to_dict()

        # create path with Directory.py
        traffic_path = Directory.EXPORT_LOG.get_dir() / "traffic_objects.json"
        alert_path = Directory.EXPORT_ALERTS.get_dir() / "alert_objects.json"
        resolver_path = Directory.EXPORT_DEVICE_NAME.get_dir() / "dhcp_resolver.json"

        JsonExporter.export(traffic_data, traffic_path)
        JsonExporter.export(alert_data, alert_path)
        JsonExporter.export(resolver_data, resolver_path)

    @staticmethod
    def _read_json(path):
        # a missing file just means nothing has been saved yet (first run)
        return JsonParser.parse(path) if path.exists() else None

    def load(self) -> None:
        """
        loads the traffic object from saved json file
        loads device names and override from saved json file
        :return:
        """
        traffic_path = (
                Directory.EXPORT_LOG.get_dir() / "traffic_objects.json"
        )

        alert_path = (
                Directory.EXPORT_ALERTS.get_dir() / "alert_objects.json"
        )

        resolver_path = (
                Directory.EXPORT_DEVICE_NAME.get_dir() / "dhcp_resolver.json"
        )

        # Read saved JSON
        traffic_data = self._read_json(traffic_path)
        alert_data = self._read_json(alert_path)
        resolver_data = self._read_json(resolver_path)

        # Reconstruct traffic objects
        loaded_traffic = []

        if traffic_data is not None:
            if not isinstance(traffic_data, list):
                raise ValueError("Traffic JSON must be a list")

            loaded_traffic = [
                TrafficObject.from_dict(data)
                for data in traffic_data
            ]

        # Reconstruct Snort alerts
        loaded_alerts = []

        if alert_data is not None:
            if not isinstance(alert_data, list):
                raise ValueError("Alert JSON must be a list")

            loaded_alerts = [
                SnortAlert.from_dict(data)
                for data in alert_data
            ]

        # Reconstruct device resolver
        loaded_resolver = None

        if resolver_data is not None:
            if not isinstance(resolver_data, dict):
                raise ValueError("Resolver JSON must be a dictionary")

            loaded_resolver = DeviceResolver.from_dict(resolver_data)

        # Update repository after successful loading
        with self._lock:
            if traffic_data is not None:
                self._traffic_objects = loaded_traffic
                self._trim(self._traffic_objects, self._max_traffic)

            if alert_data is not None:
                self._snort_alerts = loaded_alerts
                self._trim(self._snort_alerts, self._max_alerts)

        # Update the resolver in place (not replace it), so anything already holding
        # a reference to it, like the log readers, sees the loaded names.
        if loaded_resolver is not None:
            self._device_resolver.overrides = loaded_resolver.overrides
            self._device_resolver.dhcp_names = loaded_resolver.dhcp_names
            self._device_resolver.ip_to_mac = loaded_resolver.ip_to_mac
