
from src.object_class.TrafficRepository import TrafficRepository




class ViewModel:

    def __init__(
            self,
            zeek_dir,
            zeek_interval,
            snort_dir,
            snort_interval,


    ):
        self._traffic_repo= TrafficRepository()
        self._traffic_repo.load()

        # source of the column headers where {attr_name: (Header, Width)}
        self.column_config: dict[str, tuple[str, int]] = {
            "time_stamp": ("Timestamp", 120),
            "device_name": ("Device", 120),
            "source_IP": ("Source IP", 120),
            "destination_IP": ("Destination IP", 120),
            "protocol": ("Protocol", 80),
            "anomaly_score": ("Anomaly Score", 70),
        }




