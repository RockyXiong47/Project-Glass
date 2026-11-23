from src.object_class.dhcp_resolver import DeviceResolver


class TrafficObject:
    """Traffic Object Class represents each individual packet coming in and out of your internet
    router or switch"""

    # simple Object to hold the logged SNORT and ZEEK data
    def __init__(
            self,
            device_name: str | None,
            source_IP: str,
            destination_IP: str,
            protocol: str,
            time_stamp: str,
            out_bound: bool = False,
            in_bound: bool = False,
            anomaly_score: float = 0.0,
            source_port: int = -1,
            destination_port: int = -1,
    ):
        self.device_name = device_name
        self.source_IP = source_IP
        self.destination_IP = destination_IP
        self.source_port = source_port
        self.destination_port = destination_port
        self.protocol = protocol
        self.time_stamp = time_stamp
        self.out_bound = out_bound
        self.in_bound = in_bound
        self.anomaly_score = anomaly_score

    def __repr__(self):
        return (f"TrafficObject({self.device_name!r}, {self.source_IP}:{self.source_port} -> "
                f"{self.destination_IP}:{self.destination_port}, {self.protocol})")

    # to allow for JSON exporting
    def to_dict(self):
        return {
            "device_name": self.device_name,
            "source_IP": self.source_IP,
            "destination_IP": self.destination_IP,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "time_stamp": self.time_stamp,
            "out_bound": self.out_bound,
            "in_bound": self.in_bound,
            "anomaly_score": self.anomaly_score,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            device_name=data.get("device_name", "Unknown"),
            source_IP=data.get("source_IP"),
            destination_IP=data.get("destination_IP"),
            source_port=data.get("source_port", -1),
            destination_port=data.get("destination_port", -1),
            protocol=data.get("protocol"),
            time_stamp=data.get("time_stamp"),
            out_bound=data.get("out_bound", False),
            in_bound=data.get("in_bound", False),
            anomaly_score=data.get("anomaly_score", 0.0),
        )

    def attach_device_name(self, resolver: DeviceResolver, local_orig: bool, local_resp: bool):
        """

        :param resolver: to find the device name based on the DHCP log
        :param local_orig: if true then its outbound traffic
        :param local_resp: if true then its inbound traffic
        :return:
        """
        if local_orig:
            self.device_name = resolver.resolve(self.source_IP)
            self.out_bound = True
            self.in_bound = False

        elif local_resp:
            self.device_name = resolver.resolve(self.destination_IP)
            self.out_bound = False
            self.in_bound = True

        else:
            # neither end is known to be local (e.g. the sensor sits outside the router);
            # name the source IP instead of leaving device_name as None
            self.device_name = resolver.resolve(self.source_IP)
            self.out_bound = False
            self.in_bound = False

        return self.device_name


    def set_anomaly_score(self, anomaly_score):
        self.anomaly_score = anomaly_score



class SnortAlert:
    """Class to contain a Snort alert and allow for the display of this alert to the user"""
    def __init__(
            self,
            message: str,
            source_IP: str,
            destination_IP: str,
            source_port: int,
            destination_port: int,
            protocol: str,
            time_stamp: int,
            priority: int = -1,
            classification: str = "",
            sid: int = -1, # if -1 then we have an issue with the parser reading the alert
            device_name: str = ""
    ):
        self.message = message
        self.source_IP = source_IP
        self.destination_IP = destination_IP
        self.source_port = source_port
        self.destination_port = destination_port
        self.protocol = protocol
        self.time_stamp = time_stamp
        self.priority = priority
        self.classification = classification
        self.sid = sid

        self.device_name = device_name

    def match_traffic(self, traffic_objects):
        """
        Check both the source and destination IP addresses match and attach name from traffic_objects
        also check the reverse in case it exists
        :param traffic_objects:
        :return:
        """
        for traffic in traffic_objects:

            direct_match = (
                    self.source_IP == traffic.source_IP
                    and self.destination_IP == traffic.destination_IP
                    and self.source_port == traffic.source_port
                    and self.destination_port == traffic.destination_port
                    and self.protocol.lower() == traffic.protocol.lower()
            )

            reverse_match = (
                    self.source_IP == traffic.destination_IP
                    and self.destination_IP == traffic.source_IP
                    and self.source_port == traffic.destination_port
                    and self.destination_port == traffic.source_port
                    and self.protocol.lower() == traffic.protocol.lower()
            )

            if direct_match or reverse_match:
                self.device_name = traffic.device_name
                return True

        return False

    def to_dict(self):
        return {
            "type": "snort_alert",
            "message": self.message,
            "source_IP": self.source_IP,
            "destination_IP": self.destination_IP,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "time_stamp": self.time_stamp,
            "priority": self.priority,
            "classification": self.classification,
            "sid": self.sid,
            "device_name": self.device_name,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            message=data.get("message"),
            source_IP=data.get("source_IP"),
            destination_IP=data.get("destination_IP"),
            source_port=data.get("source_port"),
            destination_port=data.get("destination_port"),
            protocol=data.get("protocol"),
            time_stamp=data.get("time_stamp"),
            priority=data.get("priority"),
            classification=data.get("classification"),
            sid=data.get("sid"),
            device_name=data.get("device_name", "Unknown")
        )