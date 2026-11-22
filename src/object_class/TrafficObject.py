from dataclasses import dataclass

from src.object_class.dhcp_resolver import DeviceResolver

@dataclass
class TrafficObject:
    """Traffic Object Class represents each individual packet coming in and out of your internet
    router or switch"""

    # simple Object to hold the logged SNORT and ZEEK data
    def __init__(
            self,
            device_name,
            source_IP: str,
            destination_IP: str,
            protocol,
            time_stamp,
            out_bound: bool,
            in_bound: bool,
            anomaly_score: float,
    ):
        self.device_name = device_name | None # we will add this using dhcp logs from zeek but right now we don't have
            # a system to read the DHCP and map the IP
        self.source_IP: str = source_IP
        self.destination_IP: str = destination_IP
        self.source_port: int = -1
        self.destination_port: int = -1
        self.protocol: str = protocol
        self.time_stamp: str = time_stamp
        self.out_bound: bool = False
        self.in_bound: bool = False
        self.anomaly_score = 0.0

    # to allow for JSON exporting
    def to_dict(self):
        return {
            "device_name": self.device_name,
            "source_IP": self.source_IP,
            "destination_IP": self.destination_IP,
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
            protocol=data.get("protocol"),
            time_stamp=data.get("time_stamp"),
            out_bound=data.get("out_bound", False),
            in_bound=data.get("in_bound", False),
            anomaly_score=data.get("anomaly_score", 0.0)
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

        self.device_name = None

    def match_traffic(self, traffic_objects):
        """
        Check both the source and destination IP addresses match and attach name from traffic_objects
        also check the reverse in case it exists
        :param traffic_objects:
        :return:
        """
        for traffic in traffic_objects:
            if (
                self.source_IP == traffic.source_IP
                and self.destination_IP == traffic.destination_IP
            ):
                self.device_name = traffic.destination_IP
                return True

            # check the reversed direction just in case
            if (
                self.source_IP == traffic.destination_IP
                and self.destination_IP == traffic.source_IP
            ):
                self.device_name = traffic.destination_IP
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