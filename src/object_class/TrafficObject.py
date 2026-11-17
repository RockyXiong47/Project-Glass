


class TrafficObject:

    # simple Object to hold the logged SNORT and ZEEK data
    def __init__(self, device_name, source_IP, destination_IP, port: int, protocol, time_stamp):
        self.device_name = None # we will add this using dhcp logs from zeek but right now we don't have
            # a system to read the DHCP and map the IP
        self.source_IP = source_IP
        self.destination_IP = destination_IP
        self.port = port
        self.protocol = protocol
        self.time_stamp = time_stamp
        self.anomaly_score = 0.0 # maybe remove but i don't know

    # to allow for JSON exporting
    def to_dict(self):
        return {
            "device_name": self.device_name,
            "source_IP": self.source_IP,
            "destination_IP": self.destination_IP,
            "port": self.port,
            "protocol": self.protocol,
            "time_stamp": self.time_stamp,
            "anomaly_score": self.anomaly_score,
        }

    def attach_device_name(self, device_name):
        self.device_name = device_name

    def set_anomaly_score(self, anomaly_score):
        self.anomaly_score = anomaly_score