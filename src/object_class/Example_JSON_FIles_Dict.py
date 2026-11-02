

ZEEK_EXAMPLE = {
  "ts": 1747147647.668533,
  "uid": "ChtMU84Gm7vUkJ5XI7",
  "id.orig_h": "192.168.1.8",
  "id.orig_p": 54212,
  "id.resp_h": "192.0.78.212",
  "id.resp_p": 443,
  "proto": "tcp",
  "service": "ssl",
  "duration": 0.421851,
  "orig_bytes": 742,
  "resp_bytes": 4821,
  "conn_state": "SF",
  "missed_bytes": 0,
  "history": "ShADadFf",
  "orig_pkts": 9,
  "orig_ip_bytes": 1210,
  "resp_pkts": 11,
  "resp_ip_bytes": 5401,
  "tunnel_parents": []
}

SNORT_EXAMPLE = {
  "timestamp" : "07/16-09:23:39.153899",
  "pkt_num" : 5,
  "proto" : "TCP",
  "pkt_gen" : "stream_tcp",
  "pkt_len" : 97,
  "dir" : "C2S",
  "src_ap" : "192.168.1.2:50284",
  "dst_ap" : "192.168.2.3:80",
  "rule" : "1:1000000:0",
  "action" : "would_drop"
}
