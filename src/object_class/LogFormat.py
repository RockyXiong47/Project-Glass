from enum import Enum


from enum import Enum

class Zeek_log_json(Enum):
    # Common fields
    ts = "ts"
    uid = "uid"

    # Connection identifiers
    id_orig_h = "id.orig_h" # Sender IP
    id_orig_p = "id.orig_p" # Sender Port
    id_resp_h = "id.resp_h" # Receiver IP
    id_resp_p = "id.resp_p" # Receiver Port

    # Connection fields
    proto = "proto"
    service = "service"
    duration = "duration"
    orig_bytes = "orig_bytes"
    resp_bytes = "resp_bytes"
    conn_state = "conn_state"
    missed_bytes = "missed_bytes"
    orig_pkts = "orig_pkts"
    resp_pkts = "resp_pkts"

    # DNS fields
    query = "query"
    qtype = "qtype"
    qtype_name = "qtype_name"
    rcode = "rcode"
    rcode_name = "rcode_name"
    answers = "answers"

    # HTTP fields
    method = "method"
    host = "host"
    uri = "uri"
    user_agent = "user_agent"
    status_code = "status_code"
    status_msg = "status_msg"

    # SSL/TLS fields
    version = "version"
    cipher = "cipher"
    server_name = "server_name"
    established = "established"

    # File fields
    fuid = "fuid"
    filename = "filename"
    mime_type = "mime_type"
    md5 = "md5"
    sha1 = "sha1"
    sha256 = "sha256"


class Snort_log_json(Enum):
    # Common alert fields
    timestamp = "timestamp"
    pkt_num = "pkt_num"
    pkt_gen = "pkt_gen"
    pkt_len = "pkt_len"

    # Network protocol fields
    proto = "proto"
    dir = "dir"
    src_ap = "src_ap"
    dst_ap = "dst_ap"

    # Alert information
    rule = "rule"
    action = "action"
    msg = "msg"
    class_type = "class"

    # Additional detection fields
    priority = "priority"
    gid = "gid"
    sid = "sid"
    rev = "rev"

    # Packet information
    eth_src = "eth_src"
    eth_dst = "eth_dst"
    ip_src = "ip_src"
    ip_dst = "ip_dst"
    ip_proto = "ip_proto"

    # TCP fields
    tcp_sport = "tcp_sport"
    tcp_dport = "tcp_dport"
    tcp_flags = "tcp_flags"
    tcp_seq = "tcp_seq"
    tcp_ack = "tcp_ack"

    # UDP fields
    udp_sport = "udp_sport"
    udp_dport = "udp_dport"

    # ICMP fields
    icmp_type = "icmp_type"
    icmp_code = "icmp_code"