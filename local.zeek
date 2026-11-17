# Zeek settings for this project.
# Run Zeek on a capture file from this folder:
#     zeek -C -r capture.pcap local.zeek
# This writes conn.log, dns.log, http.log, etc. into the current folder.
# Then convert one with:
#     python3 zeek_parser.py conn.log -o zeek.json

# Load the standard protocol analyzers (conn, dns, http, ssl, ...).
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl

# Optional: write JSON logs instead of tab-separated ones.
# zeek_parser.py reads both, so either way works.
# @load policy/tuning/json-logs.zeek
