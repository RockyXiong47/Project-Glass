import subprocess
import time

interface = "eth0"

# 1. Start Snort in console/alert mode or logging to a directory
snort_cmd = [
    "sudo", "snort",
    "-i", interface,
    "-c", "/etc/snort/snort.conf", # Use snort.lua if running Snort 3
    "-l", "/var/log/snort",
    "-A", "fast"
]

zeek_cmd = [
    "sudo", "/opt/zeek/bin/zeek",
    "-i", interface,
    "Log::default_logdir=/var/log/zeek",
    "LogAscii::use_json=T",   # the app's log reader reads Zeek's JSON logs
]

# Launch both processes simultaneously
snort_proc = subprocess.Popen(snort_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
zeek_proc = subprocess.Popen(zeek_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

try:
    # Keep your Python app running or parsing Logs here
    running = True
    while running:
        time.sleep(1) # something for now
except KeyboardInterrupt:
    # Gracefully stop both tools when the Python app exits
    snort_proc.terminate()
    zeek_proc.terminate()
    snort_proc.wait()
    zeek_proc.wait()
    print("Stopped Snort and Zeek")