from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from src.Directory import Directory
from src.parser_exporter.json_exporter import JsonExporter


def read_json_lines(path:str | Path) -> Iterator[dict]:
    """Yield one dict per line of a JSON Lines file (Zeek/Snort JSON logs).

    Blank lines and partial lines (the log may still be mid-write) are skipped"""
    with  open(path, "r", encoding="utf-8") as f:
        for line in f:
            # look at each line to see if blank or not and
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

def _apply_dhcp_record(rec: dict, names: dict, ip_to_mac: dict) -> None:
    """Fold one dhcp.log record into the mac -> hostname and ip -> mac tables."""
    mac = (rec.get("mac") or "").lower()
    if not mac:
        return
    host = rec.get("host_name") or rec.get("client_fqdn")
    if host:
        names[mac] = host
    ip = rec.get("assigned_addr")
    if ip:
        ip_to_mac[ip] = mac

def load_dhcp_info(dhcp_log_path):
    names = {}
    ip_to_mac = {}
    for rec in read_json_lines(dhcp_log_path):
        mac = (rec.get("mac") or "").lower()
        if not mac:
            continue
        host = rec.get("host_name") or rec.get("client_fqdn")
        if host:
            names[mac] = host
        ip = rec.get("assigned_addr")
        if ip:
            ip_to_mac[ip] = mac
    return names, ip_to_mac


class DeviceResolver:
    """Turns an IP (and optionally a MAC) into a human-readable device name."""

    def __init__(self, overrides=None, dhcp_names=None, ip_to_mac=None):
        # overrides: user-chosen names keyed by MAC or IP
        self.overrides = {k.lower(): v for k, v in (overrides or {}).items()}
        self.dhcp_names = dhcp_names or {}
        self.ip_to_mac = ip_to_mac or {}

    @classmethod
    def from_dhcp_log(cls, dhcp_log_path, overrides=None):
        names, ip_to_mac = load_dhcp_info(dhcp_log_path)
        return cls(overrides, names, ip_to_mac)

    def refresh(self, dhcp_log_path) -> None:
        """Re-read dhcp.log to pick up new leases; newer entries win."""

        names, ip_to_mac = load_dhcp_info(dhcp_log_path)
        self.dhcp_names.update(names)
        self.ip_to_mac.update(ip_to_mac)

    def learn_dhcp(self, rec: dict) -> None:
        """Apply one dhcp.log record (used when dhcp.log is tailed live)."""
        _apply_dhcp_record(rec, self.dhcp_names, self.ip_to_mac)

    def learn (self, ip: str | None, mac: str | None) -> None:
        """Record and IP -> MAC pairing seen elsewhere (e.g. conn.log)."""
        if ip and mac:
            self.ip_to_mac[ip] = mac.lower()

    def resolve(self, ip: str, mac: str | None = None) -> str:
        mac = (mac or self.ip_to_mac.get(ip) or "").lower() or None

        # 1. user override (by MAC, then by IP
        for key in (mac, ip):
            if key and key in self.overrides:
                return self.overrides[key]

        # 2. hostname the device announced over DHCP
        if mac and mac in self.dhcp_names:
            return self.dhcp_names[mac]

        # 3. fallback
        return f"Unknown ({ip})"

    def to_dict(self) -> dict:
        return {
            "overrides": self.overrides,
            "dhcp_names": self.dhcp_names,
            "ip_to_mac": self.ip_to_mac,
        }

    @classmethod
    def from_dict(cls, data: dict) -> DeviceResolver:
        return cls(
            overrides=data.get("overrides"),
            dhcp_names=data.get("dhcp_names"),
            ip_to_mac=data.get("ip_to_mac"),
        )

    def export(self):
        file_path = Directory.EXPORT_DEVICE_NAME.get_dir() / "dhcp.json"
        JsonExporter.export(data=self.to_dict(), filename=file_path)