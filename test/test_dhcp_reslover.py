from src.object_class.dhcp_resolver import DeviceResolver


def test_resolver_uses_dhcp_names_and_overrides(tmp_path):
    log = tmp_path / "dhcp.log"
    log.write_text(
        '{"ts":1.0,"mac":"AA:BB:CC:DD:EE:01","host_name":"Johns-iPhone","assigned_addr":"192.168.1.50"}\n'
        '{"ts":2.0,"mac":"aa:bb:cc:dd:ee:02","assigned_addr":"192.168.1.51"}\n'
        '{"ts":3.0,"mac":"aa:bb:cc:dd:ee:03","host_name":"x"\n'   # partial line
    )

    resolver = DeviceResolver.from_dhcp_log(log)
    assert resolver.resolve("192.168.1.50") == "Johns-iPhone"
    assert resolver.resolve("192.168.1.51") == "Unknown (192.168.1.51)"  # no hostname sent
    assert resolver.resolve("192.168.1.99") == "Unknown (192.168.1.99)"  # never seen

    named = DeviceResolver.from_dhcp_log(log, overrides={"aa:bb:cc:dd:ee:01": "Dad's Phone"})
    assert named.resolve("192.168.1.50") == "Dad's Phone"