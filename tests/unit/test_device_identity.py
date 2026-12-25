from services.device_identity import DeviceIdentityResolver, is_locally_administered_mac


def test_locally_administered_mac_detection():
    assert is_locally_administered_mac("02:11:22:33:44:55") is True
    assert is_locally_administered_mac("00:11:22:33:44:55") is False


def test_dhcp_reassignment_does_not_merge_different_macs():
    resolver = DeviceIdentityResolver()
    s1 = resolver.record_sighting("192.168.1.50", "00:11:22:33:44:55", "arp")
    s2 = resolver.record_sighting("192.168.1.50", "00:aa:bb:cc:dd:ee", "arp")
    assert s1.device_id != s2.device_id


def test_locally_administered_mac_not_merged():
    resolver = DeviceIdentityResolver()
    s1 = resolver.record_sighting("192.168.1.60", "02:11:22:33:44:55", "arp")
    s2 = resolver.record_sighting("192.168.1.61", "02:11:22:33:44:55", "arp")
    assert s1.mac_is_locally_administered is True
    assert s1.device_id != s2.device_id
