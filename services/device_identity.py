"""Canonical device identity & sighting correlation (NV-P1-02).

Decouples canonical device_id from IP and MAC addresses, flags locally
administered MACs without treating them as definitive proof of randomization,
and avoids silent merges on DHCP reassignment.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone


def is_locally_administered_mac(mac: str | None) -> bool:
    """Return True if the IEEE 802 MAC U/L bit (bit 1 of first octet) is set."""
    if not mac or ":" not in mac:
        return False
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x02)
    except ValueError:
        return False


@dataclass
class DeviceSighting:
    device_id: str
    observed_ip: str
    observed_mac: str | None
    mac_is_locally_administered: bool
    source: str
    confidence: float
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class DeviceIdentityResolver:
    """Resolves sightings to canonical device_ids without silent DHCP merges."""

    def __init__(self) -> None:
        self._mac_to_device: dict[str, str] = {}
        self._sightings: list[DeviceSighting] = []

    def record_sighting(self, ip: str, mac: str | None, source: str) -> DeviceSighting:
        locally_admin = is_locally_administered_mac(mac)
        if mac and not locally_admin and mac in self._mac_to_device:
            device_id = self._mac_to_device[mac]
            confidence = 0.95
        else:
            device_id = str(uuid.uuid4())
            confidence = 0.45 if locally_admin or not mac else 0.85
            if mac and not locally_admin:
                self._mac_to_device[mac] = device_id

        sighting = DeviceSighting(
            device_id=device_id,
            observed_ip=ip,
            observed_mac=mac,
            mac_is_locally_administered=locally_admin,
            source=source,
            confidence=confidence,
        )
        self._sightings.append(sighting)
        return sighting
