"""Trace destination validation & DNS rebinding protection (NV-P2-01)."""

import ipaddress
import socket
from typing import Iterable

METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
LOOPBACK_V6 = ipaddress.ip_network("::1/128")


def validate_and_pin_destination(
    destination: str,
    authorized_cidrs: Iterable[str] = (),
) -> str:
    """Resolve destination once, block metadata/loopback/multicast, and enforce network scope for private IPs."""
    try:
        ip_obj = ipaddress.ip_address(destination)
        resolved_ip = str(ip_obj)
    except ValueError:
        infos = socket.getaddrinfo(destination, None, type=socket.SOCK_STREAM)
        if not infos:
            raise ValueError(f"Unable to resolve destination: {destination}")
        resolved_ip = infos[0][4][0]
        ip_obj = ipaddress.ip_address(resolved_ip)

    if ip_obj in METADATA_NET or ip_obj in LOOPBACK_V4 or ip_obj in LOOPBACK_V6 or ip_obj.is_multicast:
        raise ValueError(f"Destination {resolved_ip} is blocked by security policy")

    if ip_obj.is_private:
        allowed = [ipaddress.ip_network(c, strict=False) for c in authorized_cidrs]
        if not any(ip_obj in net for net in allowed):
            raise ValueError(f"Private destination {resolved_ip} is outside authorized agent network scope")

    return resolved_ip
