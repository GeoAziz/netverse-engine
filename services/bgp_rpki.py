"""Public BGP & RPKI provenance wrapper (NV-P9-02).

Distinguishes public routing datasets from directly measured netverse-obs routes.
"""

from typing import Any


def tag_bgp_provenance(asn: int, prefix: str, rpki_state: str, source: str = "public_bgp") -> dict[str, Any]:
    """Return a provenance-tagged BGP/RPKI record marked as external public routing data."""
    if rpki_state not in {"valid", "invalid", "unknown"}:
        raise ValueError(f"Invalid RPKI state: {rpki_state}")
    return {
        "asn": asn,
        "prefix": prefix,
        "rpki_state": rpki_state,
        "provenance": source,
        "measurement_type": "public_routing_dataset",
        "is_direct_observation": False,
    }
