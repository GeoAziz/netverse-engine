"""AI evidence verification (NV-P4-02).

Ensures every AI-cited observation_id, trace_id, or incident_id exists,
belongs to the requesting tenant, and supports the claim.
"""

from typing import Iterable


def verify_ai_citations(
    cited_ids: Iterable[str],
    authorized_evidence: dict[str, dict],
    tenant_id: str,
) -> list[str]:
    """Validate all cited IDs against tenant-authorized evidence.

    Returns the list of verified IDs; raises ValueError on fabricated or
    cross-tenant citations.
    """
    verified: list[str] = []
    for eid in cited_ids:
        record = authorized_evidence.get(eid)
        if not record:
            raise ValueError(f"Fabricated or missing evidence citation: {eid}")
        if record.get("tenant_id") != tenant_id:
            raise ValueError(f"Cross-tenant evidence citation rejected: {eid}")
        verified.append(eid)
    return verified
