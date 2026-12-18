import pytest
from services.ai_evidence_verifier import verify_ai_citations


def test_valid_tenant_citations_pass():
    evidence = {
        "obs-1": {"tenant_id": "t-1", "summary": "ARP sighting"},
        "trace-2": {"tenant_id": "t-1", "summary": "ICMP trace"},
    }
    assert verify_ai_citations(["obs-1", "trace-2"], evidence, "t-1") == ["obs-1", "trace-2"]


def test_fabricated_citation_rejected():
    with pytest.raises(ValueError, match="Fabricated"):
        verify_ai_citations(["obs-999"], {}, "t-1")


def test_cross_tenant_citation_rejected():
    evidence = {"obs-2": {"tenant_id": "t-2"}}
    with pytest.raises(ValueError, match="Cross-tenant"):
        verify_ai_citations(["obs-2"], evidence, "t-1")
