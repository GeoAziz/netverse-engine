import pytest
from fastapi import HTTPException

from api_gateway.rbac import Capability, Role, capabilities_for
from api_gateway.auth_context import WorkspaceContext, assert_capability, assert_org_scope
from schemas.governance import ProvenanceState, AuditRecord


def test_network_admin_capabilities():
    caps = capabilities_for(Role.NETWORK_ADMINISTRATOR)
    assert Capability.NETWORK_CAPTURE_OPERATE in caps
    assert Capability.NETWORK_SENSOR_OPERATE in caps
    assert Capability.AUDIT_READ in caps
    assert Capability.PLATFORM_IDENTITY_MANAGE not in caps
    assert Capability.PROXY_OPERATE not in caps


def test_network_analyst_capabilities():
    caps = capabilities_for(Role.NETWORK_ANALYST)
    assert Capability.ANALYSIS_INVESTIGATION_CREATE in caps
    assert Capability.ANALYSIS_CORRELATION_READ in caps
    assert Capability.ANALYSIS_REPORT_CREATE in caps
    assert Capability.NETWORK_CAPTURE_OPERATE not in caps
    assert Capability.NETWORK_DEVICE_MODIFY not in caps


def test_capability_enforcement_rejects_unauthorized():
    ctx = WorkspaceContext.from_session(uid="u1", role="network_analyst", org_id="org-alpha")
    assert_capability(ctx, Capability.ANALYSIS_INVESTIGATION_CREATE)
    with pytest.raises(HTTPException) as exc:
        assert_capability(ctx, Capability.NETWORK_CAPTURE_OPERATE)
    assert exc.value.status_code == 403


def test_org_isolation_denies_cross_tenant():
    ctx = WorkspaceContext.from_session(uid="u1", role="network_admin", org_id="org-alpha")
    assert_org_scope(ctx, "org-alpha")
    with pytest.raises(HTTPException) as exc:
        assert_org_scope(ctx, "org-beta")
    assert exc.value.status_code == 403


def test_provenance_and_audit_models():
    prov = ProvenanceState(state="LIVE", source="zeek-tap-03", freshness_seconds=2)
    assert prov.state == "LIVE"
    audit = AuditRecord(
        record_id="aud-1",
        org_id="org-alpha",
        actor_uid="u1",
        action="capture:start",
        target="eth0",
        outcome="success",
        is_simulation=False,
    )
    assert audit.org_id == "org-alpha"
    assert audit.is_simulation is False
