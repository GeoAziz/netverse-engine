from fastapi.testclient import TestClient
from main import app
from api_gateway.auth_context import WorkspaceContext, get_workspace_context

client = TestClient(app)


def _override_ctx(role: str, org_id: str = "org-default"):
    def _dep():
        return WorkspaceContext.from_session(uid=f"user-{role}", role=role, org_id=org_id)
    return _dep


def test_analyst_can_create_standalone_investigation_and_add_evidence():
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_analyst")
    res = client.post(
        "/api/v1/analysis/investigations",
        json={"title": "BGP Jitter Check", "scope": "core-gw-01", "objective": "Verify peer stability"},
    )
    assert res.status_code == 201
    inv_id = res.json()["id"]
    assert res.json()["incident_id"] is None

    ev = client.post(
        f"/api/v1/analysis/investigations/{inv_id}/evidence",
        json={"source_ref": "obs-102", "summary": "Keepalive jitter > 35ms"},
    )
    assert ev.status_code == 201
    assert ev.json()["investigation_id"] == inv_id
    app.dependency_overrides.clear()


def test_network_admin_blocked_from_creating_investigation():
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_admin")
    res = client.post(
        "/api/v1/analysis/investigations",
        json={"title": "Unauthorized", "scope": "all", "objective": "test"},
    )
    assert res.status_code == 403
    app.dependency_overrides.clear()


def test_analysis_org_isolation():
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_analyst", org_id="org-other")
    res = client.get("/api/v1/analysis/observations")
    assert res.status_code == 200
    assert res.json() == []
    app.dependency_overrides.clear()
