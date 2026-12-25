from fastapi.testclient import TestClient
from main import app
from api_gateway.auth_context import WorkspaceContext, get_workspace_context

client = TestClient(app)


def _override_ctx(role: str, org_id: str = "org-default"):
    def _dep():
        return WorkspaceContext.from_session(uid=f"user-{role}", role=role, org_id=org_id)
    return _dep


def test_shared_incident_candidate_declare_and_admin_response():
    # Analyst submits candidate and declares incident
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_analyst")
    cand = client.post(
        "/api/v1/shared-incidents/candidates",
        json={"title": "Core BGP Flap", "rationale": "Repeated peer resets", "severity": "HIGH"},
    )
    assert cand.status_code == 201
    cand_id = cand.json()["id"]

    dec = client.post(f"/api/v1/shared-incidents/candidates/{cand_id}/declare")
    assert dec.status_code == 201
    inc_id = dec.json()["id"]
    assert dec.json()["state"] == "DECLARED"

    # Network Admin accesses the same incident and transitions it
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_admin")
    tr = client.post(
        f"/api/v1/shared-incidents/{inc_id}/transition",
        json={"target_state": "ACTIVE_RESPONSE", "note": "Mitigating BGP peer"},
    )
    assert tr.status_code == 200
    assert tr.json()["state"] == "ACTIVE_RESPONSE"

    tl = client.get(f"/api/v1/shared-incidents/{inc_id}/timeline")
    assert tl.status_code == 200
    assert len(tl.json()) == 2
    app.dependency_overrides.clear()
