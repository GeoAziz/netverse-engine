from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def _auth(uid: str, role: str, org_id: str = "org-default") -> dict:
    return {"Authorization": f"Bearer {uid}:{role}:{org_id}"}


def test_missing_and_expired_auth_rejected_401():
    assert client.get("/api/v1/operations/health").status_code == 401
    assert client.get("/api/v1/operations/health", headers={"Authorization": "Bearer expired"}).status_code == 401
    assert client.get("/api/v1/analysis/reports/brief").status_code == 401
    assert client.get("/api/v1/shared-incidents/").status_code == 401


def test_unauthorized_export_and_privilege_escalation_403():
    # network_admin cannot export analyst brief
    res = client.get("/api/v1/analysis/reports/brief", headers=_auth("u1", "network_admin"))
    assert res.status_code == 403

    # network_analyst cannot restart sensors or bounce devices
    assert client.post("/api/v1/operations/sensors/sensor-zeek-01/restart", headers=_auth("u2", "network_analyst")).status_code == 403
    assert client.post("/api/v1/operations/devices/core-gw-01/bounce", headers=_auth("u2", "network_analyst")).status_code == 403


def test_full_cross_role_shared_incident_lifecycle():
    analyst_hdr = _auth("analyst-1", "network_analyst", "org-default")
    admin_hdr = _auth("admin-1", "network_admin", "org-default")
    other_org_hdr = _auth("admin-2", "network_admin", "org-other")

    # 1. Analyst creates standalone investigation
    inv = client.post(
        "/api/v1/analysis/investigations",
        json={"title": "Core-GW Packet Loss", "scope": "core-gw-01", "objective": "Isolate drop source"},
        headers=analyst_hdr,
    )
    assert inv.status_code == 201

    # 2. Analyst submits candidate incident
    cand = client.post(
        "/api/v1/shared-incidents/candidates",
        json={"title": "Core-GW Degradation", "rationale": "Confirmed sustained packet loss", "severity": "HIGH"},
        headers=analyst_hdr,
    )
    assert cand.status_code == 201
    cand_id = cand.json()["id"]

    # 3. Analyst declares incident
    inc = client.post(
        f"/api/v1/shared-incidents/candidates/{cand_id}/declare",
        json={"rationale": "Confirmed sustained packet loss"},
        headers=analyst_hdr,
    )
    assert inc.status_code == 201
    inc_id = inc.json()["id"]

    # 4. Cross-org access denied
    assert client.get(f"/api/v1/shared-incidents/{inc_id}", headers=other_org_hdr).status_code == 404

    # 5. Admin accesses same incident & records response action
    assert client.get(f"/api/v1/shared-incidents/{inc_id}", headers=admin_hdr).status_code == 200
    act = client.post(f"/api/v1/shared-incidents/{inc_id}/actions?action=Bounced+eth0", headers=admin_hdr)
    assert act.status_code == 200

    # 6. Analyst contributes evidence
    ev = client.post(f"/api/v1/shared-incidents/{inc_id}/evidence?evidence_ref=ev-401", headers=analyst_hdr)
    assert ev.status_code == 200

    # 7. Transition through RESOLVED -> CLOSED -> REOPENED
    assert client.post(f"/api/v1/shared-incidents/{inc_id}/transition", json={"target_state": "RESOLVED"}, headers=admin_hdr).status_code == 200
    assert client.post(f"/api/v1/shared-incidents/{inc_id}/transition", json={"target_state": "CLOSED"}, headers=admin_hdr).status_code == 200
    reopen = client.post(f"/api/v1/shared-incidents/{inc_id}/reopen?reason=Regression+detected", headers=analyst_hdr)
    assert reopen.status_code == 200
    assert reopen.json()["state"] == "DECLARED"

    # 8. Timeline has all events
    tl = client.get(f"/api/v1/shared-incidents/{inc_id}/timeline", headers=analyst_hdr)
    assert tl.status_code == 200
    actions = [e["action"] for e in tl.json()]
    assert "DECLARED" in actions
    assert "RESPONSE_ACTION" in actions
    assert "EVIDENCE_LINKED" in actions
    assert "REOPENED" in actions
