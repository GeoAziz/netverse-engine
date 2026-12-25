from fastapi.testclient import TestClient
from main import app
from api_gateway.auth_context import WorkspaceContext, get_workspace_context

client = TestClient(app)


def _override_ctx(role: str, org_id: str = "org-default"):
    def _dep():
        return WorkspaceContext.from_session(uid=f"user-{role}", role=role, org_id=org_id)
    return _dep


def test_operations_health_for_network_admin():
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_admin")
    res = client.get("/api/v1/operations/health")
    assert res.status_code == 200
    body = res.json()
    assert body["org_id"] == "org-default"
    assert len(body["core_stores"]) == 3
    assert "collection_status" in body
    app.dependency_overrides.clear()


def test_capture_and_sensor_restart_blocked_for_network_analyst():
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_analyst")
    res_cap = client.post("/api/v1/operations/capture/start", json={"interface": "eth0"})
    assert res_cap.status_code == 403
    res_sen = client.post("/api/v1/operations/sensors/sensor-zeek-01/restart")
    assert res_sen.status_code == 403
    app.dependency_overrides.clear()


def test_operations_org_isolation():
    app.dependency_overrides[get_workspace_context] = _override_ctx("network_admin", org_id="org-other")
    res = client.get("/api/v1/operations/devices")
    assert res.status_code == 200
    assert res.json() == []
    res_404 = client.get("/api/v1/operations/devices/core-gw-01")
    assert res_404.status_code == 404
    app.dependency_overrides.clear()
