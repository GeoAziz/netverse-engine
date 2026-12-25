import sys
import os
import tempfile
import pytest
import hashlib
import json
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from api_gateway.endpoints import incidents
from api_gateway.endpoints.auth import AuthUser, get_current_user
from services.audit_logger import verify_hash_chain
from services.incident_store import IncidentStoreError


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(incidents, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(incidents, "INCIDENTS_FILE", str(tmp_path / "incidents.json"))

    app = FastAPI()
    app.include_router(incidents.router, prefix="/api/v1")
    return TestClient(app)


def _override_role(client: TestClient, role: str):
    client.app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid=f"test-{role}-uid",
        email=f"{role}@netverse.local",
        role=role,
    )


def test_incidents_unauthenticated_returns_401(client: TestClient):
    assert client.get("/api/v1/incidents").status_code == 401
    assert client.post("/api/v1/incidents", json={"title": "Test", "description": "Desc"}).status_code == 401
    assert client.get("/api/v1/incidents/INC-2026-0001").status_code == 401
    assert client.patch("/api/v1/incidents/INC-2026-0001", json={"status": "triaged"}).status_code == 401
    assert client.post("/api/v1/incidents/INC-2026-0001/notes", json={"message": "Note"}).status_code == 401


def test_incidents_viewer_can_read_but_cannot_mutate(client: TestClient):
    _override_role(client, "viewer")
    res_list = client.get("/api/v1/incidents")
    assert res_list.status_code == 200
    assert isinstance(res_list.json(), list)

    assert client.post("/api/v1/incidents", json={"title": "Test", "description": "Desc"}).status_code == 403
    assert client.patch("/api/v1/incidents/INC-2026-0001", json={"status": "triaged"}).status_code == 403
    assert client.post("/api/v1/incidents/INC-2026-0001/notes", json={"message": "Note"}).status_code == 403


def test_incidents_analyst_can_create_update_and_add_notes(client: TestClient):
    _override_role(client, "analyst")
    res_create = client.post("/api/v1/incidents", json={"title": "Suspicious Scan", "description": "Port scan"})
    assert res_create.status_code == 201
    inc_id = res_create.json()["id"]

    res_get = client.get(f"/api/v1/incidents/{inc_id}")
    assert res_get.status_code == 200

    res_patch = client.patch(f"/api/v1/incidents/{inc_id}", json={"status": "triaged"})
    assert res_patch.status_code == 200
    assert res_patch.json()["status"] == "triaged"

    res_note = client.post(f"/api/v1/incidents/{inc_id}/notes", json={"message": "Investigating source IP"})
    assert res_note.status_code == 200
    assert any(e["event_type"] == "note" for e in res_note.json()["timeline"])


def test_incidents_admin_has_full_access(client: TestClient):
    _override_role(client, "admin")
    res_create = client.post("/api/v1/incidents", json={"title": "Admin Incident", "description": "Test"})
    assert res_create.status_code == 201
    inc_id = res_create.json()["id"]
    assert client.post(f"/api/v1/incidents/{inc_id}/notes", json={"message": "Admin note"}).status_code == 200


def test_incident_storage_errors_return_503(client: TestClient, monkeypatch):
    class FailingIncidentStore:
        def list_incidents(self):
            raise IncidentStoreError("storage unavailable")

    _override_role(client, "viewer")
    monkeypatch.setattr(incidents, "_get_incident_store", FailingIncidentStore)

    response = client.get("/api/v1/incidents")

    assert response.status_code == 503
    assert response.json() == {"detail": "Incident storage unavailable"}


def test_unsupported_incident_store_returns_503(client: TestClient, monkeypatch):
    _override_role(client, "viewer")
    monkeypatch.setattr(incidents.settings, "INCIDENT_STORE_BACKEND", "unsupported")

    response = client.get("/api/v1/incidents")

    assert response.status_code == 503
    assert response.json() == {"detail": "Incident storage unavailable"}


def test_audit_hash_chain_verification():
    records = []
    prev_hash = "0" * 64
    for seq in range(1, 3):
        payload = {
            "actor_uid": "test",
            "action": "network.trace.start",
            "target": "8.8.8.8",
            "outcome": "queued",
            "status_code": 202,
            "timestamp": f"2026-01-01T00:00:0{seq}Z",
            "metadata": {"trace_id": f"trace-{seq}"},
            "seq": seq,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        record_hash = hashlib.sha256((canonical + prev_hash).encode("utf-8")).hexdigest()
        records.append({**payload, "record_hash": record_hash})
        prev_hash = record_hash

    assert verify_hash_chain(records) is True
    tampered = [dict(records[0])]
    tampered[0]["target"] = "1.1.1.1"
    tampered.append(records[1])
    assert verify_hash_chain(tampered) is False
