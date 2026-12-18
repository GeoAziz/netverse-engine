import os
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from api_gateway.endpoints import agents, ai_assistant, enforcement
from api_gateway.endpoints.auth import AuthUser, get_current_user
from schemas.governance import AgentCapability, NetworkIdentity
from services.message_queue import message_queue


def _client(monkeypatch):
    monkeypatch.setattr(message_queue, "redis_client", None)
    app = FastAPI()
    app.include_router(enforcement.router, prefix="/api/v1")
    app.include_router(agents.router, prefix="/api/v1")
    app.include_router(ai_assistant.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid="test-admin", email="admin@netverse.local", role="admin"
    )
    return TestClient(app)


def test_observation_agent_cannot_register_firewall_capability(monkeypatch):
    client = _client(monkeypatch)
    payload = {
        "agent_id": "obs-1",
        "agent_type": "observation",
        "capabilities": [{"name": "enforce_firewall", "enabled": True}],
        "network_identity": {"network_id": "lan-a", "host_ip": "192.168.1.10"},
    }
    assert client.post("/api/v1/agents/register", json=payload).status_code == 400


def test_agent_register_heartbeat_and_revoke(monkeypatch):
    client = _client(monkeypatch)
    payload = {
        "agent_id": "obs-2",
        "agent_type": "observation",
        "capabilities": [{"name": "trace", "enabled": True}],
        "network_identity": {"network_id": "lan-a", "host_ip": "192.168.1.11"},
    }
    registered = client.post("/api/v1/agents/register", json=payload)
    assert registered.status_code == 201
    heartbeat = client.post(
        "/api/v1/agents/obs-2/heartbeat",
        json={"status": "online", "details": {"version": "1"}},
    )
    assert heartbeat.status_code == 200
    revoked = client.post(
        "/api/v1/agents/obs-2/revoke",
        json={"reason": "maintenance"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["agent_id"] == "obs-2"
    assert client.post(
        "/api/v1/agents/obs-2/heartbeat",
        json={"status": "online"},
    ).status_code == 404


def test_agent_certificate_rotation_updates_fingerprint_and_rejects_revoked_agent(monkeypatch):
    client = _client(monkeypatch)
    agent = agents.AgentRegistration(
        agent_id="rotation-agent",
        agent_type="observation",
        network_identity=NetworkIdentity(network_id="lan-a"),
    )
    monkeypatch.setitem(agents._AGENTS, agent.agent_id, agent)
    audit_events = []
    monkeypatch.setattr(agents, "record_audit_event", lambda **event: audit_events.append(event))

    rotated = client.put(
        f"/api/v1/agents/{agent.agent_id}/certificate",
        json={"certificate_identity": "AB" * 32},
    )

    assert rotated.status_code == 200
    assert rotated.json()["certificate_identity"] == ("ab" * 32)
    assert audit_events[0]["action"] == "agent.certificate.rotate"

    agent.status = "revoked"
    assert client.put(
        f"/api/v1/agents/{agent.agent_id}/certificate",
        json={"certificate_identity": "cd" * 32},
    ).status_code == 409


def test_enforcement_requires_approval_and_is_not_live_by_default(monkeypatch):
    monkeypatch.delenv("NETVERSE_ALLOW_REAL_FIREWALL", raising=False)
    client = _client(monkeypatch)
    submitted = client.post(
        "/api/v1/enforcement/actions",
        json={
            "action_type": "block_ip",
            "target": "8.8.8.8",
            "reason": "Test policy request",
            "evidence_ids": ["trace-1"],
            "dry_run": False,
        },
    )
    assert submitted.status_code == 202
    action = submitted.json()
    assert action["status"] == "pending_approval"

    client.app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid="different-admin", email="approver@netverse.local", role="admin"
    )
    approved = client.post(
        f"/api/v1/enforcement/approvals/{action['approval_id']}",
        json={"status": "approved"},
    )
    assert approved.status_code == 200
    final = client.get(f"/api/v1/enforcement/actions/{action['action_id']}")
    assert final.status_code == 200
    assert final.json()["status"] == "rejected"
    assert final.json()["result"]["executed"] is False


def test_enforcement_requester_cannot_approve_own_action(monkeypatch):
    client = _client(monkeypatch)
    submitted = client.post(
        "/api/v1/enforcement/actions",
        json={
            "action_type": "block_ip",
            "target": "203.0.113.10",
            "reason": "Test policy request",
            "dry_run": True,
        },
    )
    action = submitted.json()
    response = client.post(
        f"/api/v1/enforcement/approvals/{action['approval_id']}",
        json={"status": "approved"},
    )
    assert response.status_code == 409


def test_ai_assistant_requires_evidence_and_refuses_actions(monkeypatch):
    client = _client(monkeypatch)
    assert client.post(
        "/api/v1/ai/assistant/query",
        json={"question": "What happened?", "evidence_ids": []},
    ).status_code == 400
    assert client.post(
        "/api/v1/ai/assistant/query",
        json={"question": "Block IP 8.8.8.8", "evidence_ids": ["trace-1"]},
    ).status_code == 403
