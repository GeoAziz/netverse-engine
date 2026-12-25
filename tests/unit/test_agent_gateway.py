import hashlib
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from api_gateway.endpoints import agent_gateway
from schemas.governance import AgentRegistration, NetworkIdentity
from services.message_queue import message_queue

TEST_CERTIFICATE = b"unit-test-client-certificate"
CERTIFICATE_FINGERPRINT = hashlib.sha256(TEST_CERTIFICATE).hexdigest()


class EventStore:
    def __init__(self):
        self.events = []

    async def xadd(self, stream, payload, **_kwargs):
        self.events.append((stream, payload))
        return f"{len(self.events)}-0"


class InjectTLSCertificate:
    def __init__(self, app, certificate):
        self.app = app
        self.certificate = certificate

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            scope = {
                **scope,
                "extensions": {
                    **scope.get("extensions", {}),
                    "tls": {"client_cert": self.certificate},
                },
            }
        await self.app(scope, receive, send)


def _registered_agent() -> AgentRegistration:
    return AgentRegistration(
        agent_id="observer-1",
        agent_type="observation",
        network_identity=NetworkIdentity(network_id="test-network"),
        certificate_identity=CERTIFICATE_FINGERPRINT,
    )


def test_agent_gateway_rejects_connections_without_a_client_certificate(monkeypatch):
    agent = _registered_agent()
    async def get_agent(_agent_id):
        return agent

    monkeypatch.setattr(agent_gateway, "_get_agent", get_agent)
    monkeypatch.setattr(message_queue, "redis_client", EventStore())
    app = FastAPI()
    app.include_router(agent_gateway.router)

    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as disconnect:
            with client.websocket_connect("/agent/v1/ws/observer-1"):
                pass

    assert disconnect.value.code == 1008


def test_agent_gateway_persists_events_and_enforces_revocation(monkeypatch):
    agent = _registered_agent()
    event_store = EventStore()

    async def get_agent(_agent_id):
        return agent

    monkeypatch.setattr(agent_gateway, "_get_agent", get_agent)
    monkeypatch.setattr(agent_gateway, "REVOCATION_POLL_SECONDS", 0.01)
    monkeypatch.setattr(message_queue, "redis_client", event_store)
    app = FastAPI()
    app.add_middleware(InjectTLSCertificate, certificate=TEST_CERTIFICATE)
    app.include_router(agent_gateway.router)

    with TestClient(app) as client:
        with client.websocket_connect("/agent/v1/ws/observer-1") as websocket:
            websocket.send_json({
                "stream": "obs:discovery",
                "payload": {"event": "snapshot"},
            })
            assert websocket.receive_json()["status"] == "received"
            assert event_store.events[0][0] == "obs:discovery"
            assert json.loads(event_store.events[0][1]["payload"]) == {"event": "snapshot"}

            agent.status = "revoked"
            with pytest.raises(WebSocketDisconnect) as disconnect:
                websocket.receive_text()

    assert disconnect.value.code == 1008
