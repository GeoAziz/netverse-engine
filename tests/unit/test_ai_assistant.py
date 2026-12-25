import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api_gateway.endpoints import ai_assistant
from api_gateway.endpoints.auth import AuthUser, get_current_user
from services.gemini import GeminiNotConfiguredError, GeminiProviderError


class FakeRedis:
    def __init__(self, traces=None):
        self.traces = traces or {}

    async def hget(self, key, evidence_id):
        assert key == "obs:traces"
        return self.traces.get(evidence_id)


def _client(uid="viewer-1", role="analyst"):
    app = FastAPI()
    app.include_router(ai_assistant.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid=uid, email=f"{uid}@netverse.local", role=role
    )
    return TestClient(app)


def _trace(requested_by="viewer-1"):
    return json.dumps({
        "trace_id": "trace-1",
        "destination": "192.168.10.5",
        "resolved_ip": "192.168.10.5",
        "protocol": "icmp",
        "status": "completed",
        "requested_by": requested_by,
        "created_at": "2026-01-01T00:00:00+00:00",
        "hops": [{"ip": "192.168.10.1"}],
    })


def test_ai_assistant_sends_only_owned_trace_summary(monkeypatch):
    redis_client = FakeRedis({"trace-1": _trace()})
    monkeypatch.setattr(ai_assistant.message_queue, "redis_client", redis_client)
    calls = []

    async def generate(question, evidence):
        calls.append((question, evidence))
        return "The trace completed [trace-1]."

    monkeypatch.setattr(ai_assistant, "generate_answer", generate)
    response = _client().post(
        "/api/v1/ai/assistant/query",
        json={
            "question": "Summarize this trace",
            "evidence_ids": ["trace-1"],
        },
    )

    assert response.status_code == 200
    assert response.json()["answer"] == "The trace completed [trace-1]."
    assert response.json()["network_actions_allowed"] is False
    assert calls[0][1] == [{
        "evidence_id": "trace-1",
        "source": "network_trace",
        "summary": (
            "Trace trace-1: status=completed, protocol=icmp, "
            "destination=192.168.10.5, observed_hops=1"
        ),
    }]
    assert "192.168.10.1" not in json.dumps(calls[0][1])


def test_ai_assistant_never_sends_another_users_trace(monkeypatch):
    monkeypatch.setattr(
        ai_assistant.message_queue,
        "redis_client",
        FakeRedis({"trace-1": _trace(requested_by="another-user")}),
    )
    called = False

    async def generate(_question, _evidence):
        nonlocal called
        called = True
        return "Should not run"

    monkeypatch.setattr(ai_assistant, "generate_answer", generate)
    response = _client().post(
        "/api/v1/ai/assistant/query",
        json={"question": "Summarize this trace", "evidence_ids": ["trace-1"]},
    )

    assert response.status_code == 404
    assert called is False


def test_ai_assistant_reports_missing_provider_configuration(monkeypatch):
    monkeypatch.setattr(
        ai_assistant.message_queue,
        "redis_client",
        FakeRedis({"trace-1": _trace()}),
    )

    async def generate(_question, _evidence):
        raise GeminiNotConfiguredError

    monkeypatch.setattr(ai_assistant, "generate_answer", generate)
    response = _client().post(
        "/api/v1/ai/assistant/query",
        json={"question": "Summarize this trace", "evidence_ids": ["trace-1"]},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "AI provider is not configured"


def test_ai_assistant_reports_provider_failure_without_leaking_details(monkeypatch):
    monkeypatch.setattr(
        ai_assistant.message_queue,
        "redis_client",
        FakeRedis({"trace-1": _trace()}),
    )

    async def generate(_question, _evidence):
        raise GeminiProviderError("private provider response")

    monkeypatch.setattr(ai_assistant, "generate_answer", generate)
    response = _client().post(
        "/api/v1/ai/assistant/query",
        json={"question": "Summarize this trace", "evidence_ids": ["trace-1"]},
    )

    assert response.status_code == 502
    assert response.json()["detail"] == "AI provider request failed"
    assert "private provider response" not in response.text
