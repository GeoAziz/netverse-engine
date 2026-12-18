import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api_gateway.endpoints import ai_analysis
from api_gateway.endpoints.auth import AuthUser, get_current_user


def _client():
    app = FastAPI()
    app.include_router(ai_analysis.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid="analyst-1", email="analyst@netverse.local", role="analyst"
    )
    return TestClient(app)


def test_packet_analysis_uses_sanitized_metadata_and_returns_frontend_contract(monkeypatch):
    observed = {}

    async def generate(question, evidence):
        observed["question"] = question
        observed["evidence"] = evidence
        return "Only the supplied packet metadata is available."

    monkeypatch.setattr(ai_analysis, "generate_answer", generate)
    response = _client().post(
        "/api/v1/ai-analysis/analyze-packet",
        json={
            "packet_data": {
                "protocol": "TCP",
                "sourceIp": "192.168.10.2",
                "sourcePort": 50000,
                "destIp": "192.168.10.3",
                "destPort": 443,
                "length": 1200,
                "summary": "TLS handshake",
                "target": "should-not-be-forwarded",
                "action": "should-not-be-forwarded",
            },
            "include_threat_analysis": True,
            "include_recommendations": True,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "analyzed"
    assert body["packet_summary"] == {
        "protocol": "TCP",
        "source": "192.168.10.2",
        "destination": "192.168.10.3",
        "length": 1200,
    }
    assert body["threat_analysis"]["suspicionReason"] == (
        "Only the supplied packet metadata is available."
    )
    assert body["recommendations"] == []
    assert "should-not-be-forwarded" not in str(observed["evidence"])
    assert observed["evidence"][0]["source"] == "user_supplied_packet_metadata"
    assert observed["question"]


def test_packet_analysis_rejects_empty_metadata_without_calling_provider(monkeypatch):
    called = False

    async def generate(_question, _evidence):
        nonlocal called
        called = True
        return "Unexpected"

    monkeypatch.setattr(ai_analysis, "generate_answer", generate)
    response = _client().post(
        "/api/v1/ai-analysis/analyze-packet",
        json={"packet_data": {}},
    )

    assert response.status_code == 422
    assert called is False
