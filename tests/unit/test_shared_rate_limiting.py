import os
import sys
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from api_gateway.endpoints import control, proxy
from api_gateway.endpoints.auth import AuthUser, get_current_user
from services import rate_limiter


class FakeRedis:
    def __init__(self):
        self.rate_counts = {}

    async def eval(self, _script, _numkeys, key, _window_seconds):
        self.rate_counts[key] = self.rate_counts.get(key, 0) + 1
        return self.rate_counts[key]


@pytest.fixture
def client(monkeypatch):
    redis_client = FakeRedis()
    monkeypatch.setattr(rate_limiter.message_queue, "redis_client", redis_client)
    app = FastAPI()
    app.include_router(control.router, prefix="/api/v1")
    app.include_router(proxy.router, prefix="/api/v1")
    return TestClient(app), redis_client


def _as_role(client: TestClient, role: str):
    client.app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid=f"test-{role}", email=f"{role}@netverse.local", role=role
    )


def test_control_rate_limit_is_redis_backed(client, monkeypatch):
    test_client, redis_client = client
    _as_role(test_client, "analyst")
    from services.enforcement_service import enforcement_service

    monkeypatch.setattr(
        enforcement_service,
        "submit",
        lambda **_kwargs: SimpleNamespace(action_id="action", approval_id="approval"),
    )

    for _ in range(5):
        response = test_client.post(
            "/api/v1/control/block-ip", json={"ip": "8.8.8.8"}
        )
        assert response.status_code == 200

    response = test_client.post("/api/v1/control/block-ip", json={"ip": "8.8.8.8"})

    assert response.status_code == 429
    assert redis_client.rate_counts["api:rate_limit:control:testclient"] == 6
    assert not hasattr(control, "RATE_LIMIT")


def test_proxy_rate_limit_is_redis_backed(client, monkeypatch):
    test_client, redis_client = client
    _as_role(test_client, "admin")
    monkeypatch.setattr(proxy.proxy_engine, "start_background", lambda: True)

    for _ in range(5):
        assert test_client.post("/api/v1/proxy/start").status_code == 200

    response = test_client.post("/api/v1/proxy/start")

    assert response.status_code == 429
    assert redis_client.rate_counts["api:rate_limit:proxy:testclient"] == 6
    assert not hasattr(proxy, "RATE_LIMIT")


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("/api/v1/control/block-ip", "analyst"),
        ("/api/v1/proxy/start", "admin"),
    ],
)
def test_rate_limited_routes_fail_closed_when_redis_is_unavailable(
    client, monkeypatch, path, role
):
    test_client, _ = client
    _as_role(test_client, role)
    monkeypatch.setattr(rate_limiter.message_queue, "redis_client", None)
    payload = {"ip": "8.8.8.8"} if path.endswith("block-ip") else None

    response = test_client.post(path, json=payload)

    assert response.status_code == 503
    assert response.json() == {"detail": "Rate limiting is unavailable"}
