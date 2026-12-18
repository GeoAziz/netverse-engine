import os
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from api_gateway.endpoints import logs
from api_gateway.endpoints.auth import AuthUser, get_current_user


@pytest.fixture
def client(monkeypatch):
    app = FastAPI()
    app.include_router(logs.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid="history-viewer", email="viewer@netverse.local", role="viewer"
    )
    return TestClient(app)


def test_history_query_returns_bounded_provenance(client, monkeypatch):
    observed = {}

    def query_network_logs(**kwargs):
        observed.update(kwargs)
        return [{
            "id": "log-1",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "protocol": "TCP",
            "source_ip": "192.0.2.10",
            "dest_ip": "198.51.100.10",
        }]

    monkeypatch.setattr(logs.influxdb_service, "query_network_logs", query_network_logs)
    response = client.get(
        "/api/v1/logs/history",
        params={
            "start_time": "2026-01-01T00:00:00Z",
            "end_time": "2026-01-02T00:00:00Z",
            "protocol": "tcp",
            "source_ip": "192.0.2.10",
            "limit": 25,
            "offset": 10,
        },
    )

    assert response.status_code == 200
    assert response.json()["source"] == "influxdb"
    assert response.json()["pagination"] == {"limit": 25, "offset": 10, "returned": 1}
    assert observed["limit"] == 25
    assert observed["offset"] == 10
    assert observed["protocol_filter"] == "tcp"


def test_history_rejects_unbounded_or_ambiguous_time_ranges(client):
    assert client.get(
        "/api/v1/logs/history",
        params={"start_time": "2026-01-01T00:00:00", "end_time": "2026-01-02T00:00:00Z"},
    ).status_code == 400
    assert client.get(
        "/api/v1/logs/history",
        params={"start_time": "2025-01-01T00:00:00Z", "end_time": "2026-01-02T00:00:00Z"},
    ).status_code == 400


def test_history_storage_failure_is_not_an_empty_success(client, monkeypatch):
    def fail(**_kwargs):
        raise RuntimeError("InfluxDB unavailable")

    monkeypatch.setattr(logs.influxdb_service, "query_network_logs", fail)
    response = client.get("/api/v1/logs/history")
    assert response.status_code == 503
    assert response.json()["detail"] == "Historical storage is unavailable"
