import os
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from api_gateway.endpoints.auth import AuthUser, get_current_user
from api_gateway.endpoints import alerts, detection_rules, network, threat_feeds


class FakeRedis:
    def __init__(self):
        self.hashes = {}

    async def hvals(self, name):
        return list(self.hashes.get(name, {}).values())

    async def hget(self, name, key):
        return self.hashes.get(name, {}).get(key)

    async def hset(self, name, key, value):
        self.hashes.setdefault(name, {})[key] = value
        return 1


def _app():
    app = FastAPI()
    app.include_router(network.router, prefix="/api/v1")
    app.include_router(threat_feeds.router, prefix="/api/v1")
    app.include_router(detection_rules.router, prefix="/api/v1")
    app.include_router(alerts.router, prefix="/api/v1")
    return app


def _as_role(client, role):
    client.app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid=f"uid-{role}", email=f"{role}@netverse.local", role=role
    )


def test_socket_process_and_flow_observability(monkeypatch):
    client = TestClient(_app())
    _as_role(client, "viewer")
    monkeypatch.setattr(network.psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(network.psutil, "process_iter", lambda attrs: [])
    monkeypatch.setattr(network.message_queue, "redis_client", FakeRedis())

    sockets = client.get("/api/v1/network/sockets")
    processes = client.get("/api/v1/network/processes")
    flows = client.get("/api/v1/network/flows")
    assert sockets.status_code == 200
    assert sockets.json()["privilege_state"] in ("full", "limited", "unavailable")
    assert sockets.json()["source"] == "kernel_net_connections"
    assert processes.status_code == 200
    assert processes.json()["source"] == "kernel_process_table"
    assert processes.json()["privilege_state"] in ("full", "limited")
    assert flows.status_code == 200
    assert flows.json()["availability"] == "empty"
    assert flows.json()["count"] == 0


def test_flow_aggregation_and_protocol_metadata():
    result = network.aggregate_flows([
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "source_port": 1234,
         "dest_port": 443, "protocol": "TCP", "length": 100,
         "timestamp": "2026-01-01T00:00:00+00:00", "flags": ["SYN"]},
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "source_port": 1234,
         "dest_port": 443, "protocol": "TCP", "length": 50,
         "timestamp": "2026-01-01T00:01:00+00:00", "flags": ["ACK"]},
    ])
    assert result["count"] == 1
    flow = result["flows"][0]
    assert flow["packets"] == 2
    assert flow["bytes"] == 150
    assert flow["protocol_metadata"]["protocol"] == "TCP"
    assert "evidence_id" in flow


def test_threat_feed_parser_and_matching():
    parsed = threat_feeds.parse_threat_feed(
        b"# comment\n192.0.2.10\nbad.example\n2001:db8::/64\n"
    )
    assert parsed["indicator_count"] == 3
    assert threat_feeds._indicator_matches(
        {"type": "ip", "value": "192.0.2.10"},
        {"type": "ip", "value": "192.0.2.10"},
    )
    assert threat_feeds._indicator_matches(
        {"type": "cidr", "value": "192.0.2.0/24"},
        {"type": "ip", "value": "192.0.2.10"},
    )


def test_detection_rule_versioning_and_alert_lifecycle(monkeypatch):
    client = TestClient(_app())
    _as_role(client, "analyst")
    redis = FakeRedis()
    monkeypatch.setattr(detection_rules.message_queue, "redis_client", redis)
    monkeypatch.setattr(alerts.message_queue, "redis_client", redis)

    created = client.post("/api/v1/detection-rules", json={
        "rule_id": "beacon-1",
        "name": "Periodic beacon",
        "severity": "high",
        "confidence": 0.87,
        "correlation": {"enabled": True, "threshold": 5, "window_seconds": 300},
    })
    assert created.status_code == 201
    assert created.json()["rule_version"] == "1"

    updated = client.patch("/api/v1/detection-rules/beacon-1", json={
        "false_positive_notes": "Exclude internal scanners",
        "suppression": {"enabled": True, "reason": "approved maintenance"},
    })
    assert updated.status_code == 200
    assert updated.json()["rule_version"] == "2"
    assert updated.json()["false_positive_notes"] == "Exclude internal scanners"

    alert = client.post("/api/v1/alerts", json={
        "title": "Beacon detected",
        "severity": "high",
        "confidence": 0.9,
        "rule_id": "beacon-1",
        "rule_version": "2",
    })
    assert alert.status_code == 201
    alert_id = alert.json()["alert_id"]
    lifecycle = client.patch(f"/api/v1/alerts/{alert_id}", json={
        "status": "suppressed",
        "suppression": {"enabled": True, "reason": "approved maintenance"},
    })
    assert lifecycle.status_code == 200
    assert lifecycle.json()["status"] == "suppressed"
    assert "evidence_id" in lifecycle.json()
