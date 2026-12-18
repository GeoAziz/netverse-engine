import asyncio
import json
import os
import socket
import sys
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../netverse-obs")))

from api_gateway.endpoints import devices, network
from api_gateway.endpoints.auth import AuthUser, get_current_user
import main as obs_main
import tracer
import discovery


class FakeRedis:
    def __init__(self):
        self.hashes = {}
        self.streams = {}
        self.channels = []
        self.acked = []
        self.rate_counts = {}
        self.values = {}

    async def hvals(self, name):
        return list(self.hashes.get(name, {}).values())

    async def hget(self, name, key):
        return self.hashes.get(name, {}).get(key)

    async def hset(self, name, key, value):
        self.hashes.setdefault(name, {})[key] = value
        return 1

    async def hdel(self, name, key):
        self.hashes.get(name, {}).pop(key, None)

    async def eval(self, script, _numkeys, *args):
        if script == obs_main.RELEASE_TRACE_LOCK_SCRIPT:
            key, token = args
            if self.values.get(key) == token:
                del self.values[key]
                return 1
            return 0
        key, _window = args
        self.rate_counts[key] = self.rate_counts.get(key, 0) + 1
        return self.rate_counts[key]

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.values:
            return None
        self.values[key] = value
        return True

    async def xadd(self, name, fields, **kwargs):
        entries = self.streams.setdefault(name, [])
        entry_id = f"{len(entries) + 1}-0"
        entries.append((entry_id, fields))
        return entry_id

    async def publish(self, channel, payload):
        self.channels.append((channel, payload))
        return 1

    async def xack(self, stream, group, message_id):
        self.acked.append(message_id)
        return 1

    def pipeline(self, transaction=True):
        return FakePipeline(self)

    async def xgroup_create(self, stream, group, **kwargs):
        self.created_group = (stream, group, kwargs)

    async def xreadgroup(self, group, consumer, streams, **kwargs):
        self.read_group = (group, consumer, streams, kwargs)
        self.stop_event.set()
        return []


class FakePipeline:
    def __init__(self, client):
        self.client = client
        self.actions = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    def hset(self, name, key, value):
        self.actions.append(("hset", name, key, value))
        return self

    def xadd(self, name, fields, **kwargs):
        self.actions.append(("xadd", name, fields, kwargs))
        return self

    async def execute(self):
        results = []
        for action in self.actions:
            if action[0] == "hset":
                _, name, key, value = action
                results.append(await self.client.hset(name, key, value))
            else:
                _, name, fields, kwargs = action
                results.append(await self.client.xadd(name, fields, **kwargs))
        return results


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("OBS_COMMAND_SECRET_CURRENT", "test-secret-key")
    monkeypatch.setenv("OBS_ALLOWED_NETWORKS", "8.8.8.8/32")
    monkeypatch.setattr(obs_main, "SECRET_CURRENT", "test-secret-key")
    monkeypatch.setattr(network.message_queue, "redis_client", FakeRedis())
    app = FastAPI()
    app.include_router(devices.router, prefix="/api/v1")
    app.include_router(network.router, prefix="/api/v1")
    return TestClient(app)


def _as_role(client: TestClient, role: str, uid: str = None):
    uid = uid or f"uid-{role}"
    client.app.dependency_overrides[get_current_user] = lambda: AuthUser(
        uid=uid, email=f"{role}@netverse.local", role=role
    )


def test_devices_empty_without_mock_fallback(client: TestClient):
    assert client.get("/api/v1/devices").status_code == 401
    _as_role(client, "viewer")
    response = client.get("/api/v1/devices")
    assert response.status_code == 200
    assert response.json()["devices"] == []
    assert response.json()["availability"] == "empty"
    assert client.get("/api/v1/devices/nonexistent").status_code == 404


def test_devices_reports_unavailable_registry_without_mock_fallback(client: TestClient):
    _as_role(client, "viewer")
    network.message_queue.redis_client = None

    response = client.get("/api/v1/devices")

    assert response.status_code == 200
    assert response.json()["devices"] == []
    assert response.json()["availability"] == "unavailable"


def test_trace_commands_are_signed_and_trace_state_is_redis_backed(client: TestClient):
    _as_role(client, "analyst", uid="analyst-1")
    response = client.post(
        "/api/v1/network/trace",
        json={"destination": "8.8.8.8", "protocol": "icmp"},
    )
    assert response.status_code == 202
    trace_id = response.json()["trace_id"]
    redis_client = network.message_queue.redis_client
    stored = redis_client.hashes["obs:traces"][trace_id]
    assert json.loads(stored)["status"] == "queued"
    command = json.loads(redis_client.streams["obs:commands"][0][1]["payload"])
    assert command["action"] == "start_trace"
    assert obs_main.verify_command_signature(command)
    assert not hasattr(network, "_TRACES")

    assert client.get(f"/api/v1/network/trace/{trace_id}").status_code == 200


def test_trace_endpoint_requires_command_secret(client: TestClient, monkeypatch):
    _as_role(client, "analyst")
    monkeypatch.delenv("OBS_COMMAND_SECRET_CURRENT")
    response = client.post("/api/v1/network/trace", json={"destination": "8.8.8.8"})
    assert response.status_code == 503
    assert not network.message_queue.redis_client.hashes.get("obs:traces")


def test_trace_destination_allowlist_is_enforced(client: TestClient):
    _as_role(client, "analyst")
    assert client.post("/api/v1/network/trace", json={"destination": "1.1.1.1"}).status_code == 400
    assert client.post("/api/v1/network/trace", json={"destination": "127.0.0.1"}).status_code == 400


def test_concurrent_trace_limit_uses_persisted_records(client: TestClient):
    _as_role(client, "analyst", uid="analyst-1")
    trace_ids = []
    for _ in range(3):
        response = client.post("/api/v1/network/trace", json={"destination": "8.8.8.8"})
        assert response.status_code == 202
        trace_ids.append(response.json()["trace_id"])
    assert client.post("/api/v1/network/trace", json={"destination": "8.8.8.8"}).status_code == 429


def test_trace_rate_limit_is_per_user_per_minute(client: TestClient, monkeypatch):
    _as_role(client, "analyst", uid="rate-limited-user")
    monkeypatch.setattr(
        network, "time", SimpleNamespace(time=lambda: 1_700_000_000)
    )
    for _ in range(10):
        response = client.post("/api/v1/network/trace", json={"destination": "8.8.8.8"})
        assert response.status_code == 202
        assert client.delete(
            f"/api/v1/network/trace/{response.json()['trace_id']}"
        ).status_code == 200
    assert client.post(
        "/api/v1/network/trace", json={"destination": "8.8.8.8"}
    ).status_code == 429


def test_owner_and_admin_authorization_for_trace_state(client: TestClient):
    _as_role(client, "analyst", uid="analyst-1")
    response = client.post("/api/v1/network/trace", json={"destination": "8.8.8.8"})
    trace_id = response.json()["trace_id"]
    assert client.get(f"/api/v1/network/trace/{trace_id}").status_code == 200

    _as_role(client, "analyst", uid="analyst-2")
    assert client.get(f"/api/v1/network/trace/{trace_id}").status_code == 403
    assert client.delete(f"/api/v1/network/trace/{trace_id}").status_code == 403

    _as_role(client, "admin")
    cancelled = client.delete(f"/api/v1/network/trace/{trace_id}")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    commands = [
        json.loads(fields["payload"])
        for _, fields in network.message_queue.redis_client.streams["obs:commands"]
    ]
    assert commands[-1]["action"] == "cancel_trace"
    assert obs_main.verify_command_signature(commands[-1])


def test_sidecar_rejects_missing_or_invalid_command_hmac(monkeypatch):
    client = FakeRedis()
    active = {}
    command = {
        "command_id": "unsigned",
        "action": "start_trace",
        "trace_id": "trace-1",
        "resolved_ip": "8.8.8.8",
        "expires_at": "2099-01-01T00:00:00+00:00",
    }

    monkeypatch.setattr(obs_main, "SECRET_CURRENT", "")
    monkeypatch.setattr(obs_main, "SECRET_PREVIOUS", "")
    asyncio.run(obs_main.process_command(
        client, "1-0", {"payload": json.dumps(command)}, active
    ))
    assert client.acked == ["1-0"]
    assert active == {}


def test_stream_consumer_creates_durable_group_and_reads_commands():
    client = FakeRedis()
    stop_event = asyncio.Event()
    client.stop_event = stop_event
    asyncio.run(obs_main.consume_commands(client, stop_event))
    assert client.created_group[0:2] == ("obs:commands", "obs:commands")
    assert client.created_group[2]["mkstream"] is True
    assert client.read_group[2] == {"obs:commands": ">"}


def test_sidecar_publishes_heartbeat_and_real_discovery_records(monkeypatch):
    client = FakeRedis()
    monkeypatch.setattr(obs_main, "discovery_snapshot", lambda: {
        "observed_at": "2026-01-01T00:00:00+00:00",
        "interfaces": [{"name": "eth-test", "ipv4": "192.168.1.2"}],
    })
    monkeypatch.setattr(obs_main, "discover_neighbors", lambda: [
        {"device_id": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.3"}
    ])
    stop_event = asyncio.Event()

    async def run_once():
        task = asyncio.create_task(obs_main._discover_forever(client, stop_event))
        await asyncio.sleep(0)
        stop_event.set()
        await task

    asyncio.run(run_once())
    assert "eth-test" in client.hashes["obs:interfaces"]
    assert "aa:bb:cc:dd:ee:ff" in client.hashes["obs:devices"]
    assert json.loads(client.hashes["obs:agents"][obs_main.AGENT_ID])["status"] == "online"


def test_discovery_reports_actual_ipv4_and_ipv6_prefixes(monkeypatch):
    import psutil

    addresses = {
        "eth-test": [
            SimpleNamespace(
                family=socket.AF_INET,
                address="192.168.10.12",
                netmask="255.255.255.0",
            ),
            SimpleNamespace(
                family=socket.AF_INET6,
                address="2001:db8:10::12",
                netmask="ffff:ffff:ffff:ffff::",
            ),
        ]
    }
    monkeypatch.setattr(psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(
        psutil, "net_if_stats", lambda: {"eth-test": SimpleNamespace(isup=True)}
    )

    record = discovery.discover_interfaces()[0]

    assert record["ipv4_network"] == "192.168.10.0/24"
    assert record["ipv6_network"] == "2001:db8:10::/64"


def test_sidecar_cancellation_signals_running_trace_and_acks_on_completion(monkeypatch):
    client = FakeRedis()
    trace_id = "trace-cancel"
    client.hashes["obs:traces"] = {
        trace_id: json.dumps({"trace_id": trace_id, "status": "queued", "hops": []})
    }
    monkeypatch.setattr(obs_main, "SECRET_CURRENT", "test-secret-key")
    monkeypatch.setenv("OBS_ALLOWED_NETWORKS", "8.8.8.8/32")
    monkeypatch.setattr(obs_main, "has_cap_net_raw", lambda: True)

    async def wait_for_cancel(command, redis_client, cancel_event):
        await cancel_event.wait()
        return {"trace_id": trace_id}

    monkeypatch.setattr(obs_main, "run_trace", wait_for_cancel)
    start_command = {
        "command_id": "start",
        "action": "start_trace",
        "trace_id": trace_id,
        "resolved_ip": "8.8.8.8",
        "protocol": "icmp",
        "expires_at": "2099-01-01T00:00:00+00:00",
    }
    cancel_command = {
        "command_id": "cancel",
        "action": "cancel_trace",
        "trace_id": trace_id,
        "expires_at": "2099-01-01T00:00:00+00:00",
    }

    def sign(command):
        import hashlib
        import hmac

        payload = json.dumps(command, sort_keys=True, separators=(",", ":")).encode()
        return {**command, "signature": hmac.new(
            b"test-secret-key", payload, hashlib.sha256
        ).hexdigest()}

    async def exercise():
        active = {}
        await obs_main.process_command(
            client, "1-0", {"payload": json.dumps(sign(start_command))}, active
        )
        await asyncio.sleep(0)
        await obs_main.process_command(
            client, "2-0", {"payload": json.dumps(sign(cancel_command))}, active
        )
        await asyncio.gather(*(entry["task"] for entry in active.values()))
        assert client.acked == ["2-0", "1-0"]

    asyncio.run(exercise())


def test_reclaimed_trace_command_cannot_execute_concurrently(monkeypatch):
    client = FakeRedis()
    trace_id = "trace-reclaimed"
    client.hashes["obs:traces"] = {
        trace_id: json.dumps({"trace_id": trace_id, "status": "queued", "hops": []})
    }
    monkeypatch.setattr(obs_main, "SECRET_CURRENT", "test-secret-key")
    monkeypatch.setenv("OBS_ALLOWED_NETWORKS", "8.8.8.8/32")
    monkeypatch.setattr(obs_main, "has_cap_net_raw", lambda: True)
    calls = 0

    async def wait_for_completion(command, redis_client, cancel_event):
        nonlocal calls
        calls += 1
        await completion.wait()
        trace = json.loads(await redis_client.hget("obs:traces", trace_id))
        trace["status"] = "completed"
        await redis_client.hset("obs:traces", trace_id, json.dumps(trace))

    def sign(command):
        import hashlib
        import hmac

        payload = json.dumps(command, sort_keys=True, separators=(",", ":")).encode()
        return {**command, "signature": hmac.new(
            b"test-secret-key", payload, hashlib.sha256
        ).hexdigest()}

    monkeypatch.setattr(obs_main, "run_trace", wait_for_completion)
    completion = asyncio.Event()
    command = {
        "command_id": "start",
        "action": "start_trace",
        "trace_id": trace_id,
        "resolved_ip": "8.8.8.8",
        "protocol": "icmp",
        "expires_at": "2099-01-01T00:00:00+00:00",
    }

    async def exercise():
        first_active = {}
        second_active = {}
        payload = {"payload": json.dumps(sign(command))}
        await obs_main.process_command(client, "1-0", payload, first_active)
        await asyncio.sleep(0)
        await obs_main.process_command(client, "1-0", payload, second_active)
        assert calls == 1
        assert client.acked == []

        completion.set()
        await asyncio.gather(*(entry["task"] for entry in first_active.values()))
        assert client.acked == ["1-0"]
        assert f"obs:trace_locks:{trace_id}" not in client.values

        await obs_main.process_command(client, "1-0", payload, second_active)
        assert calls == 1
        assert client.acked == ["1-0", "1-0"]

    asyncio.run(exercise())


def test_tracer_does_not_replace_probe_failures_with_simulated_hops(monkeypatch):
    redis_client = FakeRedis()
    redis_client.hashes["obs:traces"] = {
        "trace-1": json.dumps({"trace_id": "trace-1", "status": "queued", "hops": []})
    }
    command = {
        "trace_id": "trace-1",
        "resolved_ip": "8.8.8.8",
        "protocol": "icmp",
        "max_hops": 1,
        "timeout_ms": 100,
    }

    def fail_probe(*args):
        raise RuntimeError("raw socket unavailable")

    monkeypatch.setattr(tracer, "_send_probe", fail_probe)
    with pytest.raises(RuntimeError, match="raw socket unavailable"):
        asyncio.run(tracer.run_trace(command, redis_client, asyncio.Event()))
    assert not redis_client.streams.get("obs:trace_hops")
    assert json.loads(redis_client.hashes["obs:traces"]["trace-1"])["status"] == "running"


def test_tracer_persists_real_hop_updates_to_stream_and_websocket(monkeypatch):
    redis_client = FakeRedis()
    redis_client.hashes["obs:traces"] = {
        "trace-1": json.dumps({"trace_id": "trace-1", "status": "queued", "hops": []})
    }
    monkeypatch.setattr(tracer, "_send_probe", lambda *_args: {
        "ip": "8.8.8.8",
        "rtt_ms": 3.25,
        "reached": True,
        "unreachable": False,
    })
    result = asyncio.run(tracer.run_trace({
        "trace_id": "trace-1",
        "resolved_ip": "8.8.8.8",
        "protocol": "icmp",
        "max_hops": 3,
        "timeout_ms": 500,
    }, redis_client, asyncio.Event()))

    assert result["status"] == "completed"
    assert len(result["hops"]) == 1
    assert result["hops"][0]["ip"] == "8.8.8.8"
    assert len(redis_client.streams["obs:trace_hops"]) == 2
    assert all(channel == "ws:trace_updates" for channel, _ in redis_client.channels)


def test_tracer_resumes_from_persisted_hops_after_worker_restart(monkeypatch):
    redis_client = FakeRedis()
    existing_hop = {
        "hop_number": 1,
        "ip": "192.168.1.1",
        "rtts_ms": [1.0],
        "probes_sent": 1,
        "responses_received": 1,
        "timeouts": 0,
        "probe_timeout_pct": 0.0,
        "probe_status": "responded",
        "destination_reachable": False,
        "measurement_confidence": "high",
        "geo_representation": "unknown",
    }
    redis_client.hashes["obs:traces"] = {
        "trace-1": json.dumps({
            "trace_id": "trace-1",
            "status": "running",
            "hops": [existing_hop],
        })
    }
    probed_hops = []

    def fake_probe(_destination, _protocol, ttl, _timeout):
        probed_hops.append(ttl)
        return {
            "ip": "8.8.8.8",
            "rtt_ms": 3.25,
            "reached": True,
            "unreachable": False,
        }

    monkeypatch.setattr(tracer, "_send_probe", fake_probe)
    result = asyncio.run(tracer.run_trace({
        "trace_id": "trace-1",
        "resolved_ip": "8.8.8.8",
        "protocol": "icmp",
        "max_hops": 3,
        "timeout_ms": 500,
    }, redis_client, asyncio.Event()))

    assert [hop["hop_number"] for hop in result["hops"]] == [1, 2]
    assert probed_hops == [2, 2, 2]
