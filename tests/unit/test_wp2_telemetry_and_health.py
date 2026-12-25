import json
import sys
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

sys.modules.setdefault("prometheus_client", MagicMock())

from services.network_capture import NetworkCaptureService
from api_gateway.endpoints.logs import get_network_logs
from api_gateway.endpoints.auth import AuthUser
import main as app_main


def test_capture_packet_timestamp_is_utc_aware():
    svc = NetworkCaptureService()
    pkt = MagicMock()
    pkt.summary.return_value = "Ether / IP / TCP"
    pkt.__len__.return_value = 64
    pkt.haslayer.return_value = False

    parsed = svc.process_packet(pkt)
    assert parsed is not None
    dt = datetime.fromisoformat(parsed["timestamp"])
    assert dt.tzinfo is not None
    assert dt.utcoffset().total_seconds() == 0


@pytest.mark.asyncio
async def test_health_ready_distinguishes_core_and_disabled_sensor():
    fake_redis = AsyncMock()
    fake_redis.ping.return_value = True
    fake_influx_client = MagicMock()
    fake_influx_client.ping.return_value = True

    with patch.object(app_main.fb_admin, "_apps", {"default": MagicMock()}), patch.object(
        app_main.message_queue, "redis_client", fake_redis
    ), patch("services.database.influxdb_service.client", fake_influx_client), patch.object(
        app_main.settings, "CAPTURE_ENABLED", False
    ):
        resp = await app_main.health_ready()
        assert resp.status_code == 200
        body = json.loads(resp.body)
        assert body["status"] == "ready"
        assert body["sensor"]["capture"] == "disabled"


@pytest.mark.asyncio
async def test_health_ready_returns_503_when_influx_down():
    fake_redis = AsyncMock()
    fake_redis.ping.return_value = True

    with patch.object(app_main.fb_admin, "_apps", {"default": MagicMock()}), patch.object(
        app_main.message_queue, "redis_client", fake_redis
    ), patch("services.database.influxdb_service.client", None):
        resp = await app_main.health_ready()
        assert resp.status_code == 503
        body = json.loads(resp.body)
        assert body["status"] == "degraded"
        assert body["dependencies"]["influxdb"] == "disconnected"


@pytest.mark.asyncio
async def test_logs_network_maps_runtime_error_to_503():
    with patch("api_gateway.endpoints.logs.influxdb_service") as mock_influx:
        mock_influx.query_network_logs = MagicMock(side_effect=RuntimeError("Influx unreachable"))
        with pytest.raises(HTTPException) as exc:
            await get_network_logs(
                current_user=AuthUser(uid="u1", email="a@b.com", role="viewer"),
                limit=10,
                start_time=None,
                end_time=None,
                protocol=None,
                source_ip=None,
                dest_ip=None,
            )
        assert exc.value.status_code == 503
