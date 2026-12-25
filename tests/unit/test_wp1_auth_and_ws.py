import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api_gateway.endpoints.auth import get_current_user, create_ws_ticket, AuthUser
from api_gateway.endpoints.websockets import authenticate_websocket


@pytest.mark.asyncio
async def test_get_current_user_side_effect_free_unprovisioned():
    with patch("api_gateway.endpoints.auth.auth") as mock_auth, patch(
        "api_gateway.endpoints.auth.firestore"
    ) as mock_fs:
        mock_auth.RevokedIdTokenError = type("RevokedIdTokenError", (Exception,), {})
        mock_auth.InvalidIdTokenError = type("InvalidIdTokenError", (Exception,), {})
        mock_auth.verify_id_token.return_value = {"uid": "u1", "email": "new@netverse.io"}
        with pytest.raises(HTTPException) as exc:
            await get_current_user(token="fake-jwt")
        assert exc.value.status_code == 403
        mock_auth.set_custom_user_claims.assert_not_called()
        mock_fs.client.assert_not_called()


@pytest.mark.asyncio
async def test_get_current_user_provisioned_roles():
    with patch("api_gateway.endpoints.auth.auth") as mock_auth:
        for role in ("admin", "analyst", "network_admin", "network_analyst", "viewer"):
            mock_auth.verify_id_token.return_value = {
                "uid": f"u-{role}",
                "email": f"{role}@netverse.io",
                "role": role,
            }
            user = await get_current_user(token="fake-jwt")
            assert user.role == role


@pytest.mark.asyncio
async def test_ws_ticket_single_use_and_audience_binding():
    fake_redis = AsyncMock()
    stored = {}

    async def fake_set(key, val, ex=None):
        stored[key] = val

    async def fake_getdel(key):
        return stored.pop(key, None)

    fake_redis.set.side_effect = fake_set
    fake_redis.getdel.side_effect = fake_getdel

    with patch("services.message_queue.message_queue") as mock_mq:
        mock_mq.redis_client = fake_redis
        res = await create_ws_ticket(
            audience="ws:logs:network",
            current_user=AuthUser(uid="u1", email="a@b.com", role="analyst"),
        )
        ticket = res["ticket"]
        ws = AsyncMock()

        # 1. Audience mismatch rejected
        with pytest.raises(HTTPException) as exc:
            await authenticate_websocket(ws, ticket=ticket, expected_audience="ws:system:status")
        assert exc.value.status_code == 4003

        # 2. Replay rejected (already consumed by GETDEL)
        with pytest.raises(HTTPException) as exc2:
            await authenticate_websocket(ws, ticket=ticket, expected_audience="ws:logs:network")
        assert exc2.value.status_code == 4003
