import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api_gateway.endpoints.auth import (
    AuthUser,
    require_network_observe,
    require_network_diagnose,
    require_network_capture_operate,
    require_proxy_operate,
)
from api_gateway.endpoints.logs import start_capture, stop_capture


ALL_ROLES = ("admin", "analyst", "network_admin", "network_analyst", "viewer")


@pytest.mark.parametrize("role", ALL_ROLES)
@pytest.mark.asyncio
async def test_network_observe_allows_all_five_roles(role):
    user = AuthUser(uid=f"u-{role}", email=f"{role}@netverse.io", role=role)
    res = await require_network_observe(current_user=user)
    assert res.role == role


@pytest.mark.parametrize(
    "role,allowed",
    [
        ("admin", True),
        ("network_admin", True),
        ("network_analyst", True),
        ("analyst", True),
        ("viewer", False),
    ],
)
@pytest.mark.asyncio
async def test_network_diagnose_matrix(role, allowed):
    user = AuthUser(uid=f"u-{role}", email=f"{role}@netverse.io", role=role)
    if allowed:
        res = await require_network_diagnose(current_user=user)
        assert res.role == role
    else:
        with pytest.raises(HTTPException) as exc:
            await require_network_diagnose(current_user=user)
        assert exc.value.status_code == 403


@pytest.mark.parametrize(
    "role,allowed",
    [
        ("admin", True),
        ("network_admin", True),
        ("network_analyst", False),
        ("analyst", False),
        ("viewer", False),
    ],
)
@pytest.mark.asyncio
async def test_network_capture_operate_matrix(role, allowed):
    user = AuthUser(uid=f"u-{role}", email=f"{role}@netverse.io", role=role)
    if allowed:
        res = await require_network_capture_operate(current_user=user)
        assert res.role == role
    else:
        with pytest.raises(HTTPException) as exc:
            await require_network_capture_operate(current_user=user)
        assert exc.value.status_code == 403


@pytest.mark.parametrize(
    "role,allowed",
    [
        ("admin", True),
        ("network_admin", False),
        ("network_analyst", False),
        ("analyst", False),
        ("viewer", False),
    ],
)
@pytest.mark.asyncio
async def test_proxy_operate_excludes_network_roles(role, allowed):
    user = AuthUser(uid=f"u-{role}", email=f"{role}@netverse.io", role=role)
    if allowed:
        res = await require_proxy_operate(current_user=user)
        assert res.role == role
    else:
        with pytest.raises(HTTPException) as exc:
            await require_proxy_operate(current_user=user)
        assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_capture_start_and_stop_for_network_admin():
    net_admin = AuthUser(uid="u-netadm", email="netadm@netverse.io", role="network_admin")
    with patch("api_gateway.endpoints.logs.network_capture") as mock_cap:
        mock_cap.is_capturing = False
        mock_cap.start_capture = AsyncMock(return_value=True)
        res_start = await start_capture(interface="eth0", current_user=net_admin)
        assert res_start["status"] in ("starting", "started", "running")

        mock_cap.is_capturing = True
        mock_cap.stop_capture = AsyncMock(return_value=True)
        res_stop = await stop_capture(current_user=net_admin)
        assert res_stop["status"] == "stopped"
