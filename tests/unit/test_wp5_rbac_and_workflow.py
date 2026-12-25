import sys
from pathlib import Path
import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api_gateway.endpoints.auth import AuthUser, require_platform_govern


@pytest.mark.asyncio
async def test_platform_governance_rejects_non_admin_existing_roles():
    for role in ("analyst", "viewer"):
        with pytest.raises(HTTPException) as exc:
            await require_platform_govern(current_user=AuthUser(uid=f"u-{role}", email=f"{role}@netverse.io", role=role))
        assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_platform_governance_allows_admin():
    user = await require_platform_govern(current_user=AuthUser(uid="u-admin", email="admin@netverse.io", role="admin"))
    assert user.role == "admin"
