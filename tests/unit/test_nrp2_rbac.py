import sys
from pathlib import Path

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api_gateway.endpoints.auth import (
    AuthUser, require_network_agent_manage, require_network_capture_operate,
    require_network_diagnose, require_platform_govern, require_security_operate,
    require_capability,
)
from api_gateway.rbac import Capability, ROLE_CAPABILITIES, Role, capabilities_for


def _user(role: Role) -> AuthUser:
    return AuthUser(uid=f"u-{role.value}", email=f"{role.value}@netverse.io", role=role.value)


def test_registry_defines_exactly_five_roles_and_explicit_grants():
    assert set(ROLE_CAPABILITIES) == set(Role)
    assert Capability.PLATFORM_GOVERN not in capabilities_for(Role.NETWORK_ADMINISTRATOR.value)
    assert Capability.SECURITY_OPERATE not in capabilities_for(Role.NETWORK_ADMINISTRATOR.value)
    assert Capability.NETWORK_CAPTURE_OPERATE not in capabilities_for(Role.NETWORK_ANALYST.value)
    assert Capability.ENFORCEMENT_PROPOSE not in capabilities_for(Role.NETWORK_ANALYST.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("role", list(Role))
async def test_admin_capabilities_are_not_inherited_by_other_roles(role: Role):
    dependency = require_capability(Capability.PLATFORM_GOVERN)
    if role is Role.ADMIN:
        assert (await dependency(current_user=_user(role))).role == role.value
    else:
        with pytest.raises(HTTPException, match="required capability") as exc:
            await dependency(current_user=_user(role))
        assert exc.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "capability"),
    [
        (Role.ADMIN, Capability.PROXY_OPERATE),
        (Role.SECURITY_ANALYST, Capability.SECURITY_OPERATE),
        (Role.NETWORK_ADMINISTRATOR, Capability.NETWORK_CAPTURE_OPERATE),
        (Role.NETWORK_ANALYST, Capability.NETWORK_DIAGNOSE),
        (Role.VIEWER, Capability.NETWORK_OBSERVE),
    ],
)
async def test_each_role_has_an_authorized_operation(role: Role, capability: Capability):
    user = await require_capability(capability)(current_user=_user(role))
    assert user.role == role.value


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "capability"),
    [
        (Role.SECURITY_ANALYST, Capability.NETWORK_CAPTURE_OPERATE),
        (Role.NETWORK_ADMINISTRATOR, Capability.PLATFORM_GOVERN),
        (Role.NETWORK_ADMINISTRATOR, Capability.ENFORCEMENT_PROPOSE),
        (Role.NETWORK_ANALYST, Capability.NETWORK_CAPTURE_OPERATE),
        (Role.NETWORK_ANALYST, Capability.SECURITY_OPERATE),
        (Role.VIEWER, Capability.NETWORK_DIAGNOSE),
    ],
)
async def test_forbidden_cross_domain_operations_are_denied(role: Role, capability: Capability):
    with pytest.raises(HTTPException, match="required capability") as exc:
        await require_capability(capability)(current_user=_user(role))
    assert exc.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("dependency", "permitted", "forbidden"),
    [
        (require_platform_govern, Role.ADMIN, Role.NETWORK_ADMINISTRATOR),
        (require_security_operate, Role.SECURITY_ANALYST, Role.NETWORK_ANALYST),
        (require_network_capture_operate, Role.NETWORK_ADMINISTRATOR, Role.NETWORK_ANALYST),
        (require_network_agent_manage, Role.NETWORK_ADMINISTRATOR, Role.SECURITY_ANALYST),
        (require_network_diagnose, Role.NETWORK_ANALYST, Role.VIEWER),
    ],
)
async def test_endpoint_dependencies_allow_and_deny_expected_roles(dependency, permitted: Role, forbidden: Role):
    assert (await dependency(current_user=_user(permitted))).role == permitted.value
    with pytest.raises(HTTPException) as exc:
        await dependency(current_user=_user(forbidden))
    assert exc.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "capability"),
    [
        # Existing three-role behavior: viewer-level network/security reads.
        (Role.ADMIN, Capability.NETWORK_OBSERVE),
        (Role.SECURITY_ANALYST, Capability.NETWORK_OBSERVE),
        (Role.VIEWER, Capability.NETWORK_OBSERVE),
        (Role.ADMIN, Capability.SECURITY_OBSERVE),
        (Role.SECURITY_ANALYST, Capability.SECURITY_OPERATE),
        (Role.VIEWER, Capability.SECURITY_OBSERVE),
    ],
)
async def test_existing_role_permissions_are_preserved(role: Role, capability: Capability):
    assert (await require_capability(capability)(current_user=_user(role))).role == role.value
