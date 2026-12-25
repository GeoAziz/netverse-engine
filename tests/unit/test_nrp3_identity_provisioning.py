import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api_gateway.endpoints.users import (
    ProvisionUserRequest,
    RoleAssignmentRequest,
    assign_user_role,
    provision_user,
)


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst", "network_admin", "network_analyst", "viewer"],
)
@pytest.mark.asyncio
async def test_assign_user_role_supports_all_five_roles_and_revokes_tokens(role):
    fake_user = MagicMock(uid="u-1", email="u1@netverse.io", custom_claims={"role": role})
    fake_doc = MagicMock()

    with patch("api_gateway.endpoints.users.auth") as mock_auth, patch(
        "api_gateway.endpoints.users.firestore"
    ) as mock_fs:
        mock_auth.get_user.return_value = fake_user
        mock_fs.client.return_value.collection.return_value.document.return_value = fake_doc

        res = await assign_user_role("u-1", RoleAssignmentRequest(role=role))
        assert res.role == role
        mock_auth.set_custom_user_claims.assert_called_once_with("u-1", {"role": role})
        mock_auth.revoke_refresh_tokens.assert_called_once_with("u-1")
        fake_doc.set.assert_called_once_with(
            {"uid": "u-1", "email": "u1@netverse.io", "role": role}, merge=True
        )


def test_role_assignment_rejects_invalid_role():
    with pytest.raises(ValidationError):
        RoleAssignmentRequest(role="superadmin")


def test_provision_user_defaults_to_viewer_never_admin():
    req = ProvisionUserRequest(uid="u-new")
    assert req.role == "viewer"


@pytest.mark.parametrize("role", ["network_admin", "network_analyst"])
@pytest.mark.asyncio
async def test_provision_user_supports_new_network_roles(role):
    fake_user = MagicMock(uid="u-net", email="net@netverse.io", custom_claims={"role": role})
    with patch("api_gateway.endpoints.users.auth") as mock_auth, patch(
        "api_gateway.endpoints.users.firestore"
    ):
        mock_auth.get_user.return_value = fake_user
        res = await provision_user(ProvisionUserRequest(uid="u-net", role=role))
        assert res.role == role
        mock_auth.revoke_refresh_tokens.assert_called_once_with("u-net")
