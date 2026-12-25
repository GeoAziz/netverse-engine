"""Negative security tests for F-001 (forged bearer tokens) and F-002 (org isolation)."""

from unittest.mock import patch
import pytest
from fastapi import HTTPException
from firebase_admin import auth as firebase_auth

from api_gateway.auth_context import assert_org_scope, get_workspace_context, WorkspaceContext


def test_forged_colon_token_rejected():
    """F-001: Raw uid:role:org_id bearer token must be rejected when Firebase verification fails."""
    with patch.object(
        firebase_auth,
        "verify_id_token",
        side_effect=firebase_auth.InvalidIdTokenError("Invalid token"),
    ):
        with pytest.raises(HTTPException) as exc:
            get_workspace_context(authorization="Bearer attacker:admin:target_org")
        assert exc.value.status_code == 401


def test_revoked_token_rejected():
    """F-001: Revoked Firebase ID token must be rejected with 401."""
    with patch.object(
        firebase_auth,
        "verify_id_token",
        side_effect=firebase_auth.RevokedIdTokenError("Revoked"),
    ):
        with pytest.raises(HTTPException) as exc:
            get_workspace_context(authorization="Bearer revoked-jwt-token")
        assert exc.value.status_code == 401


def test_missing_org_id_claim_rejected():
    """F-002: Verified token without org_id claim must be rejected with 403."""
    with patch.object(
        firebase_auth,
        "verify_id_token",
        return_value={"uid": "u1", "role": "network_analyst"},
    ):
        with pytest.raises(HTTPException) as exc:
            get_workspace_context(authorization="Bearer valid-jwt-no-org")
        assert exc.value.status_code == 403


def test_cross_organization_access_denied():
    """F-002: Cross-organization resource access must be rejected with 403."""
    ctx = WorkspaceContext.from_session(uid="u1", role="network_analyst", org_id="org_a")
    with pytest.raises(HTTPException) as exc:
        assert_org_scope(ctx, "org_b")
    assert exc.value.status_code == 403
