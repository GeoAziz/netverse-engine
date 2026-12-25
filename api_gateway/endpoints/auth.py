
# src/backend/api_gateway/endpoints/auth.py

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from firebase_admin import auth, firestore
from pydantic import BaseModel
from typing import Callable
import logging

logger = logging.getLogger(__name__)
router = APIRouter()

from api_gateway.rbac import Capability, capabilities_for

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

class AuthUser(BaseModel):
    uid: str
    email: str | None = None
    role: str = "viewer" # Default role
    org_id: str | None = None

async def get_current_user(token: str = Depends(oauth2_scheme)) -> AuthUser:
    """
    Dependency to verify Firebase ID token and get user data including custom role.
    Handles first-time login role assignment.
    """
    try:
        decoded_token = auth.verify_id_token(token, check_revoked=True)
        uid = decoded_token['uid']
        email = decoded_token.get('email')
        role = decoded_token.get("role")
        org_id = decoded_token.get("org_id") or decoded_token.get("organization_id")

        # Side-effect-free auth check: unprovisioned identities are restricted until explicitly provisioned.
        if not role:
            logger.warning(f"Unprovisioned user {email} ({uid}) attempted protected access without role claim.")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is unprovisioned. Contact an administrator.",
            )

        return AuthUser(uid=uid, email=email, role=role, org_id=org_id)

    except HTTPException:
        raise
    except auth.RevokedIdTokenError:
        logger.warning("Authentication failed: Token has been revoked.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked. Please reauthenticate.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except auth.InvalidIdTokenError:
        logger.warning("Authentication failed: Invalid ID token.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token. Could not validate credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception as e:
        logger.error(f"An unexpected error occurred during authentication: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred during authentication.",
        )


def require_capability(capability: Capability) -> Callable:
    """Create a dependency that authorizes an explicit backend capability."""
    async def role_checker(current_user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if capability not in capabilities_for(current_user.role):
            logger.warning(
                "Access denied for user %s. Role '%s' lacks capability '%s'.",
                current_user.email, current_user.role, capability,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User does not have the required capability.",
            )
        return current_user
    return role_checker

# Named dependencies make each endpoint's required privilege auditable.
require_account_read = require_capability(Capability.ACCOUNT_READ)
require_platform_govern = require_capability(Capability.PLATFORM_GOVERN)
require_network_observe = require_capability(Capability.NETWORK_OBSERVE)
require_network_diagnose = require_capability(Capability.NETWORK_DIAGNOSE)
require_network_diagnostic_manage = require_capability(Capability.NETWORK_DIAGNOSTIC_MANAGE)
require_network_capture_operate = require_capability(Capability.NETWORK_CAPTURE_OPERATE)
require_network_agent_manage = require_capability(Capability.NETWORK_AGENT_MANAGE)
require_security_observe = require_capability(Capability.SECURITY_OBSERVE)
require_security_operate = require_capability(Capability.SECURITY_OPERATE)
require_enforcement_propose = require_capability(Capability.ENFORCEMENT_PROPOSE)
require_enforcement_read = require_capability(Capability.ENFORCEMENT_READ)
require_enforcement_approve = require_capability(Capability.ENFORCEMENT_APPROVE)
require_enforcement_policy_manage = require_capability(Capability.ENFORCEMENT_POLICY_MANAGE)
require_enforcement_rollback = require_capability(Capability.ENFORCEMENT_ROLLBACK)
require_proxy_operate = require_capability(Capability.PROXY_OPERATE)
require_device_control = require_capability(Capability.DEVICE_CONTROL)
require_ai_analyze = require_capability(Capability.AI_ANALYZE)
require_threat_intel_manage = require_capability(Capability.THREAT_INTEL_MANAGE)
require_threat_intel_match = require_capability(Capability.THREAT_INTEL_MATCH)
require_siem_forward = require_capability(Capability.SIEM_FORWARD)


@router.get("/users/me", response_model=AuthUser, dependencies=[Depends(require_account_read)])
async def read_users_me(current_user: AuthUser = Depends(get_current_user)):
    return current_user


WS_TICKET_TTL_SECONDS = 30


@router.post("/auth/ws-ticket")
async def create_ws_ticket(
    audience: str = "ws:logs:network",
    current_user: AuthUser = Depends(require_network_observe),
):
    """Issue a short-lived (30s), single-use, audience-bound WebSocket authentication ticket."""
    import json
    import secrets
    from services.message_queue import message_queue

    allowed_audiences = {"ws:logs:network", "ws:system:status"}
    if audience not in allowed_audiences:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid WebSocket ticket audience",
        )

    if not message_queue.redis_client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="WebSocket ticket store unavailable",
        )

    ticket = secrets.token_urlsafe(32)
    payload = {
        "uid": current_user.uid,
        "email": current_user.email,
        "role": current_user.role,
        "audience": audience,
    }
    await message_queue.redis_client.set(
        f"ws_ticket:{ticket}", json.dumps(payload), ex=WS_TICKET_TTL_SECONDS
    )

    return {"ticket": ticket, "expires_in": WS_TICKET_TTL_SECONDS, "audience": audience}
async def read_users_me(current_user: AuthUser = Depends(get_current_user)):
    """
    A protected endpoint that returns the current authenticated user's details, including their role.
    """
    return current_user
