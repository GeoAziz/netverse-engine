"""Session, capability, and organization-isolation dependencies for NetVerse API."""

from typing import FrozenSet, Optional
from fastapi import Header, HTTPException, status
from firebase_admin import auth as firebase_auth
from pydantic import BaseModel, Field

from api_gateway.rbac import Capability, capabilities_for


class WorkspaceContext(BaseModel):
    """Authoritative authenticated identity and tenant scope."""

    uid: str
    role: str
    org_id: str = Field(min_length=1)
    environment: str = "production"
    capabilities: FrozenSet[Capability] = Field(default_factory=frozenset)

    @classmethod
    def from_session(cls, uid: str, role: str, org_id: str, environment: str = "production") -> "WorkspaceContext":
        return cls(
            uid=uid,
            role=role,
            org_id=org_id,
            environment=environment,
            capabilities=capabilities_for(role),
        )


def assert_capability(ctx: WorkspaceContext, required: Capability) -> None:
    """Raise 403 if the authenticated context lacks the required capability."""
    if required not in ctx.capabilities:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing required capability: {required.value}",
        )


def assert_org_scope(ctx: WorkspaceContext, resource_org_id: Optional[str]) -> None:
    """Enforce strict tenant isolation; deny cross-organization access by default."""
    if not resource_org_id or resource_org_id != ctx.org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-organization access denied",
        )


def get_workspace_context(authorization: Optional[str] = Header(default=None)) -> WorkspaceContext:
    """Authoritative session context dependency.

    Verifies the Firebase ID token in the Authorization Bearer header and
    derives uid, role, and org_id strictly from verified token claims.
    """

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authentication credentials",
        )
    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Expired or invalid session token",
        )
    try:
        decoded_token = firebase_auth.verify_id_token(token, check_revoked=True)
    except firebase_auth.RevokedIdTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked. Please reauthenticate.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except firebase_auth.InvalidIdTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Expired or invalid session token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    uid = decoded_token.get("uid")
    role = decoded_token.get("role")
    org_id = decoded_token.get("org_id") or decoded_token.get("organization_id")

    if not uid or not role:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is unprovisioned. Contact an administrator.",
        )
    if not org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is missing organization scope. Contact an administrator.",
        )

    return WorkspaceContext.from_session(uid=uid, role=role, org_id=org_id)


def require_capability(required: Capability):
    """FastAPI dependency factory enforcing capability-based authorization."""
    from fastapi import Depends

    def _dep(ctx: WorkspaceContext = Depends(get_workspace_context)) -> WorkspaceContext:
        assert_capability(ctx, required)
        return ctx

    return _dep
