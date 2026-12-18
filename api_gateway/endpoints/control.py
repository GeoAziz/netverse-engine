import ipaddress
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, IPvAnyAddress

from services.rate_limiter import enforce_rate_limit
from .auth import require_role

logger = logging.getLogger(__name__)

# Create the dependency instance for analyst or admin
require_analyst = require_role(["analyst", "admin"])

router = APIRouter()


async def rate_limiter(req: Request):
    await enforce_rate_limit(req, "control")


class BlockIPRequest(BaseModel):
    ip: IPvAnyAddress


@router.post("/control/block-ip", tags=["Control"])
async def block_ip(
    request: BlockIPRequest,
    req: Request,
    user=Depends(require_analyst),
    _: None = Depends(rate_limiter),
):
    """
    Block an IP address using system firewall (iptables).
    """
    addr = ipaddress.ip_address(str(request.ip))
    is_broadcast = isinstance(addr, ipaddress.IPv4Address) and str(addr) == "255.255.255.255"
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast or is_broadcast:
        raise HTTPException(status_code=400, detail="Cannot block loopback, unspecified, link-local, multicast, or broadcast IPs.")

    from services.enforcement_service import enforcement_service

    action = enforcement_service.submit(
        action_type="block_ip",
        target=str(addr),
        reason="Requested through the legacy control endpoint",
        evidence_ids=[],
        requester_uid=user.uid,
        dry_run=True,
    )
    return {
        "status": "proposed",
        "action_id": action.action_id,
        "approval_id": action.approval_id,
        "message": "No firewall action was executed. Approval is required.",
    }
