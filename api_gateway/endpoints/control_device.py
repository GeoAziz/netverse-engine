from fastapi import APIRouter, HTTPException, Depends, status
from pydantic import BaseModel
from .auth import AuthUser, require_device_control
from services.audit_logger import record_audit_event

router = APIRouter()


class DeviceControlRequest(BaseModel):
    device_id: str


@router.post("/control/shutdown-device")
async def shutdown_device(req: DeviceControlRequest, user: AuthUser = Depends(require_device_control)):
    record_audit_event(user.uid, "shutdown_device", req.device_id, "not_implemented", status.HTTP_501_NOT_IMPLEMENTED)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Device control enforcement agent is not yet connected.",
    )


@router.post("/control/isolate-device")
async def isolate_device(req: DeviceControlRequest, user: AuthUser = Depends(require_device_control)):
    record_audit_event(user.uid, "isolate_device", req.device_id, "not_implemented", status.HTTP_501_NOT_IMPLEMENTED)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Device control enforcement agent is not yet connected.",
    )


@router.post("/control/block-device")
async def block_device(req: DeviceControlRequest, user: AuthUser = Depends(require_device_control)):
    record_audit_event(user.uid, "block_device", req.device_id, "not_implemented", status.HTTP_501_NOT_IMPLEMENTED)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Device control enforcement agent is not yet connected.",
    )
