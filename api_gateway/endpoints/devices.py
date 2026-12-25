from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Optional
import json
from .auth import AuthUser, require_network_observe
from services.message_queue import message_queue

router = APIRouter()


@router.get("/devices")
async def list_devices(
    scope: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    site_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_user: AuthUser = Depends(require_network_observe),
):
    """Return discovered devices from Redis registry (no mock fallback)."""
    devices = []
    registry_available = message_queue.redis_client is not None
    if registry_available:
        raw_vals = await message_queue.redis_client.hvals("obs:devices")
        for val in raw_vals:
            try:
                devices.append(json.loads(val))
            except Exception:
                continue

    if scope:
        devices = [d for d in devices if d.get("scope") == scope]
    if status:
        devices = [d for d in devices if d.get("status") == status]
    if site_id and site_id != "all":
        devices = [d for d in devices if d.get("site_id") == site_id]

    total = len(devices)
    paginated = devices[offset : offset + limit]
    return {
        "schema_version": "1.0",
        "devices": paginated,
        "total": total,
        "limit": limit,
        "offset": offset,
        "availability": "unavailable" if not registry_available else "available" if paginated else "empty",
        "source": "obs_device_registry",
    }


@router.get("/devices/{device_id}")
async def get_device(device_id: str, current_user: AuthUser = Depends(require_network_observe)):
    """Return a single discovered device by device_id."""
    if message_queue.redis_client:
        raw = await message_queue.redis_client.hget("obs:devices", device_id)
        if raw:
            return json.loads(raw)
    raise HTTPException(status_code=404, detail="Device not found")
