import asyncio
import logging
import os

from fastapi import APIRouter, Depends, HTTPException, Request
import requests

from .auth import require_siem_forward

logger = logging.getLogger(__name__)
router = APIRouter(dependencies=[Depends(require_siem_forward)])

SIEM_WEBHOOK_URL = os.getenv("SIEM_WEBHOOK_URL", "")
REQUEST_TIMEOUT = 5.0


@router.post("/siem/forward", tags=["SIEM Integration"])
async def forward_to_siem(request: Request):
    if not SIEM_WEBHOOK_URL:
        raise HTTPException(status_code=503, detail="SIEM webhook URL is not configured.")
    try:
        data = await request.json()
        resp = await asyncio.to_thread(
            requests.post, SIEM_WEBHOOK_URL, json=data, timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200:
            return {"status": "forwarded"}
        logger.error(f"SIEM webhook returned {resp.status_code}: {resp.text}")
        raise HTTPException(status_code=502, detail="SIEM webhook returned an error.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to forward to SIEM: {e}")
        raise HTTPException(status_code=500, detail="Failed to forward to SIEM.")
