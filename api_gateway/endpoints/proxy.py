import logging

from fastapi import APIRouter, Depends, HTTPException, Request

from services.proxy_engine import proxy_engine
from services.rate_limiter import enforce_rate_limit
from .auth import require_proxy_operate

logger = logging.getLogger(__name__)
router = APIRouter()


async def rate_limiter(request: Request):
    await enforce_rate_limit(request, "proxy")


@router.post("/proxy/start", tags=["Proxy"], dependencies=[Depends(require_proxy_operate), Depends(rate_limiter)])
async def start_proxy():
    try:
        started = proxy_engine.start_background()
        if not started:
            return {"status": "already_running"}
        return {"status": "started"}
    except Exception as e:
        logger.error(f"Failed to start proxy: {e}")
        raise HTTPException(status_code=500, detail="Failed to start proxy.")


@router.post("/proxy/stop", tags=["Proxy"], dependencies=[Depends(require_proxy_operate), Depends(rate_limiter)])
async def stop_proxy():
    try:
        await proxy_engine.shutdown()
        return {"status": "stopped"}
    except Exception as e:
        logger.error(f"Failed to stop proxy: {e}")
        raise HTTPException(status_code=500, detail="Failed to stop proxy.")
