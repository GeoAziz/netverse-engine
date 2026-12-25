import asyncio
import hashlib
import hmac
import logging
import os
import time
import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
import requests

from .auth import get_current_user, require_security_observe
from .auth import AuthUser, require_security_operate
from services.message_queue import message_queue
from services.audit_logger import record_audit_event
from schemas.observatory import AlertRecord
from api_gateway.rbac import Capability, capabilities_for

logger = logging.getLogger(__name__)
router = APIRouter()

WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
WEBHOOK_SECRETS = [s.strip() for s in os.getenv("WEBHOOK_SECRETS", "").split(",") if s.strip()]
REQUEST_TIMEOUT = 5.0
REPLAY_WINDOW_SECONDS = 300
_REPLAY_CACHE: dict[str, float] = {}
_ALERT_STORE: dict[str, dict] = {}


async def verify_alert_caller(request: Request):
    """Allow either authenticated analyst/admin Bearer token OR valid HMAC-SHA256 webhook signature."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1]
        user = await get_current_user(token=token)
        if Capability.SECURITY_OPERATE not in capabilities_for(user.role):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return user

    sig = request.headers.get("X-Webhook-Signature", "")
    ts_str = request.headers.get("X-Webhook-Timestamp", "")
    if not sig or not ts_str or not WEBHOOK_SECRETS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authentication or webhook signature")

    try:
        ts = int(ts_str)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook timestamp")

    now = time.time()
    if abs(now - ts) > REPLAY_WINDOW_SECONDS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Webhook timestamp expired")

    raw_body = await request.body()
    signed_payload = f"{ts_str}.".encode("utf-8") + raw_body
    matched = any(
        hmac.compare_digest(
            hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest(),
            sig,
        )
        for secret in WEBHOOK_SECRETS
    )
    if not matched:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook signature")

    replay_key = f"webhook_replay:{hashlib.sha256(signed_payload).hexdigest()}"
    if message_queue.redis_client:
        was_set = await message_queue.redis_client.set(replay_key, "1", ex=REPLAY_WINDOW_SECONDS, nx=True)
        if not was_set:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Replayed webhook request")
    else:
        if replay_key in _REPLAY_CACHE and now - _REPLAY_CACHE[replay_key] < REPLAY_WINDOW_SECONDS:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Replayed webhook request")
        _REPLAY_CACHE[replay_key] = now
    return None


@router.get("/alerts", tags=["Alerts"], dependencies=[Depends(require_security_observe)])
async def list_alerts():
    alerts = []
    if message_queue.redis_client:
        try:
            raw = await message_queue.redis_client.hvals("obs:alerts")
            alerts = [json.loads(value) for value in raw]
        except Exception:
            alerts = list(_ALERT_STORE.values())
    else:
        alerts = list(_ALERT_STORE.values())
    return {
        "schema_version": "1.0",
        "alerts": alerts,
        "count": len(alerts),
        "availability": "available",
        "result_state": "empty" if not alerts else "populated",
        "source": "alerts_store",
    }


async def _save_alert(alert: dict):
    _ALERT_STORE[alert["alert_id"]] = alert
    if message_queue.redis_client:
        await message_queue.redis_client.hset("obs:alerts", alert["alert_id"], json.dumps(alert))


@router.post("/alerts", tags=["Alerts"], status_code=201)
async def create_alert(payload: dict, current_user: AuthUser = Depends(require_security_operate)):
    now = datetime.now(timezone.utc).isoformat()
    alert_id = str(payload.pop("alert_id", "") or f"alert-{uuid.uuid4()}")
    evidence_id = str(payload.pop("evidence_id", "") or f"evidence-{uuid.uuid4()}")
    payload.setdefault("title", "Detection alert")
    payload.setdefault("description", "")
    payload.setdefault("observed_at", now)
    payload.setdefault("created_at", now)
    payload.setdefault("updated_at", now)
    alert = AlertRecord(
        alert_id=alert_id,
        evidence_id=evidence_id,
        **payload,
    )
    record = json.loads(alert.model_dump_json())
    await _save_alert(record)
    record_audit_event(
        actor_uid=current_user.uid,
        action="alert.create",
        target=alert_id,
        outcome=alert.status,
        status_code=201,
        metadata={"evidence_id": evidence_id, "rule_id": alert.rule_id, "severity": alert.severity},
    )
    return record


async def _load_alert(alert_id: str) -> Optional[dict]:
    if message_queue.redis_client:
        try:
            raw = await message_queue.redis_client.hget("obs:alerts", alert_id)
            if raw:
                return json.loads(raw)
        except Exception:
            pass
    return _ALERT_STORE.get(alert_id)


@router.get("/alerts/{alert_id}", tags=["Alerts"])
async def get_alert(alert_id: str, current_user: AuthUser = Depends(require_security_observe)):
    alert = await _load_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/alerts/{alert_id}", tags=["Alerts"])
async def update_alert_lifecycle(
    alert_id: str,
    payload: dict,
    current_user: AuthUser = Depends(require_security_operate),
):
    existing = await _load_alert(alert_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    updated = {**existing, **payload}
    updated["alert_id"] = alert_id
    updated["updated_at"] = datetime.now(timezone.utc).isoformat()
    if payload.get("status") == "false_positive" or payload.get("false_positive") is True:
        updated["false_positive"] = True
    alert = AlertRecord.model_validate(updated)
    record = json.loads(alert.model_dump_json())
    await _save_alert(record)
    record_audit_event(
        actor_uid=current_user.uid,
        action="alert.lifecycle.update",
        target=alert_id,
        outcome=alert.status,
        status_code=200,
        metadata={"false_positive": alert.false_positive, "evidence_id": alert.evidence_id},
    )
    return record


@router.post("/alerts/{alert_id}/lifecycle", tags=["Alerts"])
async def transition_alert_lifecycle(
    alert_id: str,
    payload: dict,
    current_user: AuthUser = Depends(require_security_operate),
):
    return await update_alert_lifecycle(alert_id, payload, current_user)


@router.post("/alerts/webhook", tags=["Alerts"], dependencies=[Depends(verify_alert_caller)])
async def trigger_webhook_alert(request: Request):
    if not WEBHOOK_URL:
        raise HTTPException(status_code=503, detail="Alert webhook URL is not configured.")
    try:
        data = await request.json()
        resp = await asyncio.to_thread(
            requests.post, WEBHOOK_URL, json=data, timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200:
            return {"status": "alert_sent"}
        logger.error(f"Alert webhook returned {resp.status_code}: {resp.text}")
        raise HTTPException(status_code=502, detail="Alert webhook returned an error.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to send alert webhook: {e}")
        raise HTTPException(status_code=500, detail="Failed to send alert webhook.")
