import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from .auth import AuthUser, require_security_observe, require_security_operate
from schemas.observatory import DetectionRule
from services.audit_logger import record_audit_event
from services.message_queue import message_queue

router = APIRouter()
_RULE_STORE: dict[str, dict] = {}


def _now():
    return datetime.now(timezone.utc).isoformat()


async def _load_rules() -> list[dict]:
    if message_queue.redis_client:
        try:
            values = await message_queue.redis_client.hvals("obs:detection_rules")
            return [json.loads(value) for value in values]
        except Exception:
            pass
    return list(_RULE_STORE.values())


async def _save_rule(rule: dict):
    _RULE_STORE[rule["rule_id"]] = rule
    if message_queue.redis_client:
        await message_queue.redis_client.hset(
            "obs:detection_rules", rule["rule_id"], json.dumps(rule)
        )


@router.get("/detection-rules")
async def list_detection_rules(
    enabled: Optional[bool] = None,
    current_user: AuthUser = Depends(require_security_observe),
):
    rules = await _load_rules()
    if enabled is not None:
        rules = [rule for rule in rules if rule.get("enabled") is enabled]
    return {"schema_version": "1.0", "rules": rules, "count": len(rules)}


@router.get("/detection-rules/{rule_id}")
async def get_detection_rule(
    rule_id: str,
    current_user: AuthUser = Depends(require_security_observe),
):
    rules = await _load_rules()
    for rule in rules:
        if rule.get("rule_id") == rule_id:
            return rule
    raise HTTPException(status_code=404, detail="Detection rule not found")


@router.post("/detection-rules", status_code=201)
async def create_detection_rule(
    payload: dict,
    current_user: AuthUser = Depends(require_security_operate),
):
    now = _now()
    rule_id = str(payload.pop("rule_id", "") or f"rule-{uuid.uuid4()}")
    payload.setdefault("rule_version", "1")
    payload.setdefault("created_at", now)
    payload.setdefault("updated_at", now)
    rule = DetectionRule(rule_id=rule_id, **payload)
    record = json.loads(rule.model_dump_json())
    await _save_rule(record)
    record_audit_event(
        actor_uid=current_user.uid,
        action="detection.rule.create",
        target=rule_id,
        outcome="created",
        status_code=201,
        metadata={"rule_version": rule.rule_version, "severity": rule.severity},
    )
    return record


@router.patch("/detection-rules/{rule_id}")
async def update_detection_rule(
    rule_id: str,
    payload: dict,
    current_user: AuthUser = Depends(require_security_operate),
):
    rules = await _load_rules()
    existing = next((rule for rule in rules if rule.get("rule_id") == rule_id), None)
    if existing is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    updated = {**existing, **payload}
    updated["rule_id"] = rule_id
    updated["updated_at"] = _now()
    if "rule_version" not in payload:
        try:
            updated["rule_version"] = str(int(existing.get("rule_version", "1")) + 1)
        except (TypeError, ValueError):
            updated["rule_version"] = f"{existing.get('rule_version', '1')}.1"
    rule = DetectionRule.model_validate(updated)
    record = json.loads(rule.model_dump_json())
    await _save_rule(record)
    record_audit_event(
        actor_uid=current_user.uid,
        action="detection.rule.update",
        target=rule_id,
        outcome="updated",
        status_code=200,
        metadata={"rule_version": rule.rule_version, "severity": rule.severity},
    )
    return record


# Compatibility aliases for clients that use "rules" terminology.
@router.get("/rules")
async def list_rules(current_user: AuthUser = Depends(require_security_observe)):
    return await list_detection_rules(current_user=current_user)
