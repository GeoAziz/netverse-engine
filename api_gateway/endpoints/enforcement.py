from fastapi import APIRouter, Depends, HTTPException

from api_gateway.endpoints.auth import (
    AuthUser, require_enforcement_approve, require_enforcement_policy_manage,
    require_enforcement_propose, require_enforcement_read, require_enforcement_rollback,
)
from schemas.governance import (
    ApprovalDecision,
    EnforcementActionRequest,
    RollbackRequest,
)
from services.enforcement_service import enforcement_service
from schemas.governance import PolicyRule
from services.audit_logger import record_audit_event
from services.message_queue import message_queue

router = APIRouter()
_POLICIES: dict[str, PolicyRule] = {}
_POLICIES_KEY = "nv:enforcement_policies"


@router.post("/enforcement/actions", status_code=202)
async def submit_action(
    req: EnforcementActionRequest,
    user: AuthUser = Depends(require_enforcement_propose),
):
    action = enforcement_service.submit(
        req.action_type, req.target, req.reason,
        req.evidence_ids, user.uid, req.dry_run,
    )
    record_audit_event(
        actor_uid=user.uid,
        action="enforcement.action.submit",
        target=action.target,
        outcome=action.status,
        status_code=202,
        metadata={"action_id": action.action_id, "action_type": action.action_type},
    )
    return action


@router.post("/enforcement/approvals/{approval_id}")
async def decide_approval(
    approval_id: str,
    decision: ApprovalDecision,
    user: AuthUser = Depends(require_enforcement_approve),
):
    try:
        approval = enforcement_service.approve(
            approval_id, user.uid, decision.status, decision.reason
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not approval:
        raise HTTPException(status_code=404, detail="Approval not found")
    record_audit_event(
        actor_uid=user.uid,
        action="enforcement.approval.decide",
        target=approval.action_id,
        outcome=approval.status,
        status_code=200,
        metadata={"approval_id": approval_id},
    )
    return approval


@router.get("/enforcement/actions/{action_id}")
async def get_action(action_id: str, user: AuthUser = Depends(require_enforcement_read)):
    action = enforcement_service.get_action(action_id)
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    return action


@router.post("/enforcement/rollback")
async def rollback(
    req: RollbackRequest,
    user: AuthUser = Depends(require_enforcement_rollback),
):
    action = enforcement_service.get_action(req.action_id)
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    record = enforcement_service.rollback(req.action_id, req.reason)
    record_audit_event(
        actor_uid=user.uid,
        action="enforcement.rollback",
        target=req.action_id,
        outcome=record.status,
        status_code=200,
        metadata={"rollback_id": record.rollback_id},
    )
    return record


@router.post("/enforcement/policies", response_model=PolicyRule)
async def create_policy(
    policy: PolicyRule,
    user: AuthUser = Depends(require_enforcement_policy_manage),
):
    if message_queue.redis_client:
        await message_queue.redis_client.hset(
            _POLICIES_KEY, policy.policy_id, policy.model_dump_json()
        )
    else:
        _POLICIES[policy.policy_id] = policy
    return policy


@router.get("/enforcement/policies", response_model=list[PolicyRule])
async def list_policies(user: AuthUser = Depends(require_enforcement_read)):
    if message_queue.redis_client:
        rows = await message_queue.redis_client.hgetall(_POLICIES_KEY)
        return [PolicyRule.model_validate_json(v) for v in rows.values()]
    return list(_POLICIES.values())
