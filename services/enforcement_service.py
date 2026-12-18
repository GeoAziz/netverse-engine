import os
import uuid
from typing import Dict, Optional

from schemas.governance import (
    ApprovalRequest,
    EnforcementAction,
    RollbackRecord,
)


class EnforcementServiceBoundary:
    """
    Policy-only boundary. This module intentionally has no firewall or shell APIs.
    A real executor may be attached by a separately privileged process, but is
    never connected by default.
    """

    def __init__(self):
        self._actions: Dict[str, EnforcementAction] = {}
        self._approvals: Dict[str, ApprovalRequest] = {}
        self._rollbacks: Dict[str, RollbackRecord] = {}

    def live_execution_enabled(self) -> bool:
        return os.getenv("NETVERSE_ALLOW_REAL_FIREWALL", "false").lower() == "true"

    def submit(self, action_type: str, target: str, reason: str,
               evidence_ids: list[str], requester_uid: str, dry_run: bool = True):
        action_id = str(uuid.uuid4())
        approval_id = str(uuid.uuid4())
        approval = ApprovalRequest(
            approval_id=approval_id,
            action_id=action_id,
            requester_uid=requester_uid,
            reason=reason,
        )
        action = EnforcementAction(
            action_id=action_id,
            action_type=action_type,
            target=target,
            reason=reason,
            evidence_ids=evidence_ids,
            status="pending_approval",
            dry_run=dry_run,
            approval_id=approval_id,
        )
        self._approvals[approval_id] = approval
        self._actions[action_id] = action
        return action

    def approve(self, approval_id: str, approver_uid: str,
                status: str, reason: Optional[str] = None):
        approval = self._approvals.get(approval_id)
        if not approval:
            return None
        if approval.status != "pending":
            raise ValueError("Approval has already been decided")
        if approval.requester_uid == approver_uid:
            raise ValueError("Requester cannot approve their own enforcement action")
        approval.status = status
        approval.approver_uid = approver_uid
        approval.decided_at = __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat()
        action = self._actions.get(approval.action_id)
        if action:
            action.status = "denied" if status != "approved" else "planned"
            action.result = {"approval_decision": status, "reason": reason}
            if status == "approved" and not action.dry_run:
                action.status = "rejected"
                action.result = {
                    "executed": False,
                    "reason": "No live enforcement executor is configured",
                }
        return approval

    def get_action(self, action_id: str) -> Optional[EnforcementAction]:
        return self._actions.get(action_id)

    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]:
        return self._approvals.get(approval_id)

    def rollback(self, action_id: str, reason: str) -> RollbackRecord:
        rollback = RollbackRecord(
            rollback_id=str(uuid.uuid4()),
            action_id=action_id,
            reason=reason,
            status="rejected",
            result={"executed": False, "reason": "No live executor is attached"},
        )
        self._rollbacks[rollback.rollback_id] = rollback
        return rollback


enforcement_service = EnforcementServiceBoundary()
