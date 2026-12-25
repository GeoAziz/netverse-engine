from datetime import datetime, timezone
from typing import Dict, List
from fastapi import APIRouter, Depends, HTTPException, status

from api_gateway.auth_context import WorkspaceContext, require_capability
from api_gateway.rbac import Capability
from schemas.incidents_v2 import (
    CandidateCreateRequest,
    CandidateIncident,
    IncidentTimelineEntry,
    IncidentTransitionRequest,
    SharedIncident,
)

router = APIRouter()

_CANDIDATES: Dict[str, List[CandidateIncident]] = {"org-default": []}
_INCIDENTS: Dict[str, List[SharedIncident]] = {
    "org-default": [
        SharedIncident(
            id="inc-901",
            org_id="org-default",
            title="Tap-03 Latency & VLAN 20 DNS Burst",
            severity="HIGH",
            state="ACTIVE_RESPONSE",
            declared_by="analyst-default",
            assigned_to="network-admin-01",
            affected_devices=["zeek-tap-03", "edge-sensor-02"],
            investigation_ids=["inv-301"],
        )
    ]
}
_TIMELINES: Dict[str, List[IncidentTimelineEntry]] = {
    "inc-901": [
        IncidentTimelineEntry(
            id="tl-1",
            actor_id="analyst-default",
            actor_role="network_analyst",
            action="DECLARED",
            detail="Declared from investigation inv-301",
        )
    ]
}


@router.get("/candidates", response_model=List[CandidateIncident])
async def list_candidates(ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_READ))):
    return _CANDIDATES.get(ctx.org_id, [])


@router.post("/candidates", response_model=CandidateIncident, status_code=status.HTTP_201_CREATED)
async def submit_candidate(
    req: CandidateCreateRequest,
    ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_CANDIDATE_CREATE)),
):
    cand = CandidateIncident(
        id=f"cand-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
        org_id=ctx.org_id,
        title=req.title,
        rationale=req.rationale,
        severity=req.severity,
        source_investigation_id=req.source_investigation_id,
        submitted_by=ctx.uid,
    )
    _CANDIDATES.setdefault(ctx.org_id, []).insert(0, cand)
    return cand


@router.post("/candidates/{cand_id}/declare", response_model=SharedIncident, status_code=status.HTTP_201_CREATED)
async def declare_from_candidate(
    cand_id: str,
    ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_DECLARE)),
):
    for cand in _CANDIDATES.get(ctx.org_id, []):
        if cand.id == cand_id:
            cand.status = "DECLARED"
            inc = SharedIncident(
                id=f"inc-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                org_id=ctx.org_id,
                title=cand.title,
                severity=cand.severity,
                declared_by=ctx.uid,
                investigation_ids=[cand.source_investigation_id] if cand.source_investigation_id else [],
            )
            _INCIDENTS.setdefault(ctx.org_id, []).insert(0, inc)
            _TIMELINES[inc.id] = [
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action="DECLARED",
                    detail=f"Declared from candidate {cand_id}",
                )
            ]
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Candidate not found in organization")


@router.get("/", response_model=List[SharedIncident])
async def list_shared_incidents(ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_READ))):
    return _INCIDENTS.get(ctx.org_id, [])


@router.get("/{inc_id}", response_model=SharedIncident)
async def get_shared_incident(inc_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_READ))):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")


@router.post("/{inc_id}/transition", response_model=SharedIncident)
async def transition_incident(
    inc_id: str,
    req: IncidentTransitionRequest,
    ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_RESPOND)),
):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            inc.state = req.target_state
            inc.updated_at = datetime.now(timezone.utc)
            _TIMELINES.setdefault(inc.id, []).insert(
                0,
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action=req.target_state,
                    detail=req.note or f"Transitioned to {req.target_state}",
                ),
            )
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")


@router.get("/{inc_id}/timeline", response_model=List[IncidentTimelineEntry])
async def get_incident_timeline(inc_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_READ))):
    if not any(inc.id == inc_id for inc in _INCIDENTS.get(ctx.org_id, [])):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")
    return _TIMELINES.get(inc_id, [])


@router.get("/candidates/{cand_id}", response_model=CandidateIncident)
async def get_candidate(cand_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_READ))):
    for c in _CANDIDATES.get(ctx.org_id, []):
        if c.id == cand_id:
            return c
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Candidate not found in organization")


@router.post("/candidates/{cand_id}/reject", response_model=CandidateIncident)
async def reject_candidate(cand_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_DECLARE))):
    for c in _CANDIDATES.get(ctx.org_id, []):
        if c.id == cand_id:
            c.status = "REJECTED"
            return c
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Candidate not found in organization")


@router.post("/{inc_id}/assign", response_model=SharedIncident)
async def assign_incident(inc_id: str, assignee: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_ASSIGN))):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            inc.updated_at = datetime.now(timezone.utc)
            _TIMELINES.setdefault(inc_id, []).append(
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action="ASSIGNED",
                    detail=f"Assigned to {assignee}",
                )
            )
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")


@router.post("/{inc_id}/actions", response_model=SharedIncident)
async def record_response_action(inc_id: str, action: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_RESPOND))):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            inc.updated_at = datetime.now(timezone.utc)
            _TIMELINES.setdefault(inc_id, []).append(
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action="RESPONSE_ACTION",
                    detail=action,
                )
            )
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")


@router.post("/{inc_id}/evidence", response_model=SharedIncident)
async def link_incident_evidence(inc_id: str, evidence_ref: str, ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_EVIDENCE_CONTRIBUTE))):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            inc.updated_at = datetime.now(timezone.utc)
            _TIMELINES.setdefault(inc_id, []).append(
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action="EVIDENCE_LINKED",
                    detail=f"Linked evidence: {evidence_ref}",
                )
            )
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")


@router.post("/{inc_id}/communications", response_model=SharedIncident)
async def post_incident_communication(inc_id: str, message: str, ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_COMMUNICATE))):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            inc.updated_at = datetime.now(timezone.utc)
            _TIMELINES.setdefault(inc_id, []).append(
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action="COMMUNICATION",
                    detail=message,
                )
            )
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")


@router.post("/{inc_id}/reopen", response_model=SharedIncident)
async def reopen_incident(inc_id: str, reason: str = "Reopened", ctx: WorkspaceContext = Depends(require_capability(Capability.INCIDENT_DECLARE))):
    for inc in _INCIDENTS.get(ctx.org_id, []):
        if inc.id == inc_id:
            inc.state = "DECLARED"
            inc.updated_at = datetime.now(timezone.utc)
            _TIMELINES.setdefault(inc_id, []).append(
                IncidentTimelineEntry(
                    id=f"tl-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                    actor_id=ctx.uid,
                    actor_role=ctx.role,
                    action="REOPENED",
                    detail=reason,
                )
            )
            return inc
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")
