from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, status

from api_gateway.auth_context import WorkspaceContext, require_capability
from api_gateway.rbac import Capability
from schemas.analysis import (
    Anomaly,
    CorrelationRecord,
    EvidenceCreateRequest,
    EvidenceItem,
    FindingsBrief,
    Investigation,
    InvestigationCreateRequest,
    InvestigationUpdateRequest,
    Observation,
)

router = APIRouter()

_OBSERVATIONS: Dict[str, List[Observation]] = {
    "org-default": [
        Observation(id="obs-101", org_id="org-default", source="zeek-tap-01", device_id="zeek-tap-03", summary="Elevated DNS NXDOMAIN burst on VLAN 20", protocol="DNS"),
        Observation(id="obs-102", org_id="org-default", source="core-gw-01", device_id="core-gw-01", summary="BGP peer 10.0.0.254 keepalive jitter > 35ms", protocol="BGP"),
    ]
}

_ANOMALIES: Dict[str, List[Anomaly]] = {
    "org-default": [
        Anomaly(id="anom-201", org_id="org-default", title="East-West Lateral SMB Spike", severity="HIGH", metric="smb_conn_rate", deviation="+340% vs 7d baseline", device_id="edge-sensor-02"),
        Anomaly(id="anom-202", org_id="org-default", title="Tap Packet Latency Drift", severity="MEDIUM", metric="tap_rtt_ms", deviation="42ms vs <5ms baseline", device_id="zeek-tap-03"),
    ]
}

_INVESTIGATIONS: Dict[str, List[Investigation]] = {
    "org-default": [
        Investigation(
            id="inv-301",
            org_id="org-default",
            title="VLAN 20 DNS NXDOMAIN & Tap Latency",
            scope="org-default / edge-sensor-02, zeek-tap-03",
            objective="Determine if DNS burst correlates with tap ring-buffer pressure.",
            status="IN_PROGRESS",
            assigned_to="analyst-default",
            findings=["Tap latency elevated on eth1"],
        )
    ]
}

_EVIDENCE: Dict[str, List[EvidenceItem]] = {
    "org-default": [
        EvidenceItem(id="ev-401", org_id="org-default", investigation_id="inv-301", source_ref="obs-101", summary="Zeek dns.log showing 1,420 NXDOMAIN responses in 60s", submitted_by="analyst-default"),
    ]
}

_CORRELATIONS: Dict[str, List[CorrelationRecord]] = {
    "org-default": [
        CorrelationRecord(id="cor-501", org_id="org-default", source_ref="obs-101", target_ref="anom-202", method="DETERMINISTIC", confidence=0.94, basis="Shared timestamp window & interface eth1"),
        CorrelationRecord(id="cor-502", org_id="org-default", source_ref="anom-201", target_ref="obs-102", method="AI_INFERRED", confidence=0.61, basis="Temporal proximity (hypothesis, unverified)"),
    ]
}


@router.get("/observations", response_model=List[Observation])
async def list_observations(ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_OBSERVATION_READ))):
    return _OBSERVATIONS.get(ctx.org_id, [])


@router.get("/anomalies", response_model=List[Anomaly])
async def list_anomalies(ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_ANOMALY_READ))):
    return _ANOMALIES.get(ctx.org_id, [])


@router.get("/investigations", response_model=List[Investigation])
async def list_investigations(ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_INVESTIGATION_READ))):
    return _INVESTIGATIONS.get(ctx.org_id, [])


@router.post("/investigations", response_model=Investigation, status_code=status.HTTP_201_CREATED)
async def create_investigation(
    req: InvestigationCreateRequest,
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_INVESTIGATION_CREATE)),
):
    inv = Investigation(
        id=f"inv-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
        org_id=ctx.org_id,
        title=req.title,
        scope=req.scope,
        objective=req.objective,
        assigned_to=ctx.uid,
    )
    _INVESTIGATIONS.setdefault(ctx.org_id, []).insert(0, inv)
    return inv


@router.get("/investigations/{inv_id}", response_model=Investigation)
async def get_investigation(inv_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_INVESTIGATION_READ))):
    for inv in _INVESTIGATIONS.get(ctx.org_id, []):
        if inv.id == inv_id:
            return inv
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found in organization")


@router.patch("/investigations/{inv_id}", response_model=Investigation)
async def update_investigation(
    inv_id: str,
    req: InvestigationUpdateRequest,
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_INVESTIGATION_MODIFY)),
):
    for inv in _INVESTIGATIONS.get(ctx.org_id, []):
        if inv.id == inv_id:
            if req.status is not None:
                inv.status = req.status
            if req.findings is not None:
                inv.findings = req.findings
            if req.incident_id is not None:
                inv.incident_id = req.incident_id
            inv.updated_at = datetime.now(timezone.utc)
            return inv
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found in organization")


@router.get("/investigations/{inv_id}/evidence", response_model=List[EvidenceItem])
async def list_investigation_evidence(
    inv_id: str,
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_EVIDENCE_READ)),
):
    return [e for e in _EVIDENCE.get(ctx.org_id, []) if e.investigation_id == inv_id]


@router.post("/investigations/{inv_id}/evidence", response_model=EvidenceItem, status_code=status.HTTP_201_CREATED)
async def add_investigation_evidence(
    inv_id: str,
    req: EvidenceCreateRequest,
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_EVIDENCE_CONTRIBUTE)),
):
    if not any(inv.id == inv_id for inv in _INVESTIGATIONS.get(ctx.org_id, [])):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found in organization")
    item = EvidenceItem(
        id=f"ev-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
        org_id=ctx.org_id,
        investigation_id=inv_id,
        source_ref=req.source_ref,
        summary=req.summary,
        submitted_by=ctx.uid,
    )
    _EVIDENCE.setdefault(ctx.org_id, []).insert(0, item)
    return item


@router.get("/correlations", response_model=List[CorrelationRecord])
async def list_correlations(ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_CORRELATION_READ))):
    return _CORRELATIONS.get(ctx.org_id, [])


@router.get("/reports/brief", response_model=FindingsBrief)
async def export_findings_brief(ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_REPORT_CREATE))):
    invs = _INVESTIGATIONS.get(ctx.org_id, [])
    anoms = _ANOMALIES.get(ctx.org_id, [])
    evs = _EVIDENCE.get(ctx.org_id, [])
    return FindingsBrief(
        org_id=ctx.org_id,
        generated_by=ctx.uid,
        open_investigations=sum(1 for i in invs if i.status in ("OPEN", "IN_PROGRESS")),
        active_anomalies=len(anoms),
        evidence_count=len(evs),
        highlights=[i.title for i in invs[:3]],
    )


_ACKED_OBSERVATIONS: Dict[str, set] = {}
_REPORTS: Dict[str, List[Dict[str, Any]]] = {}


@router.post("/observations/acknowledge")
async def acknowledge_observations(
    payload: Dict[str, List[str]],
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_OBSERVATION_READ)),
):
    ids = payload.get("ids", [])
    acked = _ACKED_OBSERVATIONS.setdefault(ctx.org_id, set())
    acked.update(ids)
    return {"org_id": ctx.org_id, "acknowledged": sorted(acked)}


@router.post("/correlations")
async def create_correlation(
    payload: Dict[str, Any],
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_CORRELATION_READ)),
):
    corr = CorrelationRecord(
        id=payload.get("id", f"corr-{len(_CORRELATIONS.get(ctx.org_id, [])) + 1}"),
        org_id=ctx.org_id,
        title=payload.get("title", "Correlated Signal"),
        confidence=float(payload.get("confidence", 0.85)),
        related_entities=payload.get("related_entities", []),
    )
    _CORRELATIONS.setdefault(ctx.org_id, []).insert(0, corr)
    return corr


@router.delete("/correlations/{corr_id}")
async def delete_correlation(
    corr_id: str,
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_CORRELATION_READ)),
):
    items = _CORRELATIONS.get(ctx.org_id, [])
    _CORRELATIONS[ctx.org_id] = [c for c in items if getattr(c, "id", None) != corr_id]
    return {"deleted": corr_id}


@router.get("/reports")
async def list_reports(ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_REPORT_CREATE))):
    return _REPORTS.get(ctx.org_id, [])


@router.post("/reports")
async def create_report(
    payload: Dict[str, Any],
    ctx: WorkspaceContext = Depends(require_capability(Capability.ANALYSIS_REPORT_CREATE)),
):
    rpt = {
        "id": payload.get("id", f"RPT-2026-{len(_REPORTS.get(ctx.org_id, [])) + 15}"),
        "org_id": ctx.org_id,
        "title": payload.get("title", "Analyst Intelligence Brief"),
        "created_by": ctx.uid,
    }
    _REPORTS.setdefault(ctx.org_id, []).insert(0, rpt)
    return rpt
