from fastapi import APIRouter, Depends, HTTPException, Query
from starlette.concurrency import run_in_threadpool
from .auth import require_security_observe, require_security_operate
from core.config import settings
from pydantic import BaseModel, Field
from typing import List, Optional, Literal
from datetime import datetime, timezone
from uuid import uuid4
import os
import logging
from services.incident_store import IncidentStoreError, create_incident_store

router = APIRouter()
logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data")
INCIDENTS_FILE = os.path.join(DATA_DIR, "incidents.json")

IncidentStatus = Literal["new", "triaged", "investigating", "contained", "resolved", "closed"]
IncidentSeverity = Literal["low", "medium", "high", "critical"]


class TimelineEvent(BaseModel):
    id: str
    timestamp: str
    actor: str
    event_type: Literal["created", "status_change", "assignment", "severity_change", "note", "ai_report"]
    message: str


class ThreatIndicator(BaseModel):
    indicator_type: str
    value: str
    severity: str
    confidence: float = 0.9
    source: Optional[str] = None


class IncidentCreate(BaseModel):
    title: str
    description: str = ""
    severity: IncidentSeverity = "medium"
    incident_type: str = "intrusion"
    assignee: Optional[str] = None
    affected_assets: List[str] = Field(default_factory=list)
    threat_indicators: List[ThreatIndicator] = Field(default_factory=list)
    detection_method: str = "manual"
    actor: Optional[str] = None


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[IncidentSeverity] = None
    status: Optional[IncidentStatus] = None
    assignee: Optional[str] = None
    affected_assets: Optional[List[str]] = None
    actor: Optional[str] = None


class NoteCreate(BaseModel):
    message: str
    actor: Optional[str] = None


class IncidentRecord(BaseModel):
    id: str
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    incident_type: str
    assignee: Optional[str] = None
    affected_assets: List[str] = Field(default_factory=list)
    threat_indicators: List[ThreatIndicator] = Field(default_factory=list)
    detection_method: str = "manual"
    timeline: List[TimelineEvent] = Field(default_factory=list)
    created_at: str
    updated_at: str
    resolved_at: Optional[str] = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _seed_incidents() -> List[dict]:
    now = _now_iso()
    return [
        {
            "id": "INC-2026-0001",
            "title": "Suspicious C2 Beacon from Workstations",
            "description": "Outbound periodic HTTPS connections detected to known Cobalt Strike C2 infrastructure.",
            "severity": "critical",
            "status": "investigating",
            "incident_type": "c2_communication",
            "assignee": "Alice Chen",
            "affected_assets": ["WS-FIN-042", "10.20.4.118"],
            "threat_indicators": [
                {
                    "indicator_type": "ip",
                    "value": "185.220.101.45",
                    "severity": "critical",
                    "confidence": 0.96,
                    "source": "ThreatFeed-Alpha",
                }
            ],
            "detection_method": "network_anomaly",
            "timeline": [
                {
                    "id": "EVT-1",
                    "timestamp": now,
                    "actor": "NetVerse SIEM",
                    "event_type": "created",
                    "message": "Incident created from high-confidence C2 beacon alert.",
                },
                {
                    "id": "EVT-2",
                    "timestamp": now,
                    "actor": "Alice Chen",
                    "event_type": "status_change",
                    "message": "Status changed from new to investigating.",
                },
            ],
            "created_at": now,
            "updated_at": now,
            "resolved_at": None,
        },
        {
            "id": "INC-2026-0002",
            "title": "Brute Force SSH Attempts on Bastion",
            "description": "Over 1,200 failed SSH login attempts from multiple external IPs within 10 minutes.",
            "severity": "high",
            "status": "triaged",
            "incident_type": "brute_force",
            "assignee": "Marcus Vance",
            "affected_assets": ["bastion-prod-01"],
            "threat_indicators": [
                {
                    "indicator_type": "ip",
                    "value": "45.155.205.91",
                    "severity": "high",
                    "confidence": 0.88,
                    "source": "AuthLogs",
                }
            ],
            "detection_method": "siem_rule",
            "timeline": [
                {
                    "id": "EVT-1",
                    "timestamp": now,
                    "actor": "NetVerse SIEM",
                    "event_type": "created",
                    "message": "Incident created from SSH brute-force correlation rule.",
                }
            ],
            "created_at": now,
            "updated_at": now,
            "resolved_at": None,
        },
    ]


def _get_incident_store():
    try:
        return create_incident_store(
            settings.INCIDENT_STORE_BACKEND,
            INCIDENTS_FILE,
            _seed_incidents,
        )
    except IncidentStoreError as exc:
        logger.error("Incident storage configuration failed: %s", exc)
        raise HTTPException(
            status_code=503, detail="Incident storage unavailable"
        ) from exc


async def _store_call(operation, *args):
    try:
        return await run_in_threadpool(operation, *args)
    except IncidentStoreError as exc:
        logger.error("Incident storage operation failed: %s", exc)
        raise HTTPException(
            status_code=503, detail="Incident storage unavailable"
        ) from exc


@router.get("/incidents", response_model=List[IncidentRecord])
async def list_incidents(
    status: Optional[IncidentStatus] = Query(None),
    severity: Optional[IncidentSeverity] = Query(None),
    assignee: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    current_user: dict = Depends(require_security_observe),
):
    incidents = await _store_call(_get_incident_store().list_incidents)

    results = incidents
    if status:
        results = [i for i in results if i["status"] == status]
    if severity:
        results = [i for i in results if i["severity"] == severity]
    if assignee:
        results = [i for i in results if (i.get("assignee") or "").lower() == assignee.lower()]
    if search:
        q = search.lower()
        results = [
            i for i in results
            if q in i["title"].lower() or q in i["description"].lower() or q in i["id"].lower()
        ]
    return results


@router.post("/incidents", response_model=IncidentRecord, status_code=201)
async def create_incident(
    payload: IncidentCreate,
    current_user: dict = Depends(require_security_operate),
):
    actor = current_user.email or current_user.uid
    now = _now_iso()
    inc_id = f"INC-{datetime.now(timezone.utc).year}-{uuid4().hex[:8].upper()}"
    new_inc = {
        "id": inc_id,
        "title": payload.title,
        "description": payload.description,
        "severity": payload.severity,
        "status": "new",
        "incident_type": payload.incident_type,
        "assignee": payload.assignee,
        "affected_assets": payload.affected_assets,
        "threat_indicators": [t.model_dump() for t in payload.threat_indicators],
        "detection_method": payload.detection_method,
        "timeline": [
            {
                "id": f"EVT-{uuid4().hex}",
                "timestamp": now,
                "actor": actor,
                "event_type": "created",
                "message": f"Incident {inc_id} created.",
            }
        ],
        "created_at": now,
        "updated_at": now,
        "resolved_at": None,
    }
    return await _store_call(_get_incident_store().create_incident, new_inc)


@router.get("/incidents/{incident_id}", response_model=IncidentRecord)
async def get_incident(
    incident_id: str,
    current_user: dict = Depends(require_security_observe),
):
    incident = await _store_call(
        _get_incident_store().get_incident, incident_id
    )
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return incident


@router.patch("/incidents/{incident_id}", response_model=IncidentRecord)
async def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    current_user: dict = Depends(require_security_operate),
):
    actor = current_user.email or current_user.uid
    def apply_update(incident):
        now = _now_iso()
        if payload.title is not None:
            incident["title"] = payload.title
        if payload.description is not None:
            incident["description"] = payload.description
        if payload.affected_assets is not None:
            incident["affected_assets"] = payload.affected_assets
        if payload.severity is not None and payload.severity != incident["severity"]:
            old_severity = incident["severity"]
            incident["severity"] = payload.severity
            incident["timeline"].append({
                "id": f"EVT-{uuid4().hex}-sev",
                "timestamp": now,
                "actor": actor,
                "event_type": "severity_change",
                "message": f"Severity changed from {old_severity} to {payload.severity}.",
            })
        if payload.status is not None and payload.status != incident["status"]:
            old_status = incident["status"]
            incident["status"] = payload.status
            if payload.status in ("resolved", "closed") and not incident.get("resolved_at"):
                incident["resolved_at"] = now
            incident["timeline"].append({
                "id": f"EVT-{uuid4().hex}-st",
                "timestamp": now,
                "actor": actor,
                "event_type": "status_change",
                "message": f"Status changed from {old_status} to {payload.status}.",
            })
        if payload.assignee is not None and payload.assignee != incident.get("assignee"):
            incident["assignee"] = payload.assignee or None
            incident["timeline"].append({
                "id": f"EVT-{uuid4().hex}-asg",
                "timestamp": now,
                "actor": actor,
                "event_type": "assignment",
                "message": f"Assigned to {incident['assignee'] or 'Unassigned'}.",
            })
        incident["updated_at"] = now
        return incident

    updated = await _store_call(
        _get_incident_store().update_incident, incident_id, apply_update
    )
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return updated


@router.post("/incidents/{incident_id}/notes", response_model=IncidentRecord)
async def add_incident_note(
    incident_id: str,
    payload: NoteCreate,
    current_user: dict = Depends(require_security_operate),
):
    actor = current_user.email or current_user.uid
    def add_note(incident):
        now = _now_iso()
        incident["timeline"].append({
            "id": f"EVT-{uuid4().hex}-note",
            "timestamp": now,
            "actor": actor,
            "event_type": "note",
            "message": payload.message,
        })
        incident["updated_at"] = now
        return incident

    updated = await _store_call(
        _get_incident_store().update_incident, incident_id, add_note
    )
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return updated
