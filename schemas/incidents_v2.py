from datetime import datetime, timezone
from typing import List, Literal, Optional
from pydantic import BaseModel, Field

from schemas.governance import ProvenanceState

IncidentLifecycleState = Literal[
    "DECLARED",
    "ACKNOWLEDGED",
    "ACTIVE_RESPONSE",
    "MONITORING",
    "RESOLVED",
    "CLOSED",
]


class CandidateIncident(BaseModel):
    id: str
    org_id: str
    title: str
    rationale: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    source_investigation_id: Optional[str] = None
    submitted_by: str
    status: Literal["PENDING", "DECLARED", "REJECTED"] = "PENDING"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CandidateCreateRequest(BaseModel):
    title: str
    rationale: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    source_investigation_id: Optional[str] = None


class IncidentTimelineEntry(BaseModel):
    id: str
    actor_id: str
    actor_role: str
    action: str
    detail: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SharedIncident(BaseModel):
    id: str
    org_id: str
    title: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    state: IncidentLifecycleState = "DECLARED"
    declared_by: str
    assigned_to: Optional[str] = None
    affected_devices: List[str] = Field(default_factory=list)
    investigation_ids: List[str] = Field(default_factory=list)
    provenance: ProvenanceState = "LIVE"
    declared_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IncidentTransitionRequest(BaseModel):
    target_state: IncidentLifecycleState
    note: str = ""
