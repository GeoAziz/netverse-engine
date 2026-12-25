from datetime import datetime, timezone
from typing import List, Literal, Optional
from pydantic import BaseModel, Field

from schemas.governance import ProvenanceState


class Observation(BaseModel):
    id: str
    org_id: str
    source: str
    device_id: str
    summary: str
    protocol: str
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: ProvenanceState = "LIVE"


class Anomaly(BaseModel):
    id: str
    org_id: str
    title: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    metric: str
    deviation: str
    device_id: str
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: ProvenanceState = "LIVE"


class EvidenceItem(BaseModel):
    id: str
    org_id: str
    investigation_id: str
    source_ref: str
    summary: str
    submitted_by: str
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: ProvenanceState = "LIVE"


class EvidenceCreateRequest(BaseModel):
    source_ref: str
    summary: str


class Investigation(BaseModel):
    id: str
    org_id: str
    title: str
    scope: str
    objective: str
    status: Literal["OPEN", "IN_PROGRESS", "COMPLETED", "ARCHIVED"] = "OPEN"
    assigned_to: str
    incident_id: Optional[str] = None
    findings: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class InvestigationCreateRequest(BaseModel):
    title: str
    scope: str
    objective: str


class InvestigationUpdateRequest(BaseModel):
    status: Optional[Literal["OPEN", "IN_PROGRESS", "COMPLETED", "ARCHIVED"]] = None
    findings: Optional[List[str]] = None
    incident_id: Optional[str] = None


class CorrelationRecord(BaseModel):
    id: str
    org_id: str
    source_ref: str
    target_ref: str
    method: Literal["DETERMINISTIC", "STATISTICAL", "AI_INFERRED"]
    confidence: float
    basis: str
    provenance: ProvenanceState = "LIVE"


class FindingsBrief(BaseModel):
    org_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    generated_by: str
    open_investigations: int
    active_anomalies: int
    evidence_count: int
    provenance: ProvenanceState = "LIVE"
    highlights: List[str]
