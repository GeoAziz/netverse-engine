from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import AliasChoices, BaseModel, ConfigDict, Field


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class PolicyRule(BaseModel):
    policy_id: str
    name: str
    action_type: str
    allowed_targets: List[str] = Field(default_factory=list)
    requires_approval: bool = True
    enabled: bool = True
    created_at: str = Field(default_factory=utcnow)


class ApprovalRequest(BaseModel):
    approval_id: str
    action_id: str
    requester_uid: str
    approver_uid: Optional[str] = None
    status: Literal["pending", "approved", "denied", "expired"] = "pending"
    reason: str
    created_at: str = Field(default_factory=utcnow)
    decided_at: Optional[str] = None


class ApprovalDecision(BaseModel):
    status: Literal["approved", "denied"]
    reason: Optional[str] = None


class EnforcementActionRequest(BaseModel):
    action_type: Literal["block_ip", "isolate_device", "block_device", "rollback"]
    target: str = Field(min_length=1, max_length=253)
    reason: str = Field(min_length=3, max_length=1000)
    evidence_ids: List[str] = Field(default_factory=list)
    dry_run: bool = True


class EnforcementAction(BaseModel):
    action_id: str
    action_type: str
    target: str
    reason: str
    evidence_ids: List[str] = Field(default_factory=list)
    status: Literal["pending_approval", "approved", "denied", "planned", "executed", "rolled_back", "rejected"] = "pending_approval"
    dry_run: bool = True
    approval_id: Optional[str] = None
    created_at: str = Field(default_factory=utcnow)
    result: Dict[str, Any] = Field(default_factory=dict)


class RollbackRequest(BaseModel):
    action_id: str
    reason: str = Field(min_length=3, max_length=1000)


class RollbackRecord(BaseModel):
    rollback_id: str
    action_id: str
    status: Literal["planned", "executed", "rejected"] = "planned"
    reason: str
    created_at: str = Field(default_factory=utcnow)
    result: Dict[str, Any] = Field(default_factory=dict)


class ProvenanceState(BaseModel):
    state: Literal["LIVE", "DEGRADED", "SIMULATION", "STALE", "NO_DATA", "RESTRICTED", "ERROR"]
    source: str
    collected_at: str = Field(default_factory=utcnow)
    freshness_seconds: Optional[int] = None
    detail: Optional[str] = None


class AuditRecord(BaseModel):
    record_id: str
    org_id: str = "default"
    actor_uid: str
    action: str
    target: str
    outcome: str
    is_simulation: bool = False
    evidence_ids: List[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=utcnow)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AgentCapability(BaseModel):
    name: Literal["observe", "trace", "discover", "enforce_firewall", "isolate_device"]
    enabled: bool = True


class NetworkIdentity(BaseModel):
    network_id: str
    host_ip: Optional[str] = None
    hostname: Optional[str] = None
    interface: Optional[str] = None
    mac: Optional[str] = None


class AgentRegistration(BaseModel):
    agent_id: str
    agent_type: Literal["observation", "enforcement", "assistant"]
    capabilities: List[AgentCapability] = Field(default_factory=list)
    network_identity: NetworkIdentity
    certificate_identity: Optional[str] = Field(
        default=None,
        pattern=r"^[a-fA-F0-9]{64}$",
    )
    status: Literal["online", "offline", "revoked"] = "online"
    registered_at: str = Field(default_factory=utcnow)
    last_heartbeat: str = Field(default_factory=utcnow)


class AgentHeartbeat(BaseModel):
    status: Literal["online", "degraded"] = "online"
    observed_at: str = Field(default_factory=utcnow)
    details: Dict[str, Any] = Field(default_factory=dict)


class AgentRevocation(BaseModel):
    agent_id: str
    reason: str
    revoked_at: str = Field(default_factory=utcnow)
    revoked_by: str


class AssistantQueryRequest(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    evidence_ids: List[str] = Field(default_factory=list, max_length=10)


class EvidenceReference(BaseModel):
    evidence_id: str
    source: str
    summary: str


class AssistantQueryResponse(BaseModel):
    answer: str
    evidence: List[EvidenceReference] = Field(default_factory=list)
    network_actions_allowed: bool = False


class PacketAnalysisData(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    protocol: Optional[str] = Field(default=None, max_length=32)
    source_ip: Optional[str] = Field(
        default=None, validation_alias=AliasChoices("source_ip", "sourceIp")
    )
    source_port: Optional[int] = Field(
        default=None, ge=0, le=65535,
        validation_alias=AliasChoices("source_port", "sourcePort"),
    )
    dest_ip: Optional[str] = Field(
        default=None, validation_alias=AliasChoices("dest_ip", "destIp")
    )
    dest_port: Optional[int] = Field(
        default=None, ge=0, le=65535,
        validation_alias=AliasChoices("dest_port", "destPort"),
    )
    length: Optional[int] = Field(default=None, ge=0, le=10_000_000)
    summary: Optional[str] = Field(default=None, max_length=500)


class PacketAnalysisRequest(BaseModel):
    packet_data: PacketAnalysisData
    include_threat_analysis: bool = True
    include_recommendations: bool = True
