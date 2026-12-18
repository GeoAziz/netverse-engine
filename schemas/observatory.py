from pydantic import BaseModel, Field
from typing import List, Optional, Literal, Dict, Any
from datetime import datetime, timezone


GeoRepresentation = Literal[
    "observed_geo",
    "estimated_geo",
    "logical_local",
    "visual_interpolation",
    "unknown",
]

ProbeStatus = Literal["responded", "timeout", "filtered", "unreachable"]
ProbeProtocol = Literal["icmp", "udp", "tcp"]
TraceLifecycleState = Literal["queued", "running", "completed", "cancelled", "failed"]


class NetworkInterface(BaseModel):
    schema_version: str = "1.0"
    interface_id: str
    name: str
    mac: str
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None
    subnet_mask: Optional[str] = None
    gateway_ip: Optional[str] = None
    dns_servers: List[str] = Field(default_factory=list)
    is_default: bool = False
    observed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Device(BaseModel):
    schema_version: str = "1.0"
    device_id: str
    primary_mac: str
    known_ips: List[str] = Field(default_factory=list)
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    mac_type: Literal["permanent", "randomized"] = "permanent"
    scope: Literal["local", "external"] = "local"
    identity_confidence: Literal["high", "medium", "low"] = "medium"
    discovery_provenance: Literal["arp", "ndp", "passive_l2", "traceroute"] = "arp"
    first_seen: str
    last_seen: str
    status: Literal["online", "offline"] = "online"
    lifecycle_state: Literal["active", "stale", "archived"] = "active"


class EnrichmentResult(BaseModel):
    ip: str
    asn: Optional[str] = None
    org: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    geo_representation: GeoRepresentation = "unknown"
    confidence: Literal["high", "medium", "low", "none"] = "none"


class TraceHop(BaseModel):
    hop_number: int
    ip: Optional[str] = None
    hostname: Optional[str] = None
    rtts_ms: List[float] = Field(default_factory=list)
    probes_sent: int = 3
    responses_received: int = 0
    timeouts: int = 0
    probe_timeout_pct: float = 0.0
    probe_status: ProbeStatus = "timeout"
    destination_reachable: bool = False
    measurement_confidence: Literal["high", "partial", "low"] = "low"
    geo_representation: GeoRepresentation = "unknown"
    enrichment: Optional[EnrichmentResult] = None


class TraceRoute(BaseModel):
    schema_version: str = "1.0"
    trace_id: str
    destination: str
    resolved_ip: str
    protocol: ProbeProtocol = "icmp"
    status: TraceLifecycleState = "queued"
    requested_by: str
    created_at: str
    completed_at: Optional[str] = None
    hops: List[TraceHop] = Field(default_factory=list)


PrivilegeState = Literal["full", "limited", "unavailable"]
SocketFamily = Literal["IPv4", "IPv6", "Unix", "other"]
SocketType = Literal["TCP", "UDP", "TCP_LISTEN", "UNIX", "other"]


class ObservabilityEvidence(BaseModel):
    schema_version: str = "1.0"
    evidence_id: str
    observed_at: str
    source: str


class SocketObservation(ObservabilityEvidence):
    family: SocketFamily = "other"
    socket_type: SocketType = "other"
    local_address: Optional[str] = None
    local_port: Optional[int] = None
    remote_address: Optional[str] = None
    remote_port: Optional[int] = None
    state: str = "UNKNOWN"
    pid: Optional[int] = None
    process_name: Optional[str] = None


class ProcessObservation(ObservabilityEvidence):
    pid: int
    name: str
    exe: Optional[str] = None
    cmdline: List[str] = Field(default_factory=list)
    username: Optional[str] = None
    status: Optional[str] = None
    parent_pid: Optional[int] = None
    privilege_state: PrivilegeState = "limited"


class FlowKey(BaseModel):
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None


class FlowObservation(ObservabilityEvidence):
    flow_key: FlowKey
    packets: int = 0
    bytes: int = 0
    first_seen: str
    last_seen: str
    protocol_metadata: Dict[str, Any] = Field(default_factory=dict)


class DetectionCorrelation(BaseModel):
    enabled: bool = False
    event_types: List[str] = Field(default_factory=list)
    window_seconds: int = Field(300, ge=1, le=86400)
    threshold: int = Field(1, ge=1)
    group_by: List[str] = Field(default_factory=list)


class RuleSuppression(BaseModel):
    enabled: bool = False
    reason: Optional[str] = None
    scope: List[str] = Field(default_factory=list)
    expires_at: Optional[str] = None


class DetectionRule(BaseModel):
    schema_version: str = "1.0"
    rule_id: str
    rule_version: str = "1"
    name: str
    description: str = ""
    enabled: bool = True
    severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    indicators: List[str] = Field(default_factory=list)
    indicator_type: Literal["ip", "domain", "url", "hash", "email", "cidr", "any"] = "any"
    correlation: DetectionCorrelation = Field(default_factory=DetectionCorrelation)
    false_positive_notes: str = ""
    suppression: RuleSuppression = Field(default_factory=RuleSuppression)
    tags: List[str] = Field(default_factory=list)
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class AlertRecord(BaseModel):
    schema_version: str = "1.0"
    alert_id: str
    evidence_id: str
    rule_id: Optional[str] = None
    rule_version: Optional[str] = None
    title: str
    description: str = ""
    severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    status: Literal["open", "acknowledged", "investigating", "resolved", "suppressed", "false_positive"] = "open"
    false_positive: bool = False
    suppression: Optional[RuleSuppression] = None
    source: str = "detection-engine"
    observed_at: str
    created_at: str
    updated_at: str
