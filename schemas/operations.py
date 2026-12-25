from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field

from schemas.governance import ProvenanceState


class HealthStatus(str, Enum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"


class DependencyHealth(BaseModel):
    name: str
    status: HealthStatus
    latency_ms: Optional[float] = None
    detail: Optional[str] = None


class OperationsHealthResponse(BaseModel):
    org_id: str
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: ProvenanceState = "LIVE"
    core_stores: List[DependencyHealth]
    sensors_online: int
    sensors_total: int
    collection_status: HealthStatus


class SensorSummary(BaseModel):
    id: str
    org_id: str
    name: str
    interface: str
    status: str  # ONLINE | DEGRADED | RESTARTING | OFFLINE
    cpu_pct: float
    ring_buffer_pct: float
    provenance: ProvenanceState = "LIVE"
    last_heartbeat: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CaptureState(BaseModel):
    org_id: str
    running: bool
    interface: str
    bpf_filter: str = ""
    pps: int = 0
    mbps: float = 0.0
    packets_captured: int = 0
    packets_dropped: int = 0
    provenance: ProvenanceState = "LIVE"
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CaptureStartRequest(BaseModel):
    interface: str = "eth0"
    bpf_filter: str = ""


class NetworkDevice(BaseModel):
    id: str
    org_id: str
    hostname: str
    role: str
    interface: str
    ip: str
    mac: str
    mtu: int = 1500
    speed: str
    latency_ms: float
    status: str  # ONLINE | DEGRADED | OFFLINE
    rx_bytes: str
    tx_bytes: str
    provenance: ProvenanceState = "LIVE"


class NetworkLink(BaseModel):
    id: str
    org_id: str
    source_id: str
    target_id: str
    link_type: str  # PHYSICAL | LOGICAL | SPAN
    bandwidth: str
    latency_ms: float
    status: str  # HEALTHY | DEGRADED | DOWN
    provenance: ProvenanceState = "LIVE"


class DiagnosticResult(BaseModel):
    device_id: str
    action: str
    success: bool
    output: str
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
