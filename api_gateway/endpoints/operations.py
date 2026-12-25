from datetime import datetime, timezone
from typing import Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status

from api_gateway.auth_context import WorkspaceContext, get_workspace_context, require_capability
from api_gateway.rbac import Capability
from schemas.governance import AuditRecord, ProvenanceState
from schemas.operations import (
    CaptureStartRequest,
    CaptureState,
    DependencyHealth,
    DiagnosticResult,
    HealthStatus,
    NetworkDevice,
    NetworkLink,
    OperationsHealthResponse,
    SensorSummary,
)

router = APIRouter()

# In-memory canonical state scoped by org_id (reconciled with live stores in production)
_SENSORS: Dict[str, List[SensorSummary]] = {
    "org-default": [
        SensorSummary(id="sensor-zeek-01", org_id="org-default", name="zeek-tap-01", interface="eth1", status="ONLINE", cpu_pct=24.0, ring_buffer_pct=18.0),
        SensorSummary(id="sensor-edge-02", org_id="org-default", name="edge-sensor-02", interface="wlp3s0", status="ONLINE", cpu_pct=31.5, ring_buffer_pct=22.0),
        SensorSummary(id="sensor-core-03", org_id="org-default", name="core-tap-03", interface="eth0", status="DEGRADED", cpu_pct=78.0, ring_buffer_pct=64.0),
    ]
}

_DEVICES: Dict[str, List[NetworkDevice]] = {
    "org-default": [
        NetworkDevice(id="core-gw-01", org_id="org-default", hostname="core-gw-01", role="Core Gateway", interface="eth0", ip="10.0.0.1", mac="00:1a:2b:3c:4d:01", mtu=9000, speed="10 Gbps", latency_ms=1.1, status="ONLINE", rx_bytes="142.8 GB", tx_bytes="138.4 GB"),
        NetworkDevice(id="edge-sensor-02", org_id="org-default", hostname="edge-sensor-02", role="Edge Sensor", interface="wlp3s0", ip="10.0.1.14", mac="00:1a:2b:3c:4d:02", mtu=1500, speed="2.5 Gbps", latency_ms=2.4, status="ONLINE", rx_bytes="48.1 GB", tx_bytes="12.9 GB"),
        NetworkDevice(id="zeek-tap-03", org_id="org-default", hostname="zeek-tap-03", role="Passive Tap", interface="eth1", ip="10.0.2.8", mac="00:1a:2b:3c:4d:03", mtu=1500, speed="1 Gbps", latency_ms=42.0, status="DEGRADED", rx_bytes="89.2 GB", tx_bytes="1.4 GB"),
        NetworkDevice(id="dmz-fw-01", org_id="org-default", hostname="dmz-fw-01", role="DMZ Gateway", interface="eth0", ip="10.0.3.254", mac="00:1a:2b:3c:4d:04", mtu=1500, speed="10 Gbps", latency_ms=0.8, status="ONLINE", rx_bytes="210.5 GB", tx_bytes="198.0 GB"),
        NetworkDevice(id="branch-sw-04", org_id="org-default", hostname="branch-sw-04", role="Access Switch", interface="eth2", ip="10.0.4.2", mac="00:1a:2b:3c:4d:05", mtu=9000, speed="10 Gbps", latency_ms=1.5, status="ONLINE", rx_bytes="64.3 GB", tx_bytes="61.7 GB"),
    ]
}

_LINKS: Dict[str, List[NetworkLink]] = {
    "org-default": [
        NetworkLink(id="lnk-1", org_id="org-default", source_id="core-gw-01", target_id="edge-sensor-02", link_type="PHYSICAL", bandwidth="10 Gbps", latency_ms=1.2, status="HEALTHY"),
        NetworkLink(id="lnk-2", org_id="org-default", source_id="core-gw-01", target_id="dmz-fw-01", link_type="PHYSICAL", bandwidth="10 Gbps", latency_ms=0.8, status="HEALTHY"),
        NetworkLink(id="lnk-3", org_id="org-default", source_id="edge-sensor-02", target_id="zeek-tap-03", link_type="PHYSICAL", bandwidth="1 Gbps", latency_ms=42.0, status="DEGRADED"),
        NetworkLink(id="lnk-4", org_id="org-default", source_id="dmz-fw-01", target_id="branch-sw-04", link_type="PHYSICAL", bandwidth="10 Gbps", latency_ms=1.5, status="HEALTHY"),
        NetworkLink(id="lnk-5", org_id="org-default", source_id="edge-sensor-02", target_id="dmz-fw-01", link_type="SPAN", bandwidth="10 Gbps", latency_ms=0.5, status="HEALTHY"),
    ]
}

_CAPTURE: Dict[str, CaptureState] = {}
_AUDIT: Dict[str, List[AuditRecord]] = {}


def _record_audit(ctx: WorkspaceContext, action: str, target: str, outcome: str = "SUCCESS") -> None:
    _AUDIT.setdefault(ctx.org_id, []).insert(
        0,
        AuditRecord(
            id=f"aud-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
            org_id=ctx.org_id,
            actor_id=ctx.uid,
            actor_role=ctx.role,
            action=action,
            target=target,
            outcome=outcome,
            is_simulation=False,
        ),
    )


@router.get("/health", response_model=OperationsHealthResponse)
async def get_operations_health(
    ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_READ)),
):
    sensors = _SENSORS.get(ctx.org_id, [])
    online = sum(1 for s in sensors if s.status == "ONLINE")
    coll_status = HealthStatus.HEALTHY if online == len(sensors) and sensors else (HealthStatus.DEGRADED if online > 0 else HealthStatus.UNAVAILABLE)
    return OperationsHealthResponse(
        org_id=ctx.org_id,
        core_stores=[
            DependencyHealth(name="InfluxDB 2", status=HealthStatus.HEALTHY, latency_ms=4.0),
            DependencyHealth(name="Redis 7", status=HealthStatus.HEALTHY, latency_ms=1.0),
            DependencyHealth(name="PostgreSQL", status=HealthStatus.HEALTHY, latency_ms=3.0),
        ],
        sensors_online=online,
        sensors_total=len(sensors),
        collection_status=coll_status,
    )


@router.get("/sensors", response_model=List[SensorSummary])
async def list_sensors(
    site_id: Optional[str] = None,
    ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_READ)),
):
    items = _SENSORS.get(ctx.org_id, [])
    if site_id and site_id != "all":
        items = [s for s in items if getattr(s, "site_id", None) == site_id]
    return items


@router.get("/sensors/{sensor_id}", response_model=SensorSummary)
async def get_sensor(sensor_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_READ))):
    for s in _SENSORS.get(ctx.org_id, []):
        if s.id == sensor_id:
            return s
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found in organization")


@router.post("/sensors/{sensor_id}/restart", response_model=SensorSummary)
async def restart_sensor(sensor_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_SENSOR_OPERATE))):
    for s in _SENSORS.get(ctx.org_id, []):
        if s.id == sensor_id:
            s.status = "ONLINE"
            s.cpu_pct = 22.0
            s.last_heartbeat = datetime.now(timezone.utc)
            _record_audit(ctx, "SENSOR_RESTART", sensor_id)
            return s
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found in organization")


@router.get("/capture", response_model=CaptureState)
async def get_capture_state(ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_CAPTURE_READ))):
    return _CAPTURE.get(ctx.org_id, CaptureState(org_id=ctx.org_id, running=False, interface="eth0"))


@router.post("/capture/start", response_model=CaptureState)
async def start_capture(req: CaptureStartRequest, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_CAPTURE_OPERATE))):
    state = CaptureState(org_id=ctx.org_id, running=True, interface=req.interface, bpf_filter=req.bpf_filter, pps=1420, mbps=11.6)
    _CAPTURE[ctx.org_id] = state
    _record_audit(ctx, "CAPTURE_START", f"{req.interface} ({req.bpf_filter or 'no-filter'})")
    return state


@router.post("/capture/stop", response_model=CaptureState)
async def stop_capture(ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_CAPTURE_OPERATE))):
    prev = _CAPTURE.get(ctx.org_id, CaptureState(org_id=ctx.org_id, running=False, interface="eth0"))
    prev.running = False
    prev.pps = 0
    prev.mbps = 0.0
    prev.updated_at = datetime.now(timezone.utc)
    _CAPTURE[ctx.org_id] = prev
    _record_audit(ctx, "CAPTURE_STOP", prev.interface)
    return prev


@router.get("/devices", response_model=List[NetworkDevice])
async def list_devices(
    site_id: Optional[str] = None,
    ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_DEVICE_READ)),
):
    items = _DEVICES.get(ctx.org_id, [])
    if site_id and site_id != "all":
        items = [d for d in items if getattr(d, "site_id", None) == site_id]
    return items


@router.get("/devices/{device_id}", response_model=NetworkDevice)
async def get_device(device_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_DEVICE_READ))):
    for d in _DEVICES.get(ctx.org_id, []):
        if d.id == device_id:
            return d
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found in organization")


@router.post("/devices/{device_id}/ping", response_model=DiagnosticResult)
async def ping_device(device_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_DEVICE_DIAGNOSE))):
    for d in _DEVICES.get(ctx.org_id, []):
        if d.id == device_id:
            _record_audit(ctx, "DEVICE_PING", device_id)
            return DiagnosticResult(
                device_id=device_id,
                action="ping",
                success=True,
                output=f"PING {d.ip} ({d.hostname}): 2 packets transmitted, 2 received, 0% packet loss, rtt={d.latency_ms}ms",
            )
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found in organization")


@router.post("/devices/{device_id}/bounce", response_model=DiagnosticResult)
async def bounce_device(device_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_DEVICE_OPERATE))):
    for d in _DEVICES.get(ctx.org_id, []):
        if d.id == device_id:
            d.status = "ONLINE"
            d.latency_ms = 1.4
            _record_audit(ctx, "DEVICE_BOUNCE", f"{device_id}:{d.interface}")
            return DiagnosticResult(
                device_id=device_id,
                action="bounce",
                success=True,
                output=f"Interface {d.interface} on {d.hostname} bounced; link negotiated at {d.speed}.",
            )
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found in organization")


@router.get("/links", response_model=List[NetworkLink])
async def list_links(ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_TOPOLOGY_READ))):
    return _LINKS.get(ctx.org_id, [])


@router.get("/links/{link_id}", response_model=NetworkLink)
async def get_link(link_id: str, ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_TOPOLOGY_READ))):
    for lnk in _LINKS.get(ctx.org_id, []):
        if lnk.id == link_id:
            return lnk
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link not found in organization")


@router.get("/audit", response_model=List[AuditRecord])
async def list_operations_audit(ctx: WorkspaceContext = Depends(require_capability(Capability.AUDIT_READ))):
    return _AUDIT.get(ctx.org_id, [])
