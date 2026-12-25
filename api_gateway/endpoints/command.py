from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query

from api_gateway.auth_context import WorkspaceContext, require_capability
from api_gateway.rbac import Capability
from api_gateway.endpoints.operations import _SENSORS, _DEVICES, _AUDIT
from api_gateway.endpoints.incidents_v2 import _INCIDENTS

router = APIRouter(tags=["command"])


@router.get("/command/summary")
async def get_command_summary(
    site_id: Optional[str] = Query(None),
    ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_READ)),
) -> Dict[str, Any]:
    """Aggregated operational summary for the Northstar Command Centre."""
    devices = _DEVICES.get(ctx.org_id, [])
    sensors = _SENSORS.get(ctx.org_id, [])
    incidents = _INCIDENTS.get(ctx.org_id, [])
    audit = _AUDIT.get(ctx.org_id, [])

    if site_id and site_id != "all":
        devices = [d for d in devices if getattr(d, "site_id", None) == site_id]
        sensors = [s for s in sensors if getattr(s, "site_id", None) == site_id]

    active_incidents = [
        i for i in incidents if getattr(i, "status", "") not in ("resolved", "closed")
    ]
    degraded_sensors = [
        s for s in sensors if getattr(s, "status", "") in ("degraded", "offline")
    ]

    return {
        "org_id": ctx.org_id,
        "site_id": site_id or "all",
        "kpis": {
            "total_devices": len(devices),
            "total_sensors": len(sensors),
            "degraded_sensors": len(degraded_sensors),
            "active_incidents": len(active_incidents),
            "audit_events": len(audit),
        },
        "active_incidents": [
            {
                "id": getattr(i, "id", ""),
                "title": getattr(i, "title", "Incident"),
                "severity": getattr(i, "severity", "medium"),
                "status": getattr(i, "status", "open"),
            }
            for i in active_incidents[:5]
        ],
        "recent_audit": [
            {
                "id": getattr(a, "id", ""),
                "action": getattr(a, "action", ""),
                "actor": getattr(a, "actor", ""),
                "timestamp": str(getattr(a, "timestamp", "")),
            }
            for a in audit[:5]
        ],
    }


@router.get("/search")
async def global_search(
    q: str = Query(..., min_length=1, max_length=100),
    ctx: WorkspaceContext = Depends(require_capability(Capability.NETWORK_READ)),
) -> Dict[str, List[Dict[str, Any]]]:
    """Cross-entity search scoped to the caller's organization."""
    needle = q.strip().lower()
    devices = _DEVICES.get(ctx.org_id, [])
    sensors = _SENSORS.get(ctx.org_id, [])
    incidents = _INCIDENTS.get(ctx.org_id, [])
    audit = _AUDIT.get(ctx.org_id, [])

    return {
        "devices": [
            {"id": d.id, "label": getattr(d, "hostname", d.id), "type": "device"}
            for d in devices
            if needle in d.id.lower() or needle in getattr(d, "hostname", "").lower()
        ][:10],
        "sensors": [
            {"id": s.id, "label": getattr(s, "name", s.id), "type": "sensor"}
            for s in sensors
            if needle in s.id.lower() or needle in getattr(s, "name", "").lower()
        ][:10],
        "incidents": [
            {"id": i.id, "label": getattr(i, "title", i.id), "type": "incident"}
            for i in incidents
            if needle in i.id.lower() or needle in getattr(i, "title", "").lower()
        ][:10],
        "audit": [
            {"id": a.id, "label": getattr(a, "action", a.id), "type": "audit"}
            for a in audit
            if needle in a.id.lower() or needle in getattr(a, "action", "").lower()
        ][:10],
    }
