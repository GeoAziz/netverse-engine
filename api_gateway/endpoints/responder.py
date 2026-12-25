from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/responder", tags=["responder"])

_INCIDENTS = [
    {
        "id": "INC-2026-4091",
        "title": "NBO-01 ⇄ FRA-01 BGP Peering Instability",
        "severity": "critical",
        "status": "mitigating",
        "commander": "R. Osei",
        "site": "NBO-01",
        "majorMode": True,
    },
    {
        "id": "INC-2026-4088",
        "title": "GRU-01 Subsea Fiber Reroute Latency",
        "severity": "medium",
        "status": "monitoring",
        "commander": "L. Silva",
        "site": "GRU-01",
        "majorMode": False,
    },
]

_PLAYBOOKS = [
    {"id": "PB-BGP-04", "title": "BGP Route-Map Drift Rollback & Peer Reset", "stepsDone": 2, "stepsTotal": 4, "status": "running"},
    {"id": "PB-DR-02", "title": "Failover NBO-01 Transit to Secondary Carrier", "stepsDone": 0, "stepsTotal": 3, "status": "ready"},
]


class IncidentIn(BaseModel):
    title: str
    severity: str
    site: str


@router.get("/command")
def get_responder_command():
    return {
        "activeIncidents": len(_INCIDENTS),
        "majorIncidents": sum(1 for i in _INCIDENTS if i["majorMode"]),
        "incidents": _INCIDENTS,
        "playbooks": _PLAYBOOKS,
    }


@router.get("/incidents")
def list_responder_incidents():
    return _INCIDENTS


@router.post("/incidents")
def create_responder_incident(payload: IncidentIn):
    item = {
        "id": f"INC-2026-{4092 + len(_INCIDENTS)}",
        "title": payload.title,
        "severity": payload.severity,
        "status": "triaging",
        "commander": "On-Call Responder",
        "site": payload.site,
        "majorMode": payload.severity == "critical",
    }
    _INCIDENTS.insert(0, item)
    return item


@router.post("/playbooks/{pb_id}/advance")
def advance_playbook(pb_id: str):
    for pb in _PLAYBOOKS:
        if pb["id"] == pb_id:
            if pb["stepsDone"] < pb["stepsTotal"]:
                pb["stepsDone"] += 1
            pb["status"] = "completed" if pb["stepsDone"] == pb["stepsTotal"] else "running"
            return pb
    return {"error": "not_found"}
