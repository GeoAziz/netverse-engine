from fastapi import APIRouter
from pydantic import BaseModel
from typing import List, Optional

router = APIRouter(prefix="/viewer", tags=["viewer"])

_VIEWER_CONTRIBUTIONS = [
    {
        "id": "CON-01",
        "title": "Note on NBO-01 Backup Path",
        "targetId": "site-nbo",
        "author": "J. Doe (Viewer)",
        "createdAt": "10:35Z",
        "status": "approved",
        "note": "Confirmed secondary MPLS path is carrying customer traffic cleanly.",
    }
]

_VIEWER_SUBSCRIPTIONS = [
    {"id": "sub-1", "name": "NBO-01 Nairobi Regional Hub", "kind": "site", "channel": "slack", "enabled": True},
    {"id": "sub-2", "name": "Global BGP Transit", "kind": "service", "channel": "email", "enabled": True},
    {"id": "sub-3", "name": "Critical Incidents (All Regions)", "kind": "incident", "channel": "in-app", "enabled": True},
]


class ContributionIn(BaseModel):
    title: str
    targetId: str
    note: str


@router.get("/overview")
def get_viewer_overview():
    return {
        "role": "viewer",
        "readOnly": True,
        "sitesCount": 5,
        "activeIncidents": 2,
        "servicesCount": 4,
    }


@router.get("/contributions")
def list_contributions():
    return _VIEWER_CONTRIBUTIONS


@router.post("/contributions")
def create_contribution(payload: ContributionIn):
    item = {
        "id": f"CON-0{len(_VIEWER_CONTRIBUTIONS) + 2}",
        "title": payload.title,
        "targetId": payload.targetId,
        "author": "Internal Viewer",
        "createdAt": "just now",
        "status": "pending",
        "note": payload.note,
    }
    _VIEWER_CONTRIBUTIONS.insert(0, item)
    return item


@router.get("/subscriptions")
def list_subscriptions():
    return _VIEWER_SUBSCRIPTIONS


@router.post("/subscriptions/{sub_id}/toggle")
def toggle_subscription(sub_id: str):
    for sub in _VIEWER_SUBSCRIPTIONS:
        if sub["id"] == sub_id:
            sub["enabled"] = not sub["enabled"]
            return sub
    return {"error": "not_found"}
