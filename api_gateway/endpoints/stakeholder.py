from fastapi import APIRouter
from pydantic import BaseModel
from typing import Dict, List

router = APIRouter(prefix="/stakeholder", tags=["stakeholder"])

_ORG_CONTEXT = {
    "orgId": "ORG-ACME-GLOBAL",
    "name": "Acme Global Networks",
    "tier": "Enterprise Strategic Partner",
    "primaryRegion": "AF-EAST / EU-CENTRAL",
    "accountLead": "E. Vance",
    "slaTarget": "99.95%",
}

_ENGAGEMENTS = [
    {
        "id": "ENG-2026-01",
        "title": "NBO-01 ⇄ FRA-01 Subsea & BGP Resilience",
        "status": "active",
        "severity": "critical",
        "owner": "A. Okafor",
        "region": "AF-EAST",
        "rttMs": [38, 41, 142, 138, 129, 142],
        "slaCompliancePct": 98.4,
    },
    {
        "id": "ENG-2026-02",
        "title": "APAC Edge Anycast Expansion (SIN-01)",
        "status": "on-track",
        "severity": "low",
        "owner": "M. Chen",
        "region": "AP-SOUTH",
        "rttMs": [24, 23, 25, 24, 24, 23],
        "slaCompliancePct": 99.99,
    },
]

_WORKFLOWS = [
    {
        "id": "WF-101",
        "title": "Approve Emergency BGP Rollback Brief (INC-2026-4091)",
        "stage": "Executive Sign-Off",
        "status": "pending",
        "requestedBy": "NetOps Command",
        "due": "Today 14:00Z",
    },
    {
        "id": "WF-102",
        "title": "Q1 Subsea Capacity Renewal — EU-CENTRAL",
        "stage": "Commercial Review",
        "status": "approved",
        "requestedBy": "Procurement",
        "due": "2026-12-30",
    },
]

_SERVICES = [
    {"id": "SVC-BGP", "name": "Global BGP Transit", "slaPct": 99.9, "actualPct": 98.4, "status": "degraded"},
    {"id": "SVC-DNS", "name": "Anycast Recursive DNS", "slaPct": 99.99, "actualPct": 99.99, "status": "operational"},
    {"id": "SVC-SDW", "name": "SD-WAN Control Plane", "slaPct": 99.95, "actualPct": 99.96, "status": "operational"},
]

_COMMERCIAL = {
    "annualContractValue": "\$2.4M",
    "renewalDate": "2027-06-30",
    "procurementItems": [
        {"id": "PO-8841", "vendor": "Equinix FRA5", "item": "100G Cross-Connect", "amount": "\$48,000", "status": "active"},
        {"id": "PO-8849", "vendor": "Liquid Intelligent", "item": "NBO-01 Diverse Fiber", "amount": "\$112,000", "status": "pending"},
    ],
    "insurance": {
        "policyId": "INS-CYBER-2026",
        "coverage": "\$15M",
        "riskScore": "Medium (BGP Drift Exposure)",
    },
}

_GOVERNANCE = {
    "ipAssets": [
        {"id": "IP-01", "title": "NetVerse Autonomous BGP Drift Correlator", "status": "Patented", "owner": "R&D"},
    ],
    "risks": [
        {"id": "RSK-01", "title": "Single-carrier dependency on NBO-01 primary transit", "level": "high", "mitigation": "PO-8849 diverse fiber"},
    ],
    "ecosystem": [
        {"id": "ECO-01", "name": "Equinix", "role": "Colocation & IX"},
        {"id": "ECO-02", "name": "Cloudflare", "role": "Anycast Edge"},
    ],
    "audit": [
        {"id": "AUD-901", "actor": "E. Vance", "action": "Reviewed ENG-2026-01 SLA impact", "time": "10:42Z"},
    ],
}


@router.get("/overview")
def get_stakeholder_overview():
    return {
        "org": _ORG_CONTEXT,
        "kpis": {
            "activeEngagements": len(_ENGAGEMENTS),
            "pendingApprovals": sum(1 for w in _WORKFLOWS if w["status"] == "pending"),
            "aggregateSlaPct": 99.45,
            "annualContractValue": _COMMERCIAL["annualContractValue"],
        },
        "engagements": _ENGAGEMENTS,
        "workflows": _WORKFLOWS,
    }


@router.get("/engagements")
def list_engagements():
    return _ENGAGEMENTS


@router.get("/services")
def list_services():
    return _SERVICES


@router.get("/commercial")
def get_commercial():
    return _COMMERCIAL


@router.get("/governance")
def get_governance():
    return _GOVERNANCE


@router.post("/workflows/{wf_id}/approve")
def approve_workflow(wf_id: str):
    for wf in _WORKFLOWS:
        if wf["id"] == wf_id:
            wf["status"] = "approved"
            return wf
    return {"error": "not_found"}
