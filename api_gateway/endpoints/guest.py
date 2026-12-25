from fastapi import APIRouter

router = APIRouter(prefix="/guest", tags=["guest"])

_COMMUNITIES = [
    {"id": "COM-01", "name": "AF-EAST Peering Forum", "members": 142, "region": "Africa East", "topic": "BGP & IXP Resilience"},
    {"id": "COM-02", "name": "Open Telemetry Working Group", "members": 89, "region": "Global", "topic": "gNMI & Synthetic Probes"},
]

_OPPORTUNITIES = [
    {"id": "OPP-01", "title": "Subsea Fiber Diversity Grant — Mombasa/Nairobi", "type": "Grant", "deadline": "2027-01-15", "budget": "$250,000"},
    {"id": "OPP-02", "title": "Open-Source BGP Anomaly Dataset Challenge", "type": "RFP", "deadline": "2027-02-01", "budget": "$50,000"},
]

_PUBLIC_APIS = [
    {"id": "api-status", "name": "Public PoP Status API", "method": "GET", "path": "/api/v1/guest/explore", "rateLimit": "60 req/min"},
    {"id": "api-advisories", "name": "Open Advisories Feed", "method": "GET", "path": "/api/v1/guest/intelligence", "rateLimit": "120 req/min"},
]


@router.get("/explore")
def get_guest_explore():
    return {"regions": ["AF-EAST", "EU-CENTRAL", "AP-SOUTH", "US-EAST", "SA-EAST"], "publicPoPs": 5}


@router.get("/communities")
def list_communities():
    return _COMMUNITIES


@router.get("/intelligence")
def get_public_intelligence():
    return {
        "advisories": [
            {"id": "PUB-ADV-01", "title": "AF-EAST Transit Degradation", "severity": "high", "region": "AF-EAST"},
            {"id": "PUB-ADV-02", "title": "GRU-01 Scheduled Optical Maintenance", "severity": "low", "region": "SA-EAST"},
        ]
    }


@router.get("/opportunities")
def list_opportunities():
    return _OPPORTUNITIES


@router.get("/developers")
def list_public_apis():
    return _PUBLIC_APIS
