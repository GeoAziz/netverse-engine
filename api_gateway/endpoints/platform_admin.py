from fastapi import APIRouter
from pydantic import BaseModel
import hashlib

router = APIRouter(prefix="/platform-admin", tags=["platform-admin"])

_TENANTS = [
    {"id": "TNT-ACME", "name": "Acme Global Networks", "tier": "Enterprise", "region": "AF-EAST", "status": "active", "monthlySpend": 48000},
    {"id": "TNT-NOVA", "name": "Nova FinTech Corp", "tier": "Strategic", "region": "EU-CENTRAL", "status": "active", "monthlySpend": 72500},
    {"id": "TNT-KAI", "name": "Kairos Logistics", "tier": "Standard", "region": "AP-SOUTH", "status": "provisioning", "monthlySpend": 19200},
]

_JIT_SESSIONS = [
    {"requestId": "JIT-801", "actor": "E. Vance", "scope": "TNT-ACME / BGP Policy", "ttl": "45m", "status": "active", "ticketRef": "CHG-4091"},
    {"requestId": "JIT-802", "actor": "K. Mensah", "scope": "HSM Key Rotation", "ttl": "30m", "status": "pending", "ticketRef": "CHG-4095"},
]

_BREAK_GLASS = [
    {"id": "BG-104", "actor": "On-Call SRE", "scopeTarget": "NBO-01 Core Plane", "ticketRef": "INC-2026-4091", "status": "active", "reviewStatus": "Pending Review"},
]

_CRYPTO_KEYS = [
    {"id": "HSM-KEY-01", "alias": "root-signing-ca-2026", "algo": "ECDSA-P384", "rotationDays": 42, "status": "healthy"},
    {"id": "HSM-KEY-02", "alias": "telemetry-ingest-hmac", "algo": "HMAC-SHA256", "rotationDays": 12, "status": "rotate-soon"},
]

_SLOS = [
    {"id": "SVC-PAY", "name": "Global Settlement API", "targetPct": 99.95, "actualPct": 99.82, "p95Ms": 142, "errorBudgetPct": 28},
    {"id": "SVC-TEL", "name": "Telemetry Stream Ingest", "targetPct": 99.90, "actualPct": 99.94, "p95Ms": 38, "errorBudgetPct": 84},
]

_FINOPS = [
    {"id": "FIN-01", "title": "Right-size idle EU-CENTRAL standby nodes", "region": "EU-CENTRAL", "savings": 4200, "carbonSaved": "1.4 tCO2", "status": "Pending"},
    {"id": "FIN-02", "title": "Commit 100G cross-connect 1yr reserved", "region": "AF-EAST", "savings": 6800, "carbonSaved": "2.1 tCO2", "status": "Applied"},
]

_AUDIT_CHAIN = [
    {
        "seq": 1,
        "action": "TENANT_PROVISIONED",
        "actor": "Platform Admin",
        "target": "TNT-ACME",
        "prevHash": "0000000000000000",
        "hash": hashlib.sha256(b"1:TENANT_PROVISIONED:TNT-ACME").hexdigest()[:16],
    },
    {
        "seq": 2,
        "action": "JIT_GRANTED",
        "actor": "E. Vance",
        "target": "JIT-801",
        "prevHash": hashlib.sha256(b"1:TENANT_PROVISIONED:TNT-ACME").hexdigest()[:16],
        "hash": hashlib.sha256(b"2:JIT_GRANTED:JIT-801").hexdigest()[:16],
    },
]

_JOURNEYS = [
    {"id": "J01", "title": "Tenant Onboarding & Policy Gate", "status": "Verified", "evidenceCount": 4},
    {"id": "J02", "title": "JIT Privileged Access & Revocation", "status": "Completed", "evidenceCount": 3},
    {"id": "J03", "title": "Break-Glass Emergency & Retro Review", "status": "In Progress", "evidenceCount": 1},
    {"id": "J04", "title": "SHA-256 Audit Chain Tamper Detection", "status": "Verified", "evidenceCount": 2},
]


class TenantIn(BaseModel):
    name: str
    tier: str
    region: str


@router.get("/overview")
def get_platform_overview():
    return {
        "tenantsCount": len(_TENANTS),
        "activeJit": sum(1 for j in _JIT_SESSIONS if j["status"] == "active"),
        "activeBreakGlass": sum(1 for b in _BREAK_GLASS if b["status"] == "active"),
        "verifiedJourneys": sum(1 for j in _JOURNEYS if j["status"] == "Verified"),
        "tenants": _TENANTS,
        "slos": _SLOS,
    }


@router.get("/tenants")
def list_tenants():
    return _TENANTS


@router.post("/tenants")
def create_tenant(payload: TenantIn):
    item = {
        "id": f"TNT-{len(_TENANTS) + 10}",
        "name": payload.name,
        "tier": payload.tier,
        "region": payload.region,
        "status": "provisioning",
        "monthlySpend": 15000,
    }
    _TENANTS.insert(0, item)
    return item


@router.get("/identity")
def get_identity_governance():
    return {"jit": _JIT_SESSIONS, "breakGlass": _BREAK_GLASS, "cryptoKeys": _CRYPTO_KEYS}


@router.post("/identity/jit/{req_id}/revoke")
def revoke_jit(req_id: str):
    for j in _JIT_SESSIONS:
        if j["requestId"] == req_id:
            j["status"] = "revoked"
            return j
    return {"error": "not_found"}


@router.get("/governance")
def get_platform_governance():
    return {"slos": _SLOS, "finops": _FINOPS, "auditChain": _AUDIT_CHAIN, "journeys": _JOURNEYS}


@router.post("/finops/{fin_id}/apply")
def apply_finops(fin_id: str):
    for f in _FINOPS:
        if f["id"] == fin_id:
            f["status"] = "Applied"
            return f
    return {"error": "not_found"}
