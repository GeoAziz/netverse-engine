import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api_gateway.endpoints.auth import AuthUser, require_network_agent_manage, require_network_observe
from schemas.governance import (
    AgentHeartbeat,
    AgentRegistration,
    AgentRevocation,
)
from services.message_queue import message_queue
from services.audit_logger import record_audit_event

router = APIRouter()
_AGENTS: dict[str, AgentRegistration] = {}
_REVOCATIONS: dict[str, AgentRevocation] = {}
_AGENTS_KEY = "nv:agents"
_REVOCATIONS_KEY = "nv:agent_revocations"


async def _get_agent(agent_id: str) -> AgentRegistration | None:
    if message_queue.redis_client:
        raw = await message_queue.redis_client.hget(_AGENTS_KEY, agent_id)
        return AgentRegistration.model_validate_json(raw) if raw else None
    return _AGENTS.get(agent_id)


async def _save_agent(agent: AgentRegistration) -> None:
    if message_queue.redis_client:
        await message_queue.redis_client.hset(_AGENTS_KEY, agent.agent_id, agent.model_dump_json())
    else:
        _AGENTS[agent.agent_id] = agent


async def _save_revocation(record: AgentRevocation) -> None:
    if message_queue.redis_client:
        await message_queue.redis_client.hset(_REVOCATIONS_KEY, record.agent_id, record.model_dump_json())
    else:
        _REVOCATIONS[record.agent_id] = record


class AgentRevocationRequest(BaseModel):
    reason: str


class AgentCertificateRotationRequest(BaseModel):
    certificate_identity: str = Field(pattern=r"^[a-fA-F0-9]{64}$")


@router.post("/agents/register", response_model=AgentRegistration, status_code=201)
async def register_agent(req: AgentRegistration, user: AuthUser = Depends(require_network_agent_manage)):
    if req.status == "revoked":
        raise HTTPException(status_code=400, detail="New registration cannot be revoked")
    if req.agent_type == "observation":
        if any(c.name == "enforce_firewall" and c.enabled for c in req.capabilities):
            raise HTTPException(status_code=400, detail="Observation agents cannot receive firewall capabilities")
    await _save_agent(req)
    return req


@router.post("/agents/{agent_id}/heartbeat", response_model=AgentRegistration)
async def heartbeat(agent_id: str, req: AgentHeartbeat, user: AuthUser = Depends(require_network_observe)):
    agent = await _get_agent(agent_id)
    if not agent or agent.status == "revoked":
        raise HTTPException(status_code=404, detail="Agent not registered or revoked")
    agent.status = "online" if req.status == "online" else "offline"
    agent.last_heartbeat = req.observed_at
    await _save_agent(agent)
    return agent


@router.post("/agents/{agent_id}/revoke", response_model=AgentRevocation)
async def revoke_agent(
    agent_id: str,
    req: AgentRevocationRequest,
    user: AuthUser = Depends(require_network_agent_manage),
):
    agent = await _get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not registered")
    agent.status = "revoked"
    await _save_agent(agent)
    record = AgentRevocation(
        agent_id=agent_id,
        reason=req.reason,
        revoked_by=user.uid,
        revoked_at=datetime.now(timezone.utc).isoformat(),
    )
    await _save_revocation(record)
    return record


@router.put("/agents/{agent_id}/certificate", response_model=AgentRegistration)
async def rotate_agent_certificate(
    agent_id: str,
    req: AgentCertificateRotationRequest,
    user: AuthUser = Depends(require_network_agent_manage),
):
    agent = await _get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not registered")
    if agent.status == "revoked":
        raise HTTPException(status_code=409, detail="Revoked agents cannot rotate certificates")
    agent.certificate_identity = req.certificate_identity.lower()
    await _save_agent(agent)
    record_audit_event(
        actor_uid=user.uid,
        action="agent.certificate.rotate",
        target=agent_id,
        outcome="updated",
        status_code=200,
    )
    return agent


@router.get("/agents", response_model=list[AgentRegistration])
async def list_agents(user: AuthUser = Depends(require_network_observe)):
    if message_queue.redis_client:
        rows = await message_queue.redis_client.hgetall(_AGENTS_KEY)
        return [AgentRegistration.model_validate_json(v) for v in rows.values()]
    return list(_AGENTS.values())
