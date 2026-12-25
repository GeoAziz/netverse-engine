"""Authenticated outbound Agent Gateway (NV-S0-05).

Terminates agent WebSocket connections, validates agent identity/revocation
and network scope, and bridges events to internal Redis Streams without
exposing Redis to remote customer networks.
"""

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from redis.exceptions import RedisError

from api_gateway.endpoints.agents import _get_agent
from services.message_queue import message_queue

logger = logging.getLogger(__name__)
router = APIRouter()

ALLOWED_EVENT_STREAMS = {"obs:discovery", "obs:devices", "obs:trace_hops"}
REVOCATION_POLL_SECONDS = 5


def _client_certificate_fingerprint(websocket: WebSocket) -> str | None:
    tls = websocket.scope.get("extensions", {}).get("tls", {})
    certificate = tls.get("client_cert")
    if not isinstance(certificate, bytes) or not certificate:
        return None
    return hashlib.sha256(certificate).hexdigest()


def _certificate_matches(agent, fingerprint: str | None) -> bool:
    registered = agent.certificate_identity
    return bool(
        fingerprint
        and registered
        and hmac.compare_digest(registered.lower(), fingerprint)
    )


@router.websocket("/agent/v1/ws/{agent_id}")
async def agent_gateway_ws(websocket: WebSocket, agent_id: str):
    """Accept only registered agents presenting their currently registered mTLS certificate."""
    agent = await _get_agent(agent_id)
    fingerprint = _client_certificate_fingerprint(websocket)
    if not agent or agent.status == "revoked" or not _certificate_matches(agent, fingerprint):
        await websocket.close(code=1008, reason="Agent identity or client certificate is invalid")
        return
    client = message_queue.redis_client
    if client is None:
        await websocket.close(code=1013, reason="Agent event storage is unavailable")
        return

    await websocket.accept()
    logger.info("Agent %s connected to outbound gateway", agent_id)
    try:
        while True:
            try:
                raw = await asyncio.wait_for(
                    websocket.receive_text(), timeout=REVOCATION_POLL_SECONDS
                )
            except asyncio.TimeoutError:
                agent = await _get_agent(agent_id)
                if (
                    not agent
                    or agent.status == "revoked"
                    or not _certificate_matches(agent, fingerprint)
                ):
                    await websocket.close(code=1008, reason="Agent credentials were revoked")
                    return
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "detail": "Message must be valid JSON"})
                continue
            if not isinstance(msg, dict):
                await websocket.send_json({"type": "error", "detail": "Message must be a JSON object"})
                continue
            stream = msg.get("stream")
            if stream not in ALLOWED_EVENT_STREAMS:
                await websocket.send_json({"type": "error", "detail": f"Unsupported stream: {stream}"})
                continue

            envelope = {
                "agent_id": agent_id,
                "network_id": agent.network_identity.network_id,
                "received_at": datetime.now(timezone.utc).isoformat(),
                "payload": json.dumps(msg.get("payload", {})),
            }
            try:
                await client.xadd(stream, envelope, maxlen=100000, approximate=True)
            except (RedisError, OSError, TimeoutError):
                logger.exception("Unable to persist event from agent %s", agent_id)
                await websocket.close(code=1011, reason="Agent event storage failed")
                return
            await websocket.send_json({"type": "ack", "stream": stream, "status": "received"})
    except WebSocketDisconnect:
        logger.info("Agent %s disconnected from outbound gateway", agent_id)
