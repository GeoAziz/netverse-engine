import json
from fastapi import APIRouter, Depends, HTTPException

from api_gateway.endpoints.auth import AuthUser, require_ai_analyze
from schemas.governance import (
    AssistantQueryRequest,
    AssistantQueryResponse,
    EvidenceReference,
)
from services.gemini import (
    GeminiNotConfiguredError,
    GeminiProviderError,
    generate_answer,
)
from services.message_queue import message_queue

router = APIRouter()


def _action_language(text: str) -> bool:
    lowered = text.lower()
    return any(word in lowered for word in (
        "block ip", "block_ip", "isolate", "firewall", "shutdown",
        "execute", "apply rule", "drop traffic",
    ))


@router.post("/ai/assistant/query", response_model=AssistantQueryResponse)
async def assistant_query(
    req: AssistantQueryRequest,
    user: AuthUser = Depends(require_ai_analyze),
):
    if _action_language(req.question):
        raise HTTPException(
            status_code=403,
            detail="The AI assistant cannot execute or recommend direct network actions",
        )
    if not req.evidence_ids:
        raise HTTPException(
            status_code=400,
            detail="At least one evidence_id is required",
        )
    if len(req.evidence_ids) > 10:
        raise HTTPException(
            status_code=400,
            detail="At most 10 evidence_ids may be analyzed at once",
        )

    evidence = []
    client = message_queue.redis_client
    if client is None:
        raise HTTPException(status_code=503, detail="Evidence storage is unavailable")
    for evidence_id in dict.fromkeys(req.evidence_ids):
        raw = await client.hget("obs:traces", evidence_id)
        if raw is None:
            continue
        try:
            data = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=500, detail="Stored evidence is invalid"
            ) from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=500, detail="Stored evidence is invalid")
        if data.get("requested_by") != user.uid and user.role != "admin":
            raise HTTPException(status_code=404, detail="Evidence not found")
        summary = (
            f"Trace {evidence_id}: status={data.get('status')}, "
            f"protocol={data.get('protocol')}, destination={data.get('destination')}, "
            f"observed_hops={len(data.get('hops', []))}"
        )
        evidence.append(EvidenceReference(
            evidence_id=evidence_id,
            source="network_trace",
            summary=summary,
        ))

    verified = [item for item in evidence if item.source != "unverified"]
    if not verified:
        raise HTTPException(status_code=404, detail="No persisted evidence matched")
    provider_evidence = [
        {
            "evidence_id": item.evidence_id,
            "source": item.source,
            "summary": item.summary,
        }
        for item in verified
    ]
    try:
        answer = await generate_answer(req.question, provider_evidence)
    except GeminiNotConfiguredError as exc:
        raise HTTPException(
            status_code=503, detail="AI provider is not configured"
        ) from exc
    except GeminiProviderError as exc:
        raise HTTPException(
            status_code=502, detail="AI provider request failed"
        ) from exc
    return AssistantQueryResponse(
        answer=answer,
        evidence=verified,
        network_actions_allowed=False,
    )


@router.post("/ai/assistant/analyze", response_model=AssistantQueryResponse)
async def assistant_analyze(
    req: AssistantQueryRequest,
    user: AuthUser = Depends(require_ai_analyze),
):
    return await assistant_query(req, user)
