import json

from fastapi import APIRouter, Depends, HTTPException

from api_gateway.endpoints.auth import AuthUser, require_ai_analyze
from schemas.governance import PacketAnalysisRequest
from services.gemini import (
    GeminiNotConfiguredError,
    GeminiProviderError,
    generate_answer,
)

router = APIRouter()


@router.post("/ai-analysis/analyze-packet")
async def analyze_packet(
    request: PacketAnalysisRequest,
    _user: AuthUser = Depends(require_ai_analyze),
):
    packet = request.packet_data.model_dump(exclude_none=True)
    if not packet:
        raise HTTPException(status_code=422, detail="Packet metadata is required")

    evidence = [{
        "evidence_id": "packet-analysis-request",
        "source": "user_supplied_packet_metadata",
        "summary": json.dumps(packet, separators=(",", ":")),
    }]
    try:
        answer = await generate_answer(
            "Assess this packet metadata defensively. It may be synthetic or "
            "incomplete. Explain what is and is not supported by these fields.",
            evidence,
        )
    except GeminiNotConfiguredError as exc:
        raise HTTPException(
            status_code=503, detail="AI provider is not configured"
        ) from exc
    except GeminiProviderError as exc:
        raise HTTPException(
            status_code=502, detail="AI provider request failed"
        ) from exc

    packet_summary = {
        "protocol": packet.get("protocol"),
        "source": packet.get("source_ip", "unknown"),
        "destination": packet.get("dest_ip", "unknown"),
    }
    if "length" in packet:
        packet_summary["length"] = packet["length"]

    return {
        "status": "analyzed",
        "packet_summary": packet_summary,
        "threat_analysis": {"suspicionReason": answer},
        "recommendations": [],
    }
