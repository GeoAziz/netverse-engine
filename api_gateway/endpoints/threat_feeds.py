import logging
import hashlib
import ipaddress
import json
import re
from typing import List, Optional
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from .auth import require_security_observe, require_threat_intel_manage, require_threat_intel_match

logger = logging.getLogger(__name__)
router = APIRouter()

THREAT_FEED_DIR = Path(__file__).resolve().parents[2] / "threat_feeds"
THREAT_FEED_DIR.mkdir(parents=True, exist_ok=True)
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

_HASH_RE = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def classify_indicator(value: str) -> Optional[str]:
    value = value.strip().lower()
    if not value:
        return None
    if "/" in value:
        try:
            ipaddress.ip_network(value, strict=False)
            return "cidr"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if value.startswith(("http://", "https://")):
        return "url"
    if _HASH_RE.match(value):
        return "hash"
    if "@" in value and "." in value:
        return "email"
    if _DOMAIN_RE.match(value):
        return "domain"
    return None


def parse_threat_feed(content: bytes) -> dict:
    """Controlled parser: UTF-8 text only, bounded, allowlisted indicator types."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=415, detail="Threat feed must be UTF-8 text") from exc
    counts = {}
    indicators = []
    seen = set()
    max_indicators = 50000
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # CSV feeds are accepted only for their first non-comment column.
        value = line.split(",", 1)[0].strip().strip('"').strip("'")
        indicator_type = classify_indicator(value)
        if not indicator_type:
            continue
        key = (indicator_type, value.lower())
        if key in seen:
            continue
        seen.add(key)
        indicators.append({"type": indicator_type, "value": value})
        counts[indicator_type] = counts.get(indicator_type, 0) + 1
        if len(indicators) >= max_indicators:
            break
    return {
        "schema_version": "1.0",
        "indicator_count": len(indicators),
        "counts": counts,
        "indicators": indicators,
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def _indicator_matches(feed_indicator: dict, candidate: dict) -> bool:
    feed_type = feed_indicator["type"]
    feed_value = feed_indicator["value"]
    candidate_type = candidate.get("type") or classify_indicator(str(candidate.get("value", "")))
    candidate_value = str(candidate.get("value", "")).strip()
    if not candidate_value:
        return False
    if feed_type != "cidr" and candidate_type not in (None, "any", feed_type):
        return False
    if feed_type == "cidr":
        try:
            network = ipaddress.ip_network(feed_value, strict=False)
            address = ipaddress.ip_address(candidate_value)
            return address in network
        except ValueError:
            return False
    if feed_type in ("ip", "domain", "hash", "email"):
        return candidate_value.lower() == feed_value.lower()
    return candidate_value == feed_value


@router.post(
    "/threat-feeds/upload",
    tags=["Threat Feeds"],
    dependencies=[Depends(require_threat_intel_manage)],
)
async def upload_threat_feed(file: UploadFile = File(...)):
    filename = f"{uuid4().hex}.feed"
    file_path = THREAT_FEED_DIR / filename
    saved = False

    try:
        total_bytes = 0
        content = bytearray()
        with file_path.open("xb") as destination:
            while chunk := await file.read(64 * 1024):
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Threat feed exceeds 10 MB limit.")
                destination.write(chunk)
                content.extend(chunk)
        parsed = parse_threat_feed(bytes(content))
        metadata = {
            "feed_id": filename,
            "original_filename": file.filename,
            "content_type": file.content_type,
            **parsed,
        }
        file_path.with_suffix(".meta.json").write_text(
            json.dumps(metadata, sort_keys=True), encoding="utf-8"
        )
        saved = True
    except OSError as exc:
        logger.exception("Failed to save uploaded threat feed")
        raise HTTPException(status_code=500, detail="Failed to save threat feed") from exc
    finally:
        if not saved:
            try:
                file_path.unlink(missing_ok=True)
            except OSError:
                logger.exception("Failed to remove incomplete threat feed")
        await file.close()

    return {"status": "success", "feed_id": filename, "filename": filename, **parsed}


@router.get("/threat-feeds/list", tags=["Threat Feeds"], dependencies=[Depends(require_security_observe)])
async def list_threat_feeds():
    try:
        files = sorted(
            path.name for path in THREAT_FEED_DIR.iterdir()
            if path.is_file() and path.suffix == ".feed"
        )
        return {"feeds": files}
    except OSError as exc:
        logger.exception("Failed to list threat feeds")
        raise HTTPException(status_code=500, detail="Failed to list threat feeds") from exc


def _safe_feed_path(feed_id: str):
    if feed_id != Path(feed_id).name or not feed_id.endswith(".feed"):
        raise HTTPException(status_code=400, detail="Invalid threat feed identifier")
    path = THREAT_FEED_DIR / feed_id
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Threat feed not found")
    return path


@router.post("/threat-feeds/match", tags=["Threat Feeds"], dependencies=[Depends(require_threat_intel_match)])
async def match_threat_feeds(payload: dict):
    """Match supplied indicators against every controlled, parsed threat feed."""
    candidates = payload.get("indicators")
    if candidates is None:
        if "value" in payload:
            candidates = [{"value": payload["value"], "type": payload.get("type")}]
        else:
            raise HTTPException(status_code=400, detail="indicators or value is required")
    if not isinstance(candidates, list) or len(candidates) > 10000:
        raise HTTPException(status_code=400, detail="Invalid indicators payload")

    matches = []
    for feed_path in sorted(THREAT_FEED_DIR.glob("*.feed")):
        meta_path = feed_path.with_suffix(".meta.json")
        try:
            if meta_path.is_file():
                feed = json.loads(meta_path.read_text(encoding="utf-8"))
            else:
                feed = parse_threat_feed(feed_path.read_bytes())
        except (OSError, json.JSONDecodeError, HTTPException):
            continue
        feed_matches = []
        for candidate in candidates:
            if not isinstance(candidate, dict) or not candidate.get("value"):
                continue
            for indicator in feed.get("indicators", []):
                if _indicator_matches(indicator, candidate):
                    feed_matches.append({
                        "candidate": candidate,
                        "feed_indicator": indicator,
                    })
                    break
        if feed_matches:
            matches.append({
                "feed_id": feed_path.name,
                "sha256": feed.get("sha256"),
                "matches": feed_matches,
            })
    return {
        "schema_version": "1.0",
        "matched": bool(matches),
        "match_count": sum(len(item["matches"]) for item in matches),
        "feeds": matches,
    }


@router.post("/threat-feeds/{feed_id}/match", tags=["Threat Feeds"], dependencies=[Depends(require_threat_intel_match)])
async def match_one_threat_feed(feed_id: str, payload: dict):
    feed_path = _safe_feed_path(feed_id)
    meta_path = feed_path.with_suffix(".meta.json")
    if meta_path.is_file():
        feed = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        feed = parse_threat_feed(feed_path.read_bytes())
    candidates = payload.get("indicators") or ([{"value": payload["value"], "type": payload.get("type")}] if "value" in payload else None)
    if not isinstance(candidates, list):
        raise HTTPException(status_code=400, detail="indicators or value is required")
    matches = []
    for candidate in candidates:
        if not isinstance(candidate, dict) or not candidate.get("value"):
            continue
        for indicator in feed.get("indicators", []):
            if _indicator_matches(indicator, candidate):
                matches.append({"candidate": candidate, "feed_indicator": indicator})
                break
    return {
        "schema_version": "1.0",
        "feed_id": feed_id,
        "sha256": feed.get("sha256"),
        "matched": bool(matches),
        "match_count": len(matches),
        "matches": matches,
    }
