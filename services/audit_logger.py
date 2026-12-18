import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from firebase_admin import firestore

logger = logging.getLogger("netverse.audit")

_SENSITIVE_KEYS = {
    "token",
    "password",
    "secret",
    "authorization",
    "ticket",
    "api_key",
    "apikey",
    "signature",
    "x-webhook-signature",
}


def _sanitize_metadata(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Strip sensitive keys from audit metadata."""
    if not data:
        return {}
    sanitized: Dict[str, Any] = {}
    for k, v in data.items():
        if k.lower() in _SENSITIVE_KEYS:
            sanitized[k] = "[REDACTED]"
        elif isinstance(v, dict):
            sanitized[k] = _sanitize_metadata(v)
        else:
            sanitized[k] = v
    return sanitized


def verify_hash_chain(records: list[Dict[str, Any]]) -> bool:
    """Verify an ordered in-memory audit record sequence."""
    prev_hash = "0" * 64
    for expected_seq, record in enumerate(records, start=1):
        payload = {k: v for k, v in record.items() if k != "record_hash"}
        if payload.get("seq") != expected_seq or payload.get("prev_hash") != prev_hash:
            return False
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        expected = hashlib.sha256((canonical + prev_hash).encode("utf-8")).hexdigest()
        if record.get("record_hash") != expected:
            return False
        prev_hash = record["record_hash"]
    return True


def record_audit_event(
    actor_uid: str,
    action: str,
    target: str,
    outcome: str,
    status_code: int,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Record a sanitized, tamper-evident privileged audit event.
    Writes structured JSON to stdout and appends to Firestore `audit_logs`
    using a transaction-serialized sequence and SHA-256 hash chain when available.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    clean_meta = _sanitize_metadata(metadata)
    base_record = {
        "actor_uid": actor_uid,
        "action": action,
        "target": target,
        "outcome": outcome,
        "status_code": status_code,
        "timestamp": timestamp,
        "metadata": clean_meta,
    }

    try:
        db = firestore.client()
        head_ref = db.collection("audit_meta").document("head")

        @firestore.transactional
        def _write_in_tx(transaction):
            head_snap = head_ref.get(transaction=transaction)
            if head_snap.exists:
                head_data = head_snap.to_dict() or {}
                seq = int(head_data.get("seq", 0)) + 1
                prev_hash = head_data.get("last_hash", "0" * 64)
            else:
                seq = 1
                prev_hash = "0" * 64

            payload = {**base_record, "seq": seq, "prev_hash": prev_hash}
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            record_hash = hashlib.sha256((canonical + prev_hash).encode("utf-8")).hexdigest()
            payload["record_hash"] = record_hash

            doc_ref = db.collection("audit_logs").document(f"{seq:012d}")
            transaction.set(doc_ref, payload)
            transaction.set(head_ref, {"seq": seq, "last_hash": record_hash, "updated_at": timestamp})
            return payload

        tx = db.transaction()
        final_record = _write_in_tx(tx)
        logger.info(json.dumps({"audit_event": final_record}, sort_keys=True))
    except Exception as e:
        # Never fail the request if Firestore is unavailable, but always emit structured log
        logger.warning(f"Firestore audit write failed ({e}); emitting stdout audit log.")
        logger.info(json.dumps({"audit_event": base_record}, sort_keys=True))
