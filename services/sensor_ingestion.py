"""Zeek & Suricata EVE JSON normalizer and corpus evaluator (NV-P6-01)."""

from typing import Any


def normalize_suricata_eve(event: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    """Normalize a Suricata EVE alert JSON into a canonical DetectionEvent."""
    alert = event.get("alert", {})
    return {
        "schema_version": "1.0",
        "tenant_id": tenant_id,
        "source": "suricata_eve",
        "signature": alert.get("signature", "unknown"),
        "severity": alert.get("severity", 3),
        "src_ip": event.get("src_ip"),
        "dest_ip": event.get("dest_ip"),
        "proto": event.get("proto"),
        "observed_at": event.get("timestamp"),
    }


def normalize_zeek_notice(event: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    """Normalize a Zeek notice/conn JSON into a canonical DetectionEvent."""
    return {
        "schema_version": "1.0",
        "tenant_id": tenant_id,
        "source": "zeek",
        "signature": event.get("note", event.get("service", "zeek_event")),
        "severity": 2,
        "src_ip": event.get("id.orig_h"),
        "dest_ip": event.get("id.resp_h"),
        "proto": event.get("proto"),
        "observed_at": event.get("ts"),
    }


def evaluate_corpus(tp: int, fp: int, fn: int, tn: int) -> dict[str, float]:
    """Compute Precision, Recall, and False-Positive Rate against a labelled corpus."""
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fp_rate = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "fp_rate": round(fp_rate, 4),
    }
