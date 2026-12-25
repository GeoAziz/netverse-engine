"""Idempotent Firestore-to-PostgreSQL data migration script (NV-S0-03)."""

import argparse
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from firebase_admin import firestore
from sqlalchemy import create_engine, text

from services.firebase_admin import initialize_firebase_admin

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

DEFAULT_DATABASE_URL = (
    "postgresql+psycopg://netverse:netverse-secure-password@127.0.0.1:15432/netverse"
)


def _ensure_default_org(conn: Any, org_id: str) -> None:
    conn.execute(
        text(
            "INSERT INTO organizations (id, name) VALUES (:id, :name) "
            "ON CONFLICT (id) DO NOTHING"
        ),
        {"id": org_id, "name": org_id},
    )


def migrate_incidents(db: Any, conn: Any, dry_run: bool) -> tuple[int, int]:
    """Migrate Firestore `incidents` collection into PostgreSQL `incidents`."""
    docs = list(db.collection("incidents").stream())
    inserted = 0
    skipped = 0
    for doc in docs:
        data = doc.to_dict() or {}
        incident_id = data.get("id") or doc.id
        org_id = data.get("org_id") or "default-org"
        title = data.get("title") or data.get("summary") or f"Incident {incident_id}"
        severity = str(data.get("severity") or "medium").lower()
        status = str(data.get("status") or "open").lower()
        if dry_run:
            inserted += 1
            continue
        _ensure_default_org(conn, org_id)
        result = conn.execute(
            text(
                "INSERT INTO incidents (id, org_id, title, severity, status, payload) "
                "VALUES (:id, :org_id, :title, :severity, :status, CAST(:payload AS jsonb)) "
                "ON CONFLICT (id) DO NOTHING"
            ),
            {
                "id": incident_id,
                "org_id": org_id,
                "title": title,
                "severity": severity,
                "status": status,
                "payload": json.dumps(data, default=str),
            },
        )
        if result.rowcount and result.rowcount > 0:
            inserted += 1
        else:
            skipped += 1
    return inserted, skipped


def migrate_audit_events(db: Any, conn: Any, dry_run: bool) -> tuple[int, int]:
    """Migrate Firestore `audit_events` collection into PostgreSQL `audit_events`."""
    docs = list(db.collection("audit_events").stream())
    inserted = 0
    skipped = 0
    for doc in docs:
        data = doc.to_dict() or {}
        event_id = data.get("id") or doc.id
        org_id = data.get("org_id") or "default-org"
        actor = data.get("actor") or data.get("user_id") or "system"
        action = data.get("action") or "event"
        if dry_run:
            inserted += 1
            continue
        _ensure_default_org(conn, org_id)
        result = conn.execute(
            text(
                "INSERT INTO audit_events (id, org_id, actor, action, details) "
                "VALUES (:id, :org_id, :actor, :action, CAST(:details AS jsonb)) "
                "ON CONFLICT (id) DO NOTHING"
            ),
            {
                "id": event_id,
                "org_id": org_id,
                "actor": actor,
                "action": action,
                "details": json.dumps(data, default=str),
            },
        )
        if result.rowcount and result.rowcount > 0:
            inserted += 1
        else:
            skipped += 1
    return inserted, skipped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently migrate Firestore collections into PostgreSQL."
    )
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL),
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    initialize_firebase_admin()
    db = firestore.client()

    if args.dry_run:
        inc_count, _ = migrate_incidents(db, None, dry_run=True)
        aud_count, _ = migrate_audit_events(db, None, dry_run=True)
        print(f"[DRY-RUN] Would migrate incidents={inc_count}, audit_events={aud_count}")
        return 0

    engine = create_engine(args.database_url, future=True)
    with engine.begin() as conn:
        inc_ins, inc_skip = migrate_incidents(db, conn, dry_run=False)
        aud_ins, aud_skip = migrate_audit_events(db, conn, dry_run=False)

    print(
        f"Migration complete: incidents(inserted={inc_ins}, skipped={inc_skip}), "
        f"audit_events(inserted={aud_ins}, skipped={aud_skip})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
