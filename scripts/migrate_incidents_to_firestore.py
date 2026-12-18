import argparse
import json
import logging
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from services.firebase_admin import initialize_firebase_admin
from services.incident_store import (
    FirestoreIncidentStore,
    IncidentStoreError,
)

logger = logging.getLogger(__name__)
DEFAULT_INPUT = Path(__file__).resolve().parents[1] / "data" / "incidents.json"


def load_incidents(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as source:
        incidents = json.load(source)
    if not isinstance(incidents, list):
        raise ValueError("Incident data must be a JSON list")

    seen_ids = set()
    for index, incident in enumerate(incidents):
        if not isinstance(incident, dict):
            raise ValueError(f"Incident at index {index} must be a JSON object")
        incident_id = incident.get("id")
        if not isinstance(incident_id, str) or not incident_id:
            raise ValueError(f"Incident at index {index} must have a non-empty id")
        if incident_id in seen_ids:
            raise ValueError(f"Duplicate incident id: {incident_id}")
        seen_ids.add(incident_id)
    return incidents


def migrate_incidents(
    incidents: list[dict[str, Any]], store: FirestoreIncidentStore
) -> tuple[int, int]:
    imported = 0
    skipped = 0
    for incident in incidents:
        existing = store.get_incident(incident["id"])
        if existing is not None:
            if existing != incident:
                raise ValueError(
                    f"Firestore already contains different data for {incident['id']}"
                )
            skipped += 1
            continue
        store.create_incident(incident)
        imported += 1
    return imported, skipped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Import local incident JSON into Firestore without overwriting existing documents."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument(
        "--confirm-cloud-write",
        action="store_true",
        help="Explicitly authorize writes to the configured Firestore project.",
    )
    args = parser.parse_args(argv)

    try:
        incidents = load_incidents(args.input)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.error("Unable to load incident export: %s", exc)
        return 2

    if args.dry_run:
        print(f"Validated {len(incidents)} incidents; no cloud access performed.")
        return 0

    initialize_firebase_admin()
    try:
        imported, skipped = migrate_incidents(incidents, FirestoreIncidentStore())
    except (IncidentStoreError, ValueError) as exc:
        logger.error("Incident migration failed: %s", exc)
        return 1

    print(f"Migration complete: imported={imported} already_present={skipped}.")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    raise SystemExit(main())
