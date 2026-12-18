import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from scripts import migrate_incidents_to_firestore as migration


class FakeStore:
    def __init__(self, documents=None):
        self.documents = documents or {}

    def get_incident(self, incident_id):
        return self.documents.get(incident_id)

    def create_incident(self, incident):
        self.documents[incident["id"]] = incident


def test_load_incidents_validates_ids_and_rejects_duplicates(tmp_path):
    source = tmp_path / "incidents.json"
    source.write_text(json.dumps([{"id": "INC-1"}, {"id": "INC-1"}]), encoding="utf-8")

    with pytest.raises(ValueError, match="Duplicate incident id"):
        migration.load_incidents(source)


def test_dry_run_validates_without_initializing_firebase(tmp_path, monkeypatch, capsys):
    source = tmp_path / "incidents.json"
    source.write_text(json.dumps([{"id": "INC-1"}]), encoding="utf-8")
    monkeypatch.setattr(
        migration,
        "initialize_firebase_admin",
        lambda: pytest.fail("dry-run must not initialize Firebase"),
    )

    assert migration.main(["--input", str(source), "--dry-run"]) == 0
    assert "no cloud access performed" in capsys.readouterr().out


def test_migration_is_idempotent_and_refuses_conflicting_documents():
    incident = {"id": "INC-1", "title": "Original"}
    store = FakeStore({"INC-1": incident.copy()})

    assert migration.migrate_incidents([incident], store) == (0, 1)
    assert migration.migrate_incidents([{"id": "INC-2"}], store) == (1, 0)
    with pytest.raises(ValueError, match="different data"):
        migration.migrate_incidents([{"id": "INC-1", "title": "Changed"}], store)
