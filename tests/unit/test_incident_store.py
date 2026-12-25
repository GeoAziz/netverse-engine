import copy

import pytest

from services import incident_store
from services.incident_store import (
    FirestoreIncidentStore,
    IncidentStoreError,
    JsonIncidentStore,
)


class FakeSnapshot:
    def __init__(self, document_id, data):
        self.id = document_id
        self._data = copy.deepcopy(data)
        self.exists = data is not None

    def to_dict(self):
        return copy.deepcopy(self._data)


class FakeDocumentReference:
    def __init__(self, database, document_id):
        self.database = database
        self.id = document_id

    def get(self, transaction=None):
        return FakeSnapshot(self.id, self.database.documents.get(self.id))

    def create(self, data):
        if self.id in self.database.documents:
            raise FileExistsError(self.id)
        self.database.documents[self.id] = copy.deepcopy(data)


class FakeCollection:
    def __init__(self, database):
        self.database = database

    def stream(self):
        return [
            FakeSnapshot(document_id, data)
            for document_id, data in self.database.documents.items()
        ]

    def document(self, document_id):
        return FakeDocumentReference(self.database, document_id)


class FakeTransaction:
    def __init__(self, database):
        self.database = database
        self.pending = []

    def set(self, reference, data):
        self.pending.append((reference.id, copy.deepcopy(data)))

    def commit(self):
        for document_id, data in self.pending:
            self.database.documents[document_id] = data


class FakeFirestoreClient:
    def __init__(self):
        self.documents = {}

    def collection(self, name):
        assert name == "incidents"
        return FakeCollection(self)

    def transaction(self):
        return FakeTransaction(self)


def _transactional(function):
    def execute(transaction):
        result = function(transaction)
        transaction.commit()
        return result

    return execute


def test_firestore_store_crud_uses_transaction_for_updates(monkeypatch):
    monkeypatch.setattr(incident_store.firestore, "transactional", _transactional)
    client = FakeFirestoreClient()
    store = FirestoreIncidentStore(client=client)
    record = {
        "id": "INC-2026-ABC12345",
        "title": "Initial",
        "created_at": "2026-01-01T00:00:00+00:00",
    }

    store.create_incident(record)
    assert store.get_incident(record["id"]) == record
    updated = store.update_incident(
        record["id"], lambda current: {**current, "title": "Updated"}
    )

    assert updated["title"] == "Updated"
    assert store.list_incidents() == [updated]
    assert store.update_incident("missing", lambda current: current) is None


def test_json_store_writes_atomically_and_reads_existing_data(tmp_path):
    path = tmp_path / "nested" / "incidents.json"
    store = JsonIncidentStore(str(path), lambda: [])
    record = {"id": "INC-2026-TEST", "title": "Test"}

    store.create_incident(record)
    updated = store.update_incident(
        record["id"], lambda current: {**current, "title": "Updated"}
    )

    assert updated["title"] == "Updated"
    assert store.list_incidents() == [updated]
    assert list(path.parent.glob("*.tmp")) == []


def test_json_store_rejects_non_list_data(tmp_path):
    path = tmp_path / "incidents.json"
    path.write_text('{"not":"a list"}', encoding="utf-8")
    store = JsonIncidentStore(str(path), lambda: [])

    with pytest.raises(IncidentStoreError, match="JSON list"):
        store.list_incidents()
