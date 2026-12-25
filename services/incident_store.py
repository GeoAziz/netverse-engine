import json
import logging
import os
import threading
from pathlib import Path
from typing import Callable, Dict, List, Optional
from uuid import uuid4

from firebase_admin import firestore

logger = logging.getLogger(__name__)
_json_store_lock = threading.Lock()


class IncidentStoreError(RuntimeError):
    pass


class JsonIncidentStore:
    def __init__(self, path: str, seed_factory: Callable[[], List[dict]]):
        self.path = Path(path)
        self.seed_factory = seed_factory

    def _read(self) -> List[dict]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            incidents = self.seed_factory()
            self._write(incidents)
            return incidents
        with self.path.open(encoding="utf-8") as source:
            data = json.load(source)
        if not isinstance(data, list):
            raise IncidentStoreError("Incident data must be a JSON list")
        return data

    def _write(self, incidents: List[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self.path.with_name(f".{self.path.name}.{uuid4().hex}.tmp")
        try:
            with temporary_path.open("x", encoding="utf-8") as destination:
                json.dump(incidents, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(temporary_path, self.path)
        finally:
            temporary_path.unlink(missing_ok=True)

    def list_incidents(self) -> List[dict]:
        try:
            with _json_store_lock:
                return self._read()
        except IncidentStoreError:
            raise
        except (OSError, json.JSONDecodeError) as exc:
            raise IncidentStoreError("Local incident storage is unavailable") from exc

    def get_incident(self, incident_id: str) -> Optional[dict]:
        return next(
            (incident for incident in self.list_incidents() if incident.get("id") == incident_id),
            None,
        )

    def create_incident(self, incident: dict) -> dict:
        try:
            with _json_store_lock:
                incidents = self._read()
                if any(existing.get("id") == incident["id"] for existing in incidents):
                    raise IncidentStoreError("Incident identifier already exists")
                incidents.insert(0, incident)
                self._write(incidents)
            return incident
        except IncidentStoreError:
            raise
        except (OSError, json.JSONDecodeError) as exc:
            raise IncidentStoreError("Local incident storage is unavailable") from exc

    def update_incident(
        self, incident_id: str, mutate: Callable[[dict], dict]
    ) -> Optional[dict]:
        try:
            with _json_store_lock:
                incidents = self._read()
                for index, incident in enumerate(incidents):
                    if incident.get("id") == incident_id:
                        updated = mutate(incident)
                        incidents[index] = updated
                        self._write(incidents)
                        return updated
                return None
        except IncidentStoreError:
            raise
        except (OSError, json.JSONDecodeError) as exc:
            raise IncidentStoreError("Local incident storage is unavailable") from exc


class FirestoreIncidentStore:
    def __init__(self, client=None, collection_name: str = "incidents"):
        self._client = client
        self.collection_name = collection_name

    def _collection(self):
        if self._client is None:
            import firebase_admin

            try:
                app = firebase_admin.get_app()
            except ValueError as exc:
                raise IncidentStoreError(
                    "Firebase Admin is not initialized for Firestore"
                ) from exc
            self._client = firestore.client(app=app)
        return self._client.collection(self.collection_name)

    @staticmethod
    def _record(snapshot) -> Optional[dict]:
        if not snapshot.exists:
            return None
        record = snapshot.to_dict() or {}
        record.setdefault("id", snapshot.id)
        return record

    def list_incidents(self) -> List[dict]:
        try:
            records = [
                record
                for snapshot in self._collection().stream()
                if (record := self._record(snapshot)) is not None
            ]
            return sorted(
                records,
                key=lambda record: record.get("created_at", ""),
                reverse=True,
            )
        except IncidentStoreError:
            raise
        except Exception as exc:
            logger.exception("Firestore incident listing failed")
            raise IncidentStoreError("Firestore incident storage is unavailable") from exc

    def get_incident(self, incident_id: str) -> Optional[dict]:
        try:
            snapshot = self._collection().document(incident_id).get()
            return self._record(snapshot)
        except IncidentStoreError:
            raise
        except Exception as exc:
            logger.exception("Firestore incident lookup failed")
            raise IncidentStoreError("Firestore incident storage is unavailable") from exc

    def create_incident(self, incident: dict) -> dict:
        try:
            self._collection().document(incident["id"]).create(incident)
            return incident
        except IncidentStoreError:
            raise
        except Exception as exc:
            logger.exception("Firestore incident creation failed")
            raise IncidentStoreError("Firestore incident storage is unavailable") from exc

    def update_incident(
        self, incident_id: str, mutate: Callable[[dict], dict]
    ) -> Optional[dict]:
        try:
            collection = self._collection()
            reference = collection.document(incident_id)
            transaction = self._client.transaction()

            @firestore.transactional
            def update_in_transaction(transaction):
                snapshot = reference.get(transaction=transaction)
                current = self._record(snapshot)
                if current is None:
                    return None
                updated = mutate(current)
                transaction.set(reference, updated)
                return updated

            return update_in_transaction(transaction)
        except IncidentStoreError:
            raise
        except Exception as exc:
            logger.exception("Firestore incident update failed")
            raise IncidentStoreError("Firestore incident storage is unavailable") from exc


def create_incident_store(
    backend: str,
    json_path: str,
    seed_factory: Callable[[], List[dict]],
):
    if backend == "json":
        return JsonIncidentStore(json_path, seed_factory)
    if backend == "firestore":
        return FirestoreIncidentStore()
    raise IncidentStoreError("Unsupported incident storage backend")
