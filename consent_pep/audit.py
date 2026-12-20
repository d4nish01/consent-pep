"""Hash-chained audit log (OpenDPDP chapter 9.5).

Each event stores the hash of its payload and the hash of the previous event,
never the payload itself and never a raw identifier. Editing or deleting an
event breaks every later hash, which is what makes the export checkable by
someone who was not there when it was written.
"""

from __future__ import annotations

from typing import Any

from .canonical import digest
from .models import iso, now_utc
from .store import Store


class AuditChainError(RuntimeError):
    """The stored chain does not verify."""


class AuditLog:
    def __init__(self, store: Store) -> None:
        self._store = store

    def append(
        self,
        actor: str,
        action: str,
        subject_ref: str | None = None,
        consent_id: str | None = None,
        details: dict[str, Any] | None = None,
        payload: Any | None = None,
        at: str | None = None,
    ) -> dict[str, Any]:
        event = {
            "at": at or iso(now_utc()),
            "actor": actor,
            "action": action,
            "subject_ref": subject_ref,
            "consent_id": consent_id,
            "payload_hash": digest(payload) if payload is not None else "sha256:" + "0" * 64,
            "details": details or {},
            "prev_event_hash": self._store.last_audit_hash(),
        }
        event["event_hash"] = digest(event)
        seq = self._store.insert_audit(event)
        return {**event, "seq": seq}

    def verify(self) -> tuple[bool, int | None]:
        """Return ``(True, None)`` or ``(False, seq_of_first_bad_event)``."""
        previous: str | None = None
        for row in self._store.audit_events():
            event = {
                "at": row["at"],
                "actor": row["actor"],
                "action": row["action"],
                "subject_ref": row["subject_ref"],
                "consent_id": row["consent_id"],
                "payload_hash": row["payload_hash"],
                "details": __import__("json").loads(row["details"]),
                "prev_event_hash": row["prev_event_hash"],
            }
            if row["prev_event_hash"] != previous:
                return False, int(row["seq"])
            if digest(event) != row["event_hash"]:
                return False, int(row["seq"])
            previous = row["event_hash"]
        return True, None

    def export(self) -> list[dict[str, Any]]:
        return [
            {
                "seq": row["seq"],
                "at": row["at"],
                "actor": row["actor"],
                "action": row["action"],
                "subject_ref": row["subject_ref"],
                "consent_id": row["consent_id"],
                "payload_hash": row["payload_hash"],
                "details": __import__("json").loads(row["details"]),
                "prev_event_hash": row["prev_event_hash"],
                "event_hash": row["event_hash"],
            }
            for row in self._store.audit_events()
        ]
