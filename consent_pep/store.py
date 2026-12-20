"""SQLite persistence for consents, usage, receipts, propagation and the audit log."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from typing import Any

from .models import ConsentArtefact, Receipt


@dataclass
class StoredConsent:
    """An artefact exactly as its issuer signed it, plus the local status."""

    artefact: ConsentArtefact
    signature: str
    body: dict[str, Any]

SCHEMA = """
CREATE TABLE IF NOT EXISTS consents (
    artefact_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    status TEXT NOT NULL,
    issuer TEXT NOT NULL,
    principal_ref TEXT NOT NULL,
    fiduciary_id TEXT NOT NULL,
    body TEXT NOT NULL,
    signature TEXT NOT NULL,
    revocation_ref TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS usage (
    request_id TEXT PRIMARY KEY,
    consent_id TEXT NOT NULL,
    at TEXT NOT NULL,
    purpose_id TEXT NOT NULL,
    data_category TEXT NOT NULL,
    from_date TEXT NOT NULL,
    to_date TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    reason_code TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS usage_consent ON usage (consent_id, at);
CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    consent_id TEXT,
    at TEXT NOT NULL,
    body TEXT NOT NULL,
    signature TEXT
);
CREATE TABLE IF NOT EXISTS revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    consent_id TEXT NOT NULL,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    sequence INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS processors (
    processor_id TEXT PRIMARY KEY,
    endpoint TEXT,
    added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS propagation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    consent_id TEXT NOT NULL,
    processor_id TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS purpose_states (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal_ref TEXT NOT NULL,
    purpose_id TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS purpose_states_lookup ON purpose_states (principal_ref, purpose_id);
CREATE TABLE IF NOT EXISTS capabilities (
    capability_id TEXT PRIMARY KEY,
    body TEXT NOT NULL,
    signature TEXT NOT NULL,
    parent TEXT,
    issued_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject_ref TEXT,
    consent_id TEXT,
    payload_hash TEXT NOT NULL,
    details TEXT NOT NULL,
    prev_event_hash TEXT,
    event_hash TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.executescript(SCHEMA)
            self._connection.commit()

    # -- consents ---------------------------------------------------------
    def put_consent(
        self, artefact: ConsentArtefact, signature: str, at: str, body: dict[str, Any]
    ) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT INTO consents
                   (artefact_id, version, status, issuer, principal_ref, fiduciary_id, body, signature, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(artefact_id) DO UPDATE SET
                     version=excluded.version, status=excluded.status, body=excluded.body,
                     signature=excluded.signature, updated_at=excluded.updated_at""",
                (
                    artefact.artefact_id,
                    artefact.version,
                    artefact.status,
                    artefact.issuer,
                    artefact.principal_ref,
                    artefact.fiduciary_id,
                    json.dumps(body, sort_keys=True),
                    signature,
                    at,
                ),
            )
            self._connection.commit()

    def get_consent(self, consent_id: str) -> StoredConsent | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT body, signature, status, revocation_ref FROM consents WHERE artefact_id = ?",
                (consent_id,),
            ).fetchone()
        if row is None:
            return None
        body = json.loads(row["body"])
        artefact = ConsentArtefact.from_dict(body)
        artefact.status = row["status"]
        artefact.revocation_ref = row["revocation_ref"]
        return StoredConsent(artefact=artefact, signature=row["signature"], body=body)

    def set_status(self, consent_id: str, status: str, revocation_ref: str | None, at: str) -> None:
        with self._lock:
            cursor = self._connection.execute(
                "UPDATE consents SET status = ?, revocation_ref = ?, updated_at = ? WHERE artefact_id = ?",
                (status, revocation_ref, at, consent_id),
            )
            if cursor.rowcount == 0:
                raise KeyError(consent_id)
            self._connection.commit()

    # -- usage ------------------------------------------------------------
    def record_usage(
        self,
        request_id: str,
        consent_id: str,
        at: str,
        purpose_id: str,
        data_category: str,
        from_date: str,
        to_date: str,
        allowed: bool,
        reason_code: str,
    ) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT OR REPLACE INTO usage
                   (request_id, consent_id, at, purpose_id, data_category, from_date, to_date, allowed, reason_code)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    request_id,
                    consent_id,
                    at,
                    purpose_id,
                    data_category,
                    from_date,
                    to_date,
                    1 if allowed else 0,
                    reason_code,
                ),
            )
            self._connection.commit()

    def allowed_usage(self, consent_id: str) -> list[sqlite3.Row]:
        with self._lock:
            return self._connection.execute(
                "SELECT * FROM usage WHERE consent_id = ? AND allowed = 1 ORDER BY at",
                (consent_id,),
            ).fetchall()

    # -- receipts ---------------------------------------------------------
    def save_receipt(self, receipt: Receipt) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT OR REPLACE INTO receipts (receipt_id, request_id, consent_id, at, body, signature)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    receipt.receipt_id,
                    receipt.request_id,
                    receipt.consent_id,
                    receipt.at,
                    json.dumps(receipt.to_dict(), sort_keys=True),
                    receipt.signature,
                ),
            )
            self._connection.commit()

    def get_receipt(self, receipt_id: str) -> tuple[Receipt, str | None] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT body, signature FROM receipts WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        if row is None:
            return None
        body = json.loads(row["body"])
        return Receipt(**body), row["signature"]

    def receipt_for_request(self, request_id: str) -> tuple[Receipt, str | None] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT body, signature FROM receipts WHERE request_id = ? ORDER BY at DESC LIMIT 1",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        return Receipt(**json.loads(row["body"])), row["signature"]

    # -- revocation and propagation ---------------------------------------
    def add_revocation(self, consent_id: str, at: str, actor: str, reason: str, sequence: int) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO revocations (consent_id, at, actor, reason, sequence) VALUES (?, ?, ?, ?, ?)",
                (consent_id, at, actor, reason, sequence),
            )
            self._connection.commit()

    def last_sequence(self, consent_id: str) -> int:
        with self._lock:
            row = self._connection.execute(
                "SELECT MAX(sequence) AS seq FROM revocations WHERE consent_id = ?", (consent_id,)
            ).fetchone()
        return int(row["seq"] or 0)

    def add_processor(self, processor_id: str, endpoint: str | None, at: str) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT OR REPLACE INTO processors (processor_id, endpoint, added_at) VALUES (?, ?, ?)",
                (processor_id, endpoint, at),
            )
            self._connection.commit()

    def list_processors(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._connection.execute("SELECT * FROM processors ORDER BY processor_id").fetchall()

    def enqueue_propagation(self, consent_id: str, processor_id: str, at: str) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT INTO propagation (consent_id, processor_id, state, attempts, updated_at)
                   VALUES (?, ?, 'PENDING', 0, ?)""",
                (consent_id, processor_id, at),
            )
            self._connection.commit()

    def update_propagation(self, row_id: int, state: str, attempts: int, error: str | None, at: str) -> None:
        with self._lock:
            self._connection.execute(
                "UPDATE propagation SET state = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ?",
                (state, attempts, error, at, row_id),
            )
            self._connection.commit()

    def list_propagation(self, consent_id: str | None = None) -> list[sqlite3.Row]:
        with self._lock:
            if consent_id is None:
                return self._connection.execute(
                    "SELECT * FROM propagation ORDER BY id"
                ).fetchall()
            return self._connection.execute(
                "SELECT * FROM propagation WHERE consent_id = ? ORDER BY id", (consent_id,)
            ).fetchall()

    # -- purpose ledger ---------------------------------------------------
    def record_purpose_state(
        self,
        principal_ref: str,
        purpose_id: str,
        source: str,
        status: str,
        sequence: int,
        at: str,
    ) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT INTO purpose_states (principal_ref, purpose_id, source, status, sequence, at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (principal_ref, purpose_id, source, status, sequence, at),
            )
            self._connection.commit()

    def purpose_states(self, principal_ref: str, purpose_id: str) -> list[sqlite3.Row]:
        with self._lock:
            return self._connection.execute(
                "SELECT * FROM purpose_states WHERE principal_ref = ? AND purpose_id = ? ORDER BY id",
                (principal_ref, purpose_id),
            ).fetchall()

    # -- capabilities -----------------------------------------------------
    def save_capability(
        self,
        capability_id: str,
        body: dict[str, Any],
        signature: str,
        parent: str | None,
        issued_at: str,
    ) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT OR REPLACE INTO capabilities (capability_id, body, signature, parent, issued_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (capability_id, json.dumps(body, sort_keys=True), signature, parent, issued_at),
            )
            self._connection.commit()

    def get_capability(self, capability_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT body, signature, parent, issued_at FROM capabilities WHERE capability_id = ?",
                (capability_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "body": json.loads(row["body"]),
            "signature": row["signature"],
            "parent": row["parent"],
            "issued_at": row["issued_at"],
        }

    # -- audit ------------------------------------------------------------
    def last_audit_hash(self) -> str | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT event_hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return row["event_hash"] if row else None

    def insert_audit(self, event: dict[str, Any]) -> int:
        with self._lock:
            cursor = self._connection.execute(
                """INSERT INTO audit
                   (at, actor, action, subject_ref, consent_id, payload_hash, details, prev_event_hash, event_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event["at"],
                    event["actor"],
                    event["action"],
                    event.get("subject_ref"),
                    event.get("consent_id"),
                    event["payload_hash"],
                    json.dumps(event.get("details", {}), sort_keys=True),
                    event.get("prev_event_hash"),
                    event["event_hash"],
                ),
            )
            self._connection.commit()
            return int(cursor.lastrowid)

    def audit_events(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._connection.execute("SELECT * FROM audit ORDER BY seq").fetchall()

    def close(self) -> None:
        with self._lock:
            self._connection.close()
