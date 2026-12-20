"""Withdrawal and its propagation to processors.

DPDP s.6(6) puts the duty on the fiduciary to stop processing, and to cause
its processors to stop, within a reasonable time. Stopping locally is easy;
proving that the processor stopped is the hard part, so every revocation gets
a monotonic sequence number, one propagation row per processor, and an
acknowledgement that the fiduciary can show.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from .audit import AuditLog
from .jws import sign_detached
from .keys import KeyPair
from .models import iso, now_utc
from .store import Store


class RevocationError(ValueError):
    pass


@dataclass
class RevocationService:
    store: Store
    audit: AuditLog
    signer: KeyPair
    timeout_seconds: float = 5.0

    def revoke(self, consent_id: str, actor: str, reason: str) -> dict[str, Any]:
        stored = self.store.get_consent(consent_id)
        if stored is None:
            raise RevocationError("CONSENT_NOT_FOUND")
        artefact = stored.artefact
        moment = iso(now_utc())
        if artefact.status == "REVOKED":
            return {
                "consent_id": consent_id,
                "status": "REVOKED",
                "already_revoked": True,
                "revocation_ref": artefact.revocation_ref,
                "propagation": [dict(row) for row in self.store.list_propagation(consent_id)],
            }
        sequence = self.store.last_sequence(consent_id) + 1
        revocation_ref = f"rev_{consent_id}_{sequence}"
        self.store.add_revocation(consent_id, moment, actor, reason, sequence)
        self.store.set_status(consent_id, "REVOKED", revocation_ref, moment)
        self.audit.append(
            actor=actor,
            action="consent.withdrawn",
            subject_ref=artefact.principal_ref,
            consent_id=consent_id,
            payload={"consent_id": consent_id, "reason": reason, "sequence": sequence},
            details={"revocation_ref": revocation_ref, "reason": reason},
        )
        for processor in self.store.list_processors():
            self.store.enqueue_propagation(consent_id, processor["processor_id"], moment)
        return {
            "consent_id": consent_id,
            "status": "REVOKED",
            "already_revoked": False,
            "revocation_ref": revocation_ref,
            "sequence": sequence,
            "propagation": [dict(row) for row in self.store.list_propagation(consent_id)],
        }

    def payload_for(self, row: Any) -> dict[str, Any]:
        stored = self.store.get_consent(row["consent_id"])
        artefact = stored.artefact if stored else None
        return {
            "event": "consent.withdrawn",
            "consent_id": row["consent_id"],
            "processor_id": row["processor_id"],
            "principal_ref": artefact.principal_ref if artefact else None,
            "purposes": artefact.purposes if artefact else [],
            "at": row["updated_at"],
        }

    def propagate(self, consent_id: str | None = None, client: httpx.Client | None = None) -> list[dict[str, Any]]:
        """Attempt delivery for pending rows; leave rows without an endpoint pending."""
        results: list[dict[str, Any]] = []
        rows = self.store.list_propagation(consent_id)
        endpoints = {row["processor_id"]: row["endpoint"] for row in self.store.list_processors()}
        for row in rows:
            if row["state"] != "PENDING":
                results.append(dict(row))
                continue
            endpoint = endpoints.get(row["processor_id"])
            if not endpoint:
                results.append(dict(row))
                continue
            body = self.payload_for(row)
            signature = sign_detached(body, self.signer.private_key, self.signer.kid, self.signer.alg)
            attempts = int(row["attempts"]) + 1
            moment = iso(now_utc())
            try:
                response = (client or httpx.Client(timeout=self.timeout_seconds)).post(
                    endpoint,
                    json=body,
                    headers={"OpenDPDP-Signature": signature},
                )
                if 200 <= response.status_code < 300:
                    self.store.update_propagation(row["id"], "ACKED", attempts, None, moment)
                    state, error = "ACKED", None
                else:
                    error = f"HTTP {response.status_code}"
                    self.store.update_propagation(row["id"], "FAILED", attempts, error, moment)
                    state = "FAILED"
            except httpx.HTTPError as exc:
                error = type(exc).__name__
                self.store.update_propagation(row["id"], "FAILED", attempts, error, moment)
                state = "FAILED"
            self.audit.append(
                actor="consent-pep",
                action="propagation." + state.lower(),
                subject_ref=row["consent_id"],
                consent_id=row["consent_id"],
                payload=body,
                details={"processor_id": row["processor_id"], "attempts": attempts, "error": error},
            )
            results.append(
                {
                    "id": row["id"],
                    "consent_id": row["consent_id"],
                    "processor_id": row["processor_id"],
                    "state": state,
                    "attempts": attempts,
                    "last_error": error,
                }
            )
        return results

    def acknowledge(self, propagation_id: int, at: str | None = None) -> dict[str, Any]:
        rows = [row for row in self.store.list_propagation() if int(row["id"]) == int(propagation_id)]
        if not rows:
            raise RevocationError("PROPAGATION_NOT_FOUND")
        row = rows[0]
        self.store.update_propagation(row["id"], "ACKED", int(row["attempts"]), None, at or iso(now_utc()))
        self.audit.append(
            actor=row["processor_id"],
            action="propagation.acknowledged",
            subject_ref=row["consent_id"],
            consent_id=row["consent_id"],
            details={"processor_id": row["processor_id"]},
        )
        return {
            "id": row["id"],
            "consent_id": row["consent_id"],
            "processor_id": row["processor_id"],
            "state": "ACKED",
        }
