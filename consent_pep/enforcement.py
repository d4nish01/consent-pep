"""The enforcement point: decide whether a request is inside the consent.

Deny by default. Every refusal carries a machine-readable reason, and the two
authorities are checked separately: the consent artefact says what the
principal allowed, the capability says what this caller may do in this call.
Both have to hold.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .audit import AuditLog
from .capabilities import (
    CAPABILITY_REQUIRED,
    CapabilityError,
    CapabilityService,
)
from .jws import JWSVerificationError, verify_detached
from .keys import KeyRegistry
from .models import AccessRequest, ConsentArtefact, Decision, iso, now_utc, parse_day, parse_instant
from .purposes import GIVEN, UNKNOWN, PurposeLedger, PurposeTree
from .store import Store

ALLOWED = "ALLOWED"
CONSENT_NOT_FOUND = "CONSENT_NOT_FOUND"
UNKNOWN_ISSUER_KEY = "UNKNOWN_ISSUER_KEY"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
CONSENT_REVOKED = "CONSENT_REVOKED"
CONSENT_EXPIRED = "CONSENT_EXPIRED"
CONSENT_NOT_YET_VALID = "CONSENT_NOT_YET_VALID"
CONSENT_WITHDRAWN = "CONSENT_WITHDRAWN"
CONSENT_NOT_GIVEN = "CONSENT_NOT_GIVEN"
PRINCIPAL_MISMATCH = "PRINCIPAL_MISMATCH"
PURPOSE_MISMATCH = "PURPOSE_MISMATCH"
CATEGORY_NOT_CONSENTED = "CATEGORY_NOT_CONSENTED"
RANGE_OUTSIDE_FILTER = "RANGE_OUTSIDE_FILTER"
ONETIME_ALREADY_USED = "ONETIME_ALREADY_USED"
FREQUENCY_EXCEEDED = "FREQUENCY_EXCEEDED"

REASON_TEXT = {
    ALLOWED: "the request is inside the consent and the capability",
    CONSENT_NOT_FOUND: "no consent artefact with that id is held here",
    UNKNOWN_ISSUER_KEY: "the artefact was signed with a key this party does not trust",
    SIGNATURE_INVALID: "the artefact signature does not verify over its current body",
    CONSENT_REVOKED: "the principal withdrew this consent",
    CONSENT_EXPIRED: "the consent has expired",
    CONSENT_NOT_YET_VALID: "the consent is not in force yet",
    CONSENT_WITHDRAWN: "a source reports this purpose as withdrawn",
    CONSENT_NOT_GIVEN: "no source reports consent for this purpose",
    PRINCIPAL_MISMATCH: "the request names a different data principal",
    PURPOSE_MISMATCH: "the requested purpose is not covered by the consent",
    CATEGORY_NOT_CONSENTED: "the requested data category was not consented to",
    RANGE_OUTSIDE_FILTER: "the requested period falls outside the consented date range",
    ONETIME_ALREADY_USED: "a one-time consent has already been used",
    FREQUENCY_EXCEEDED: "the fetch quota for the current period is used up",
    CAPABILITY_REQUIRED: "the request carries no capability",
}

CAPABILITY_TEXT = {
    "CAPABILITY_INVALID": "the capability does not verify",
    "CAPABILITY_UNKNOWN": "the capability was signed with a key this party does not trust",
    "CAPABILITY_EXPIRED": "the capability has expired",
    "CAPABILITY_AUDIENCE_MISMATCH": "the capability was issued to a different caller",
    "CAPABILITY_ACTION_NOT_ALLOWED": "the capability does not allow this action",
    "CAPABILITY_OUT_OF_SCOPE": "the request goes beyond the capability",
    "CAPABILITY_WIDENED": "the capability is wider than the one it was derived from",
}


def _window_start(unit: str, at: datetime) -> datetime:
    if unit == "DAY":
        return at.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "MONTH":
        return at.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if unit == "YEAR":
        return at.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
    raise ValueError(f"unknown frequency unit {unit!r}")


@dataclass
class EnforcementPoint:
    store: Store
    keys: KeyRegistry
    audit: AuditLog
    capabilities: CapabilityService
    purposes: PurposeTree = field(default_factory=PurposeTree)
    ledger: PurposeLedger | None = None

    def __post_init__(self) -> None:
        if self.ledger is None:
            self.ledger = PurposeLedger(self.store)

    # -- consent intake ---------------------------------------------------
    def accept_consent(self, body: dict[str, Any], signature: str) -> ConsentArtefact:
        artefact = ConsentArtefact.from_dict(body)
        kid = _kid_of(signature)
        try:
            key = self.keys.get(kid)
        except KeyError as exc:
            raise ValueError(UNKNOWN_ISSUER_KEY) from exc
        try:
            verify_detached(body, signature, key.public_key)
        except JWSVerificationError as exc:
            raise ValueError(SIGNATURE_INVALID) from exc
        unknown = [purpose for purpose in artefact.purposes if not self.purposes.known(purpose)]
        if unknown:
            raise ValueError(f"UNKNOWN_PURPOSE: {', '.join(unknown)}")
        self.store.put_consent(artefact, signature, iso(now_utc()), body)
        assert self.ledger is not None
        for purpose in artefact.purposes:
            self.ledger.record(
                principal_ref=artefact.principal_ref,
                purpose_id=purpose,
                source=artefact.issuer,
                status=GIVEN,
                sequence=artefact.version,
                at=artefact.created_at,
            )
        self.audit.append(
            actor=artefact.issuer,
            action="consent.accepted",
            subject_ref=artefact.principal_ref,
            consent_id=artefact.artefact_id,
            payload=artefact.to_dict(),
            details={
                "fiduciary_id": artefact.fiduciary_id,
                "purposes": artefact.purposes,
                "data_categories": artefact.data_categories,
                "version": artefact.version,
            },
        )
        return artefact

    def report_purpose_state(
        self,
        principal_ref: str,
        purpose_id: str,
        source: str,
        status: str,
        sequence: int,
        at: str | None = None,
    ) -> dict[str, Any]:
        """Another source (a consent manager, a portal) reports a change."""
        assert self.ledger is not None
        moment = at or iso(now_utc())
        self.ledger.record(principal_ref, purpose_id, source, status, sequence, moment)
        resolution = self.ledger.resolve(principal_ref, purpose_id)
        self.audit.append(
            actor=source,
            action="purpose." + status,
            subject_ref=principal_ref,
            details={"purpose_id": purpose_id, "sequence": sequence, **resolution.to_dict()},
        )
        return {"purpose_id": purpose_id, **resolution.to_dict()}

    # -- the decision -----------------------------------------------------
    def evaluate(self, request: AccessRequest, at: datetime | None = None) -> Decision:
        moment = at or now_utc()
        stored = self.store.get_consent(request.consent_id)
        if stored is None:
            return Decision(False, CONSENT_NOT_FOUND, REASON_TEXT[CONSENT_NOT_FOUND], request.consent_id)
        artefact, signature, body = stored.artefact, stored.signature, stored.body

        try:
            verify_detached(body, signature, self.keys.get(_kid_of(signature)).public_key)
        except KeyError:
            return Decision(False, UNKNOWN_ISSUER_KEY, REASON_TEXT[UNKNOWN_ISSUER_KEY], request.consent_id)
        except JWSVerificationError:
            return Decision(False, SIGNATURE_INVALID, REASON_TEXT[SIGNATURE_INVALID], request.consent_id)

        if artefact.status == "REVOKED":
            return Decision(
                False,
                CONSENT_REVOKED,
                REASON_TEXT[CONSENT_REVOKED],
                request.consent_id,
                {"revocation_ref": artefact.revocation_ref},
            )
        if artefact.status == "EXPIRED" or moment > parse_instant(artefact.consent_expiry):
            return Decision(
                False,
                CONSENT_EXPIRED,
                REASON_TEXT[CONSENT_EXPIRED],
                request.consent_id,
                {"consent_expiry": artefact.consent_expiry},
            )
        if moment < parse_instant(artefact.consent_start):
            return Decision(False, CONSENT_NOT_YET_VALID, REASON_TEXT[CONSENT_NOT_YET_VALID], request.consent_id)
        if request.principal_ref != artefact.principal_ref:
            return Decision(False, PRINCIPAL_MISMATCH, REASON_TEXT[PRINCIPAL_MISMATCH], request.consent_id)

        assert self.ledger is not None
        resolution = self.ledger.resolve(request.principal_ref, request.purpose_id)
        if resolution.status not in (GIVEN, UNKNOWN):
            code = CONSENT_WITHDRAWN if resolution.status == "withdrawn" else CONSENT_NOT_GIVEN
            return Decision(False, code, REASON_TEXT[code], request.consent_id, resolution.to_dict())

        if not self.purposes.covers(artefact.purposes, request.purpose_id):
            return Decision(
                False,
                PURPOSE_MISMATCH,
                REASON_TEXT[PURPOSE_MISMATCH],
                request.consent_id,
                {
                    "consented_purposes": artefact.purposes,
                    "requested_purpose": request.purpose_id,
                    "purpose_path": self.purposes.path(request.purpose_id)
                    if self.purposes.known(request.purpose_id)
                    else "unknown purpose",
                },
            )
        if request.data_category not in artefact.data_categories:
            return Decision(
                False,
                CATEGORY_NOT_CONSENTED,
                REASON_TEXT[CATEGORY_NOT_CONSENTED],
                request.consent_id,
                {"consented_categories": artefact.data_categories, "requested_category": request.data_category},
            )
        if not self._range_inside(request, artefact):
            return Decision(
                False,
                RANGE_OUTSIDE_FILTER,
                REASON_TEXT[RANGE_OUTSIDE_FILTER],
                request.consent_id,
                {
                    "consented_range": artefact.data_filter,
                    "requested_range": {"from": request.from_date, "to": request.to_date},
                },
            )

        used = self.store.allowed_usage(request.consent_id)
        if artefact.fetch_type == "ONETIME" and used:
            return Decision(
                False,
                ONETIME_ALREADY_USED,
                REASON_TEXT[ONETIME_ALREADY_USED],
                request.consent_id,
                {"first_used_at": used[0]["at"]},
            )
        if artefact.fetch_type == "PERIODIC" and artefact.frequency:
            unit = str(artefact.frequency["unit"])
            quota = int(artefact.frequency["value"])
            window_start = _window_start(unit, moment)
            used_in_window = [row for row in used if parse_instant(row["at"]) >= window_start]
            if len(used_in_window) >= quota:
                return Decision(
                    False,
                    FREQUENCY_EXCEEDED,
                    REASON_TEXT[FREQUENCY_EXCEEDED],
                    request.consent_id,
                    {"unit": unit, "quota": quota, "used": len(used_in_window), "window_start": iso(window_start)},
                )
        return Decision(True, ALLOWED, REASON_TEXT[ALLOWED], request.consent_id)

    def authorise(self, request: AccessRequest, at: datetime | None = None) -> Decision:
        """Consent rules, then the call-scoped capability."""
        decision = self.evaluate(request, at)
        if not decision.allowed:
            return decision
        if not request.capability:
            return Decision(False, CAPABILITY_REQUIRED, REASON_TEXT[CAPABILITY_REQUIRED], request.consent_id)
        try:
            self.capabilities.check(request.capability, request, at)
        except CapabilityError as exc:
            return Decision(
                False,
                exc.reason,
                CAPABILITY_TEXT.get(exc.reason, str(exc)),
                request.consent_id,
                {"detail": str(exc)},
            )
        return Decision(True, ALLOWED, REASON_TEXT[ALLOWED], request.consent_id)

    @staticmethod
    def _range_inside(request: AccessRequest, artefact: ConsentArtefact) -> bool:
        try:
            wanted_from = parse_day(request.from_date)
            wanted_to = parse_day(request.to_date)
            allowed_from = parse_day(artefact.data_filter["from"])
            allowed_to = parse_day(artefact.data_filter["to"])
        except (ValueError, KeyError):
            return False
        return allowed_from <= wanted_from and wanted_to <= allowed_to and wanted_from <= wanted_to

    def record(self, request: AccessRequest, decision: Decision) -> None:
        self.store.record_usage(
            request_id=request.request_id,
            consent_id=request.consent_id,
            at=request.at,
            purpose_id=request.purpose_id,
            data_category=request.data_category,
            from_date=request.from_date,
            to_date=request.to_date,
            allowed=decision.allowed,
            reason_code=decision.reason_code,
        )
        self.audit.append(
            actor=request.requested_by,
            action="access.allowed" if decision.allowed else "access.denied",
            subject_ref=request.principal_ref,
            consent_id=request.consent_id,
            payload=request.to_dict(),
            details={
                "reason_code": decision.reason_code,
                "request_id": request.request_id,
                "capability_id": request.to_dict().get("capability_id"),
            },
        )


def _kid_of(signature: str) -> str:
    """Read the key id out of a compact JWS without trusting anything else."""
    import json

    from .jws import b64u_decode

    header_b64 = signature.split(".")[0]
    return str(json.loads(b64u_decode(header_b64)).get("kid", ""))
