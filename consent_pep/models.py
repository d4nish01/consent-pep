"""Data model: consent artefacts, access requests, decisions and receipts.

The consent artefact borrows the field names the RBI Account Aggregator
ecosystem already uses (``consentMode``, ``fetchType``, ``Frequency``,
``DataLife``, ``DataFilter``) and adds what DPDP needs: a notice reference,
named purposes and a pseudonymous principal handle. ``docs/CONFORMANCE.md``
carries the field-by-field mapping and says which parts are law, which are
draft specification and which are choices made here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any

CONSENT_MODES = ("VIEW", "STORE", "QUERY", "STREAM")
FETCH_TYPES = ("ONETIME", "PERIODIC")
STATUSES = ("ACTIVE", "REVOKED", "EXPIRED")
UNITS = ("DAY", "MONTH", "YEAR")


def decode_capability_id(token: str | None) -> str | None:
    """Read the capability id from a token without verifying it (for logging)."""
    if not token:
        return None
    import json

    from .jws import b64u_decode

    try:
        return str(json.loads(b64u_decode(token.split(".")[0])).get("capability_id"))
    except Exception:  # noqa: BLE001 - a malformed token is the caller's problem
        return None


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_instant(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must carry a timezone: {value!r}")
    return parsed


def parse_day(value: str) -> date:
    return date.fromisoformat(value)


class ArtefactError(ValueError):
    """A consent artefact is structurally invalid."""


@dataclass
class ConsentArtefact:
    artefact_id: str
    issuer: str
    principal_ref: str
    fiduciary_id: str
    purposes: list[str]
    data_categories: list[str]
    consent_mode: str
    fetch_type: str
    consent_start: str
    consent_expiry: str
    data_filter: dict[str, str]
    notice_ref: str
    notice_hash: str
    created_at: str
    version: int = 1
    frequency: dict[str, Any] | None = None
    data_life: dict[str, Any] | None = None
    given_by: str = "principal"
    status: str = "ACTIVE"
    revocation_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "artefact_id": self.artefact_id,
            "version": self.version,
            "issuer": self.issuer,
            "principal_ref": self.principal_ref,
            "fiduciary_id": self.fiduciary_id,
            "purposes": list(self.purposes),
            "data_categories": list(self.data_categories),
            "consent_mode": self.consent_mode,
            "fetch_type": self.fetch_type,
            "frequency": self.frequency,
            "data_life": self.data_life,
            "data_filter": dict(self.data_filter),
            "consent_start": self.consent_start,
            "consent_expiry": self.consent_expiry,
            "notice_ref": self.notice_ref,
            "notice_hash": self.notice_hash,
            "given_by": self.given_by,
            "created_at": self.created_at,
            "status": self.status,
            "revocation_ref": self.revocation_ref,
        }

    @classmethod
    def from_dict(cls, body: dict[str, Any]) -> "ConsentArtefact":
        required = (
            "artefact_id",
            "issuer",
            "principal_ref",
            "fiduciary_id",
            "purposes",
            "data_categories",
            "consent_mode",
            "fetch_type",
            "consent_start",
            "consent_expiry",
            "data_filter",
            "notice_ref",
            "notice_hash",
            "created_at",
        )
        missing = [key for key in required if key not in body]
        if missing:
            raise ArtefactError(f"missing required fields: {', '.join(missing)}")
        artefact = cls(
            artefact_id=str(body["artefact_id"]),
            issuer=str(body["issuer"]),
            principal_ref=str(body["principal_ref"]),
            fiduciary_id=str(body["fiduciary_id"]),
            purposes=[str(item) for item in body["purposes"]],
            data_categories=[str(item) for item in body["data_categories"]],
            consent_mode=str(body["consent_mode"]),
            fetch_type=str(body["fetch_type"]),
            consent_start=str(body["consent_start"]),
            consent_expiry=str(body["consent_expiry"]),
            data_filter={str(k): str(v) for k, v in dict(body["data_filter"]).items()},
            notice_ref=str(body["notice_ref"]),
            notice_hash=str(body["notice_hash"]),
            created_at=str(body["created_at"]),
            version=int(body.get("version", 1)),
            frequency=body.get("frequency"),
            data_life=body.get("data_life"),
            given_by=str(body.get("given_by", "principal")),
            status=str(body.get("status", "ACTIVE")),
            revocation_ref=body.get("revocation_ref"),
        )
        artefact.validate()
        return artefact

    def validate(self) -> None:
        if not self.artefact_id:
            raise ArtefactError("artefact_id is required")
        if not self.purposes:
            raise ArtefactError("a consent artefact must name at least one purpose")
        if not self.data_categories:
            raise ArtefactError("a consent artefact must name at least one data category")
        if self.consent_mode not in CONSENT_MODES:
            raise ArtefactError(f"unknown consent_mode {self.consent_mode!r}")
        if self.fetch_type not in FETCH_TYPES:
            raise ArtefactError(f"unknown fetch_type {self.fetch_type!r}")
        if self.status not in STATUSES:
            raise ArtefactError(f"unknown status {self.status!r}")
        if parse_instant(self.consent_expiry) <= parse_instant(self.consent_start):
            raise ArtefactError("consent_expiry must be after consent_start")
        window = self.data_filter
        if "from" not in window or "to" not in window:
            raise ArtefactError("data_filter needs 'from' and 'to' dates")
        if parse_day(window["to"]) < parse_day(window["from"]):
            raise ArtefactError("data_filter 'to' must not precede 'from'")
        if self.frequency is not None:
            if self.frequency.get("unit") not in UNITS or int(self.frequency.get("value", 0)) < 1:
                raise ArtefactError("frequency needs a known unit and a value of at least 1")
            if self.fetch_type != "PERIODIC":
                raise ArtefactError("frequency only applies to PERIODIC consent")
        if self.data_life is not None:
            if self.data_life.get("unit") not in UNITS or int(self.data_life.get("value", 0)) < 0:
                raise ArtefactError("data_life needs a known unit and a non-negative value")


@dataclass
class AccessRequest:
    request_id: str
    consent_id: str
    principal_ref: str
    data_category: str
    purpose_id: str
    from_date: str
    to_date: str
    requested_by: str
    at: str
    capability: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "consent_id": self.consent_id,
            "principal_ref": self.principal_ref,
            "data_category": self.data_category,
            "purpose_id": self.purpose_id,
            "from_date": self.from_date,
            "to_date": self.to_date,
            "requested_by": self.requested_by,
            "at": self.at,
            "capability_id": (decode_capability_id(self.capability) if self.capability else None),
        }

    @classmethod
    def from_dict(cls, body: dict[str, Any]) -> "AccessRequest":
        fields = (
            "request_id",
            "consent_id",
            "principal_ref",
            "data_category",
            "purpose_id",
            "from_date",
            "to_date",
            "requested_by",
        )
        missing = [key for key in fields if not body.get(key)]
        if missing:
            raise ValueError(f"missing required fields: {', '.join(missing)}")
        return cls(
            request_id=str(body["request_id"]),
            consent_id=str(body["consent_id"]),
            principal_ref=str(body["principal_ref"]),
            data_category=str(body["data_category"]),
            purpose_id=str(body["purpose_id"]),
            from_date=str(body["from_date"]),
            to_date=str(body["to_date"]),
            requested_by=str(body["requested_by"]),
            at=str(body.get("at") or iso(now_utc())),
            capability=body.get("capability"),
        )


@dataclass
class Decision:
    allowed: bool
    reason_code: str
    message: str
    consent_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "message": self.message,
            "consent_id": self.consent_id,
            "details": self.details,
        }


@dataclass
class Receipt:
    receipt_id: str
    request_id: str
    consent_id: str | None
    fiduciary_id: str
    principal_ref: str
    purpose_id: str
    data_categories: list[str]
    from_date: str
    to_date: str
    fields_returned: list[str]
    response_hash: str | None
    at: str
    status: str
    reason_code: str
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "request_id": self.request_id,
            "consent_id": self.consent_id,
            "fiduciary_id": self.fiduciary_id,
            "principal_ref": self.principal_ref,
            "purpose_id": self.purpose_id,
            "data_categories": list(self.data_categories),
            "from_date": self.from_date,
            "to_date": self.to_date,
            "fields_returned": list(self.fields_returned),
            "response_hash": self.response_hash,
            "at": self.at,
            "status": self.status,
            "reason_code": self.reason_code,
        }

    def signed_body(self) -> dict[str, Any]:
        """The receipt as signed: everything except the signature itself."""
        return self.to_dict()
