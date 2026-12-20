"""Call-scoped capabilities that can only narrow.

A consent artefact says what the principal allows in general. A capability
says what this caller may do in this call: this audience, these actions, these
resources, until this moment. The enforcement point issues them from a consent
and lets a holder attenuate one for a downstream processor, but never widen
one. A widened capability is refused at issuance and again at decision time,
so a bug in a caller cannot turn into extra access.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import date
from typing import Any

from .canonical import digest
from .jws import JWSVerificationError, b64u_decode, b64u_encode, sign_detached, verify_detached
from .keys import KeyPair, KeyRegistry
from .models import ConsentArtefact, iso, now_utc, parse_day, parse_instant

CAPABILITY_REQUIRED = "CAPABILITY_REQUIRED"
CAPABILITY_INVALID = "CAPABILITY_INVALID"
CAPABILITY_UNKNOWN = "CAPABILITY_UNKNOWN"
CAPABILITY_EXPIRED = "CAPABILITY_EXPIRED"
CAPABILITY_AUDIENCE_MISMATCH = "CAPABILITY_AUDIENCE_MISMATCH"
CAPABILITY_ACTION_NOT_ALLOWED = "CAPABILITY_ACTION_NOT_ALLOWED"
CAPABILITY_OUT_OF_SCOPE = "CAPABILITY_OUT_OF_SCOPE"
CAPABILITY_WIDENED = "CAPABILITY_WIDENED"


class CapabilityError(ValueError):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason


@dataclass
class Capability:
    capability_id: str
    issuer: str
    subject: str
    actions: list[str]
    data_categories: list[str]
    principal_ref: str
    consent_id: str
    from_date: str
    to_date: str
    issued_at: str
    expires_at: str
    parent: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "issuer": self.issuer,
            "subject": self.subject,
            "actions": list(self.actions),
            "data_categories": list(self.data_categories),
            "principal_ref": self.principal_ref,
            "consent_id": self.consent_id,
            "from_date": self.from_date,
            "to_date": self.to_date,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "parent": self.parent,
        }

    @classmethod
    def from_dict(cls, body: dict[str, Any]) -> "Capability":
        required = (
            "capability_id",
            "issuer",
            "subject",
            "actions",
            "data_categories",
            "principal_ref",
            "consent_id",
            "from_date",
            "to_date",
            "issued_at",
            "expires_at",
        )
        missing = [key for key in required if key not in body]
        if missing:
            raise CapabilityError(CAPABILITY_INVALID, f"missing {', '.join(missing)}")
        return cls(
            capability_id=str(body["capability_id"]),
            issuer=str(body["issuer"]),
            subject=str(body["subject"]),
            actions=[str(item) for item in body["actions"]],
            data_categories=[str(item) for item in body["data_categories"]],
            principal_ref=str(body["principal_ref"]),
            consent_id=str(body["consent_id"]),
            from_date=str(body["from_date"]),
            to_date=str(body["to_date"]),
            issued_at=str(body["issued_at"]),
            expires_at=str(body["expires_at"]),
            parent=body.get("parent"),
        )

    def fingerprint(self) -> str:
        return digest(self.to_dict())


def encode_token(capability: Capability, signature: str) -> str:
    payload = json.dumps(capability.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{b64u_encode(payload)}.{signature}"


def decode_token(token: str) -> tuple[dict[str, Any], str]:
    parts = token.split(".")
    if len(parts) < 2:
        raise CapabilityError(CAPABILITY_INVALID, "not a capability token")
    payload_b64 = parts[0]
    signature = ".".join(parts[1:])
    try:
        body = json.loads(b64u_decode(payload_b64))
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError(CAPABILITY_INVALID, "unreadable payload") from exc
    if not isinstance(body, dict):
        raise CapabilityError(CAPABILITY_INVALID, "payload is not an object")
    return body, signature


def _day_range(capability: Capability) -> tuple[date, date]:
    return parse_day(capability.from_date), parse_day(capability.to_date)


def _is_subset(child: Capability, parent: Capability) -> bool:
    if child.subject != parent.subject or child.principal_ref != parent.principal_ref:
        return False
    if child.consent_id != parent.consent_id:
        return False
    if not set(child.actions) <= set(parent.actions):
        return False
    if not set(child.data_categories) <= set(parent.data_categories):
        return False
    child_from, child_to = _day_range(child)
    parent_from, parent_to = _day_range(parent)
    if child_from < parent_from or child_to > parent_to:
        return False
    return parse_instant(child.expires_at) <= parse_instant(parent.expires_at)


@dataclass
class CapabilityService:
    store: Any
    key: KeyPair
    keys: KeyRegistry

    def issue(
        self,
        consent: ConsentArtefact,
        *,
        subject: str,
        actions: list[str],
        data_categories: list[str],
        from_date: str,
        to_date: str,
        expires_at: str | None = None,
    ) -> tuple[Capability, str]:
        moment = now_utc()
        capability = Capability(
            capability_id=f"cap_{uuid.uuid4().hex[:20]}",
            issuer="consent-pep",
            subject=subject,
            actions=list(actions),
            data_categories=list(data_categories),
            principal_ref=consent.principal_ref,
            consent_id=consent.artefact_id,
            from_date=from_date,
            to_date=to_date,
            issued_at=iso(moment),
            expires_at=expires_at or consent.consent_expiry,
            parent=None,
        )
        if not set(capability.data_categories) <= set(consent.data_categories):
            raise CapabilityError(CAPABILITY_WIDENED, "categories outside the consent")
        if not set(capability.actions) <= {"read"}:
            raise CapabilityError(CAPABILITY_ACTION_NOT_ALLOWED, "only read is supported")
        inside = (
            parse_day(consent.data_filter["from"]) <= parse_day(from_date)
            and parse_day(to_date) <= parse_day(consent.data_filter["to"])
        )
        if not inside:
            raise CapabilityError(CAPABILITY_OUT_OF_SCOPE, "range outside the consent")
        if parse_instant(capability.expires_at) > parse_instant(consent.consent_expiry):
            raise CapabilityError(CAPABILITY_WIDENED, "capability outlives the consent")
        return self._persist(capability)

    def attenuate(
        self,
        parent_token: str,
        *,
        subject: str,
        actions: list[str],
        data_categories: list[str],
        from_date: str,
        to_date: str,
        expires_at: str | None = None,
    ) -> tuple[Capability, str]:
        parent_body, parent_signature = decode_token(parent_token)
        parent = Capability.from_dict(parent_body)
        self._verify_signature(parent_body, parent_signature)
        if parse_instant(parent.expires_at) <= now_utc():
            raise CapabilityError(CAPABILITY_EXPIRED, "parent capability has expired")
        child = Capability(
            capability_id=f"cap_{uuid.uuid4().hex[:20]}",
            issuer="consent-pep",
            subject=subject,
            actions=list(actions),
            data_categories=list(data_categories),
            principal_ref=parent.principal_ref,
            consent_id=parent.consent_id,
            from_date=from_date,
            to_date=to_date,
            issued_at=iso(now_utc()),
            expires_at=expires_at or parent.expires_at,
            parent=parent.fingerprint(),
        )
        if not _is_subset(child, parent):
            raise CapabilityError(CAPABILITY_WIDENED, "child exceeds its parent")
        return self._persist(child)

    def check(self, token: str, request: Any, at: Any = None) -> Capability | None:
        """Verify a token against a request. Raises CapabilityError on refusal."""
        moment = at or now_utc()
        body, signature = decode_token(token)
        capability = Capability.from_dict(body)
        self._verify_signature(body, signature)
        if parse_instant(capability.expires_at) <= moment:
            raise CapabilityError(CAPABILITY_EXPIRED, capability.expires_at)
        if capability.subject != request.requested_by:
            raise CapabilityError(CAPABILITY_AUDIENCE_MISMATCH, capability.subject)
        if "read" not in capability.actions:
            raise CapabilityError(CAPABILITY_ACTION_NOT_ALLOWED, ",".join(capability.actions))
        if request.data_category not in capability.data_categories:
            raise CapabilityError(CAPABILITY_OUT_OF_SCOPE, request.data_category)
        if request.principal_ref != capability.principal_ref:
            raise CapabilityError(CAPABILITY_OUT_OF_SCOPE, "principal")
        if capability.consent_id != request.consent_id:
            raise CapabilityError(CAPABILITY_OUT_OF_SCOPE, "consent")
        try:
            starts_before = parse_day(request.from_date) < parse_day(capability.from_date)
            ends_after = parse_day(request.to_date) > parse_day(capability.to_date)
            if starts_before or ends_after:
                raise CapabilityError(CAPABILITY_OUT_OF_SCOPE, "range")
        except ValueError as exc:
            if isinstance(exc, CapabilityError):
                raise
            raise CapabilityError(CAPABILITY_INVALID, "range is not a date") from exc
        return capability

    # -- internals --------------------------------------------------------
    def _verify_signature(self, body: dict[str, Any], signature: str) -> None:
        header = signature.split(".")[0]
        try:
            kid = json.loads(b64u_decode(header)).get("kid")
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(CAPABILITY_INVALID, "unreadable header") from exc
        try:
            key = self.keys.get(str(kid))
        except KeyError as exc:
            raise CapabilityError(CAPABILITY_UNKNOWN, str(kid)) from exc
        try:
            verify_detached(body, signature, key.public_key)
        except JWSVerificationError as exc:
            raise CapabilityError(CAPABILITY_INVALID, "signature") from exc

    def _persist(self, capability: Capability) -> tuple[Capability, str]:
        signature = sign_detached(capability.to_dict(), self.key.private_key, self.key.kid, self.key.alg)
        self.store.save_capability(
            capability.capability_id,
            capability.to_dict(),
            signature,
            capability.parent,
            capability.issued_at,
        )
        return capability, encode_token(capability, signature)
