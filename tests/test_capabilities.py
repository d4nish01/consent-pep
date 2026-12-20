from __future__ import annotations

from datetime import timedelta

import pytest

from consent_pep.capabilities import (
    CAPABILITY_ACTION_NOT_ALLOWED,
    CAPABILITY_AUDIENCE_MISMATCH,
    CAPABILITY_EXPIRED,
    CAPABILITY_INVALID,
    CAPABILITY_OUT_OF_SCOPE,
    CAPABILITY_UNKNOWN,
    CAPABILITY_WIDENED,
    CapabilityError,
    decode_token,
    encode_token,
)
from consent_pep.jws import sign_detached
from consent_pep.keys import KeyPair
from consent_pep.models import AccessRequest, iso, now_utc
from tests.conftest import access_body, signed_artefact


def build(service, cm_key):
    body, signature = signed_artefact(cm_key)
    return service.enforcement.accept_consent(body, signature)


def issue(service, consent, **overrides):
    options = {
        "subject": "processor:analytics",
        "actions": ["read"],
        "data_categories": ["payroll"],
        "from_date": "2026-07-01",
        "to_date": "2026-12-01",
    }
    options.update(overrides)
    return service.capabilities.issue(consent, **options)


def request(token: str, **overrides) -> AccessRequest:
    return AccessRequest.from_dict(access_body(capability=token, **overrides))


def test_issue_and_check(service, cm_key):
    consent = build(service, cm_key)
    _, token = issue(service, consent)
    assert service.capabilities.check(token, request(token)) is not None


def test_audience_mismatch(service, cm_key):
    consent = build(service, cm_key)
    _, token = issue(service, consent)
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.check(token, request(token, requested_by="processor:other"))
    assert exc.value.reason == CAPABILITY_AUDIENCE_MISMATCH


def test_out_of_scope_category(service, cm_key):
    consent = build(service, cm_key)
    _, token = issue(service, consent, data_categories=["payroll"])
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.check(token, request(token, data_category="health"))
    assert exc.value.reason == CAPABILITY_OUT_OF_SCOPE


def test_out_of_scope_range(service, cm_key):
    consent = build(service, cm_key)
    _, token = issue(service, consent, from_date="2026-09-01", to_date="2026-12-01")
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.check(token, request(token, from_date="2026-07-01"))
    assert exc.value.reason == CAPABILITY_OUT_OF_SCOPE


def test_expired_capability(service, cm_key):
    consent = build(service, cm_key)
    past = iso(now_utc() - timedelta(minutes=1))
    _, token = issue(service, consent, expires_at=past)
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.check(token, request(token))
    assert exc.value.reason == CAPABILITY_EXPIRED


def test_action_not_allowed(service, cm_key):
    consent = build(service, cm_key)
    with pytest.raises(CapabilityError) as exc:
        issue(service, consent, actions=["write"])
    assert exc.value.reason == CAPABILITY_ACTION_NOT_ALLOWED


def test_issuance_cannot_exceed_consent(service, cm_key):
    consent = build(service, cm_key)
    with pytest.raises(CapabilityError) as exc:
        issue(service, consent, data_categories=["health"])
    assert exc.value.reason == CAPABILITY_WIDENED


def test_attenuation_narrows(service, cm_key):
    consent = build(service, cm_key)
    _, parent = issue(service, consent)
    child, child_token = service.capabilities.attenuate(
        parent,
        subject="processor:analytics",
        actions=["read"],
        data_categories=["payroll"],
        from_date="2026-09-01",
        to_date="2026-12-01",
    )
    assert child.parent is not None
    assert service.capabilities.check(child_token, request(child_token, from_date="2026-09-01"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"from_date": "2026-01-01", "to_date": "2026-12-01"},
        {"data_categories": ["payroll", "health"]},
        {"subject": "processor:other"},
        {"actions": ["read", "write"]},
    ],
)
def test_attenuation_cannot_widen(service, cm_key, overrides):
    consent = build(service, cm_key)
    _, parent = issue(service, consent, from_date="2026-09-01", to_date="2026-12-01")
    options = {
        "subject": "processor:analytics",
        "actions": ["read"],
        "data_categories": ["payroll"],
        "from_date": "2026-09-01",
        "to_date": "2026-12-01",
    }
    options.update(overrides)
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.attenuate(parent, **options)
    assert exc.value.reason == CAPABILITY_WIDENED


def test_token_signed_by_a_stranger(service, cm_key):
    consent = build(service, cm_key)
    capability, _ = issue(service, consent)
    stranger = KeyPair.generate("stranger")
    signature = sign_detached(capability.to_dict(), stranger.private_key, stranger.kid)
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.check(encode_token(capability, signature), request("x"))
    assert exc.value.reason == CAPABILITY_UNKNOWN


def test_tampered_payload(service, cm_key):
    consent = build(service, cm_key)
    capability, token = issue(service, consent)
    body, signature = decode_token(token)
    body["to_date"] = "2027-12-01"
    forged = encode_token(type(capability).from_dict(body), signature)
    with pytest.raises(CapabilityError) as exc:
        service.capabilities.check(forged, request(forged))
    assert exc.value.reason == CAPABILITY_INVALID
