from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from consent_pep.enforcement import (
    ALLOWED,
    CATEGORY_NOT_CONSENTED,
    CONSENT_EXPIRED,
    CONSENT_NOT_FOUND,
    CONSENT_NOT_YET_VALID,
    CONSENT_REVOKED,
    FREQUENCY_EXCEEDED,
    ONETIME_ALREADY_USED,
    PRINCIPAL_MISMATCH,
    PURPOSE_MISMATCH,
    RANGE_OUTSIDE_FILTER,
    SIGNATURE_INVALID,
    UNKNOWN_ISSUER_KEY,
)
from consent_pep.jws import sign_detached
from consent_pep.models import AccessRequest, iso, now_utc
from tests.conftest import access_body, signed_artefact


def request(**overrides) -> AccessRequest:
    return AccessRequest.from_dict(access_body(**overrides))


def accept(service, cm_key, **overrides):
    body, signature = signed_artefact(cm_key, **overrides)
    return service.enforcement.accept_consent(body, signature)


def test_allowed(service, cm_key):
    accept(service, cm_key)
    decision = service.enforcement.evaluate(request())
    assert decision.allowed and decision.reason_code == ALLOWED


def test_unknown_consent(service):
    decision = service.enforcement.evaluate(request(consent_id="ca_missing"))
    assert decision.reason_code == CONSENT_NOT_FOUND


def test_unknown_issuer_key(service, cm_key):
    body, _ = signed_artefact(cm_key)
    stranger = type(cm_key).generate("cm-stranger")
    body["issuer"] = "cm:stranger"
    signature = sign_detached(body, stranger.private_key, stranger.kid)
    with pytest.raises(ValueError, match=UNKNOWN_ISSUER_KEY):
        service.enforcement.accept_consent(body, signature)


def test_signature_invalid_on_intake(service, cm_key):
    body, signature = signed_artefact(cm_key)
    body["purposes"] = ["pp_marketing"]
    with pytest.raises(ValueError, match=SIGNATURE_INVALID):
        service.enforcement.accept_consent(body, signature)


def test_tampered_stored_body_is_detected(service, cm_key):
    accept(service, cm_key)
    service.store._connection.execute(
        "UPDATE consents SET body = replace(body, 'pp_payroll_analytics', 'pp_marketing') "
        "WHERE artefact_id = ?",
        ("ca_test_001",),
    )
    service.store._connection.commit()
    decision = service.enforcement.evaluate(request())
    assert decision.reason_code == SIGNATURE_INVALID


def test_revoked(service, cm_key):
    accept(service, cm_key)
    service.revocations.revoke("ca_test_001", "data-principal", "done")
    decision = service.enforcement.evaluate(request())
    assert decision.reason_code == CONSENT_REVOKED
    assert decision.details["revocation_ref"] == "rev_ca_test_001_1"


def test_expired(service, cm_key):
    now = now_utc()
    accept(
        service,
        cm_key,
        consent_start=iso(now - timedelta(days=30)),
        consent_expiry=iso(now - timedelta(days=1)),
    )
    assert service.enforcement.evaluate(request()).reason_code == CONSENT_EXPIRED


def test_not_yet_valid(service, cm_key):
    now = now_utc()
    accept(
        service,
        cm_key,
        consent_start=iso(now + timedelta(days=1)),
        consent_expiry=iso(now + timedelta(days=30)),
    )
    assert service.enforcement.evaluate(request()).reason_code == CONSENT_NOT_YET_VALID


def test_principal_mismatch(service, cm_key):
    accept(service, cm_key)
    decision = service.enforcement.evaluate(request(principal_ref="pr_someone_else"))
    assert decision.reason_code == PRINCIPAL_MISMATCH


def test_purpose_mismatch(service, cm_key):
    accept(service, cm_key)
    decision = service.enforcement.evaluate(request(purpose_id="pp_marketing"))
    assert decision.reason_code == PURPOSE_MISMATCH
    assert decision.details["consented_purposes"] == ["pp_payroll_analytics"]


def test_category_not_consented(service, cm_key):
    accept(service, cm_key)
    decision = service.enforcement.evaluate(request(data_category="health"))
    assert decision.reason_code == CATEGORY_NOT_CONSENTED


@pytest.mark.parametrize(
    "from_date,to_date",
    [("2025-01-01", "2026-12-01"), ("2026-07-01", "2027-03-01"), ("2026-12-01", "2026-07-01")],
)
def test_range_outside_filter(service, cm_key, from_date, to_date):
    accept(service, cm_key)
    decision = service.enforcement.evaluate(request(from_date=from_date, to_date=to_date))
    assert decision.reason_code == RANGE_OUTSIDE_FILTER


def test_onetime_cannot_be_reused(service, cm_key):
    accept(service, cm_key, fetch_type="ONETIME", frequency=None)
    first = request(request_id="req_a")
    decision = service.enforcement.evaluate(first)
    assert decision.allowed
    service.enforcement.record(first, decision)
    second = service.enforcement.evaluate(request(request_id="req_b"))
    assert second.reason_code == ONETIME_ALREADY_USED


def test_frequency_quota_and_window_reset(service, cm_key):
    accept(service, cm_key)
    for index in range(2):
        item = request(request_id=f"req_{index}")
        decision = service.enforcement.evaluate(item)
        assert decision.allowed
        service.enforcement.record(item, decision)

    third = service.enforcement.evaluate(request(request_id="req_3"))
    assert third.reason_code == FREQUENCY_EXCEEDED
    assert third.details["quota"] == 2 and third.details["used"] == 2

    next_month = datetime(2027, 1, 4, 9, 0, tzinfo=timezone.utc)
    later = service.enforcement.evaluate(request(request_id="req_4"), at=next_month)
    assert later.allowed


def test_denied_requests_do_not_consume_quota(service, cm_key):
    accept(service, cm_key)
    denied = request(request_id="req_x", purpose_id="pp_marketing")
    decision = service.enforcement.evaluate(denied)
    service.enforcement.record(denied, decision)
    assert service.enforcement.evaluate(request(request_id="req_y")).allowed
