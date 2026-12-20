from __future__ import annotations

from datetime import timedelta

import pytest

from consent_pep.app import Service, create_app
from consent_pep.jws import sign_detached
from consent_pep.keys import KeyPair
from consent_pep.models import iso, now_utc

PRINCIPAL = "pr_test_001"
FIDUCIARY = "fid_payroll_demo"
CM_ID = "cm:test-cm"


@pytest.fixture()
def cm_key() -> KeyPair:
    return KeyPair.generate("cm-test-key")


@pytest.fixture()
def service(cm_key: KeyPair) -> Service:
    svc = Service.build(issuer_key=cm_key)
    svc.records.seed(PRINCIPAL)
    return svc


@pytest.fixture()
def client(service: Service):
    from fastapi.testclient import TestClient

    return TestClient(create_app(service))


def artefact_body(**overrides):
    now = now_utc()
    body = {
        "artefact_id": "ca_test_001",
        "version": 1,
        "issuer": CM_ID,
        "principal_ref": PRINCIPAL,
        "fiduciary_id": FIDUCIARY,
        "purposes": ["pp_payroll_analytics"],
        "data_categories": ["payroll"],
        "consent_mode": "VIEW",
        "fetch_type": "PERIODIC",
        "frequency": {"unit": "MONTH", "value": 2},
        "data_filter": {"from": "2026-01-01", "to": "2026-12-01"},
        "consent_start": iso(now - timedelta(minutes=1)),
        "consent_expiry": iso(now + timedelta(days=90)),
        "notice_ref": "notice_test",
        "notice_hash": "sha256:" + "b" * 64,
        "given_by": "principal",
        "created_at": iso(now),
    }
    body.update(overrides)
    return body


def signed_artefact(cm_key: KeyPair, **overrides):
    body = artefact_body(**overrides)
    return body, sign_detached(body, cm_key.private_key, cm_key.kid, cm_key.alg)


def access_body(**overrides):
    body = {
        "request_id": "req_test_001",
        "consent_id": "ca_test_001",
        "principal_ref": PRINCIPAL,
        "data_category": "payroll",
        "purpose_id": "pp_payroll_analytics",
        "from_date": "2026-07-01",
        "to_date": "2026-12-01",
        "requested_by": "processor:analytics",
    }
    body.update(overrides)
    return body
