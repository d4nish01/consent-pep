from __future__ import annotations

import httpx
import pytest

from tests.conftest import signed_artefact


class FakeResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class FakeClient:
    def __init__(self, status_code: int = 200, raises: bool = False) -> None:
        self.status_code = status_code
        self.raises = raises
        self.calls: list[tuple[str, dict]] = []

    def post(self, url, json=None, headers=None):  # noqa: A002 - mirrors httpx
        self.calls.append((url, json))
        if self.raises:
            raise httpx.ConnectError("boom")
        return FakeResponse(self.status_code)


def accept(service, cm_key):
    body, signature = signed_artefact(cm_key)
    return service.enforcement.accept_consent(body, signature)


def test_revoke_sets_status_and_sequence(service, cm_key):
    accept(service, cm_key)
    result = service.revocations.revoke("ca_test_001", "data-principal", "no longer needed")
    assert result["status"] == "REVOKED"
    assert result["sequence"] == 1
    assert result["revocation_ref"] == "rev_ca_test_001_1"
    stored = service.store.get_consent("ca_test_001")
    assert stored.artefact.status == "REVOKED"


def test_revoke_is_idempotent(service, cm_key):
    accept(service, cm_key)
    service.revocations.revoke("ca_test_001", "data-principal", "first")
    again = service.revocations.revoke("ca_test_001", "data-principal", "second")
    assert again["already_revoked"] is True
    assert service.store.last_sequence("ca_test_001") == 1


def test_revoke_unknown_consent(service):
    with pytest.raises(Exception, match="CONSENT_NOT_FOUND"):
        service.revocations.revoke("ca_missing", "data-principal", "x")


def test_propagation_waits_without_endpoint(service, cm_key):
    accept(service, cm_key)
    service.store.add_processor("proc_a", None, "2026-12-20T00:00:00Z")
    service.revocations.revoke("ca_test_001", "data-principal", "x")
    rows = service.revocations.propagate("ca_test_001")
    assert rows[0]["state"] == "PENDING"


def test_propagation_acked_on_2xx(service, cm_key):
    accept(service, cm_key)
    service.store.add_processor("proc_a", "https://processor.example/dpdp", "2026-12-20T00:00:00Z")
    service.revocations.revoke("ca_test_001", "data-principal", "x")
    client = FakeClient(status_code=202)
    rows = service.revocations.propagate("ca_test_001", client=client)
    assert rows[0]["state"] == "ACKED"
    assert client.calls[0][0] == "https://processor.example/dpdp"
    assert client.calls[0][1]["event"] == "consent.withdrawn"


def test_propagation_failure_is_recorded(service, cm_key):
    accept(service, cm_key)
    service.store.add_processor("proc_a", "https://processor.example/dpdp", "2026-12-20T00:00:00Z")
    service.revocations.revoke("ca_test_001", "data-principal", "x")
    rows = service.revocations.propagate("ca_test_001", client=FakeClient(status_code=500))
    assert rows[0]["state"] == "FAILED"
    assert rows[0]["attempts"] == 1
    assert rows[0]["last_error"] == "HTTP 500"


def test_propagation_network_error(service, cm_key):
    accept(service, cm_key)
    service.store.add_processor("proc_a", "https://processor.example/dpdp", "2026-12-20T00:00:00Z")
    service.revocations.revoke("ca_test_001", "data-principal", "x")
    rows = service.revocations.propagate("ca_test_001", client=FakeClient(raises=True))
    assert rows[0]["state"] == "FAILED"
    assert rows[0]["last_error"] == "ConnectError"


def test_acknowledge(service, cm_key):
    accept(service, cm_key)
    service.store.add_processor("proc_a", None, "2026-12-20T00:00:00Z")
    service.revocations.revoke("ca_test_001", "data-principal", "x")
    row = service.store.list_propagation("ca_test_001")[0]
    result = service.revocations.acknowledge(int(row["id"]))
    assert result["state"] == "ACKED"
