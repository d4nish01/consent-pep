from __future__ import annotations

from consent_pep.audit import AuditLog
from consent_pep.store import Store


def build() -> tuple[Store, AuditLog]:
    store = Store(":memory:")
    return store, AuditLog(store)


def test_chain_verifies():
    _, log = build()
    log.append(actor="cm", action="consent.accepted", consent_id="ca_1", payload={"a": 1})
    log.append(actor="pep", action="access.allowed", consent_id="ca_1", payload={"b": 2})
    ok, broken_at = log.verify()
    assert ok and broken_at is None


def test_edit_breaks_the_chain_at_that_event():
    store, log = build()
    log.append(actor="cm", action="consent.accepted", consent_id="ca_1")
    log.append(actor="pep", action="access.allowed", consent_id="ca_1")
    log.append(actor="pep", action="access.denied", consent_id="ca_1")
    store._connection.execute("UPDATE audit SET actor = 'someone-else' WHERE seq = 2")
    store._connection.commit()
    ok, broken_at = log.verify()
    assert not ok and broken_at == 2


def test_deleting_an_event_breaks_the_chain():
    store, log = build()
    for index in range(3):
        log.append(actor="pep", action=f"step.{index}")
    store._connection.execute("DELETE FROM audit WHERE seq = 2")
    store._connection.commit()
    ok, broken_at = log.verify()
    assert not ok and broken_at == 3


def test_payload_is_not_stored():
    _, log = build()
    log.append(actor="pep", action="access.allowed", payload={"salary": 85000})
    export = log.export()
    assert "salary" not in str(export[0])
    assert export[0]["payload_hash"].startswith("sha256:")
