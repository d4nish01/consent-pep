from __future__ import annotations

from tests.conftest import access_body, signed_artefact


def issue(client, cm_key, **overrides):
    body, signature = signed_artefact(cm_key, **overrides)
    return client.post("/consents", json={"artefact": body, "signature": signature})


def capability(client, **overrides):
    payload = {
        "consent_id": "ca_test_001",
        "subject": "processor:analytics",
        "actions": ["read"],
        "data_categories": ["payroll"],
        "from_date": "2026-07-01",
        "to_date": "2026-12-01",
    }
    payload.update(overrides)
    response = client.post("/capabilities", json=payload)
    assert response.status_code == 201, response.text
    return response.json()["token"]


def test_health(client):
    assert client.get("/healthz").json()["status"] == "ok"


def test_jwks_publishes_receipt_and_capability_keys(client):
    keys = client.get("/jwks").json()["keys"]
    assert len(keys) == 2
    assert {key["kid"] for key in keys} == {"fid-payroll-demo", "consent-pep-capability"}


def test_purpose_tree_is_readable(client):
    body = client.get("/purposes").json()
    assert body["purposes"]["pp_payroll_analytics"] == "pp_payroll_processing"
    assert body["paths"]["pp_payroll_analytics"].startswith("pp_employment_administration")


def test_issue_and_fetch_consent(client, cm_key):
    assert issue(client, cm_key).status_code == 201
    fetched = client.get("/consents/ca_test_001")
    assert fetched.status_code == 200
    assert fetched.json()["artefact"]["purposes"] == ["pp_payroll_analytics"]
    assert fetched.json()["signature"].count(".") == 2


def test_bad_signature_is_refused(client, cm_key):
    body, signature = signed_artefact(cm_key)
    body["data_categories"] = ["health"]
    response = client.post("/consents", json={"artefact": body, "signature": signature})
    assert response.status_code == 400
    assert response.json()["detail"] == "SIGNATURE_INVALID"


def test_unknown_purpose_is_refused(client, cm_key):
    response = issue(client, cm_key, purposes=["pp_something_new"])
    assert response.status_code == 400
    assert "UNKNOWN_PURPOSE" in response.json()["detail"]


def test_missing_body_fields(client):
    assert client.post("/consents", json={"artefact": {}, "signature": "x"}).status_code == 400


def test_full_flow(client, cm_key):
    issue(client, cm_key)
    token = capability(client)
    response = client.post("/access", json=access_body(capability=token))
    assert response.status_code == 200
    payload = response.json()
    assert payload["allowed"] and len(payload["data"]) == 6

    receipt_id = payload["receipt"]["receipt_id"]
    text = client.get(f"/receipts/{receipt_id}/text").text
    assert "read your payroll data" in text
    assert "pp_payroll_analytics" in text

    assert client.get("/audit/verify").json()["ok"] is True
    assert client.get("/receipts/rcp_missing").status_code == 404


def test_missing_capability_is_refused(client, cm_key):
    issue(client, cm_key)
    response = client.post("/access", json=access_body())
    assert response.status_code == 403
    assert response.json()["reason_code"] == "CAPABILITY_REQUIRED"


def test_denied_request_returns_reason_and_receipt(client, cm_key):
    issue(client, cm_key)
    token = capability(client)
    response = client.post("/access", json=access_body(capability=token, purpose_id="pp_marketing"))
    assert response.status_code == 403
    body = response.json()
    assert body["reason_code"] == "PURPOSE_MISMATCH"
    assert body["receipt"]["status"] == "denied"


def test_duplicate_request_id_returns_the_original(client, cm_key):
    issue(client, cm_key)
    token = capability(client)
    first = client.post("/access", json=access_body(capability=token)).json()
    second = client.post("/access", json=access_body(capability=token)).json()
    assert second["duplicate"] is True
    assert second["receipt"]["receipt_id"] == first["receipt"]["receipt_id"]


def test_unknown_consent_is_404_on_fetch(client):
    assert client.get("/consents/nope").status_code == 404


def test_capability_cannot_exceed_the_consent(client, cm_key):
    issue(client, cm_key)
    response = client.post(
        "/capabilities",
        json={
            "consent_id": "ca_test_001",
            "subject": "processor:analytics",
            "actions": ["read"],
            "data_categories": ["health"],
            "from_date": "2026-07-01",
            "to_date": "2026-12-01",
        },
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "CAPABILITY_WIDENED"


def test_attenuation_narrows_and_cannot_widen(client, cm_key):
    issue(client, cm_key)
    broad = capability(client)
    narrow = client.post(
        "/capabilities/attenuate",
        json={
            "token": broad,
            "subject": "processor:analytics",
            "actions": ["read"],
            "data_categories": ["payroll"],
            "from_date": "2026-09-01",
            "to_date": "2026-12-01",
        },
    )
    assert narrow.status_code == 201
    wide = client.post(
        "/capabilities/attenuate",
        json={
            "token": narrow.json()["token"],
            "subject": "processor:analytics",
            "actions": ["read"],
            "data_categories": ["payroll"],
            "from_date": "2026-01-01",
            "to_date": "2026-12-01",
        },
    )
    assert wide.status_code == 400
    assert wide.json()["detail"] == "CAPABILITY_WIDENED"


def test_revoke_flow(client, cm_key):
    issue(client, cm_key)
    token = capability(client)
    client.post("/processors", json={"processor_id": "proc_a"})
    revoked = client.post("/consents/ca_test_001/revoke", json={"reason": "done"})
    assert revoked.status_code == 200
    assert revoked.json()["propagation"][0]["state"] == "PENDING"
    ack = client.post(f"/propagation/{revoked.json()['propagation'][0]['id']}/ack")
    assert ack.json()["state"] == "ACKED"
    after = client.post("/access", json=access_body(capability=token, request_id="req_after"))
    assert after.status_code == 403
    assert after.json()["reason_code"] == "CONSENT_REVOKED"


def test_purpose_state_from_another_source_blocks_access(client, cm_key):
    issue(client, cm_key)
    token = capability(client)
    response = client.post(
        "/purpose-states",
        json={
            "principal_ref": "pr_test_001",
            "purpose_id": "pp_payroll_analytics",
            "source": "cm:other",
            "status": "withdrawn",
            "sequence": 2,
        },
    )
    assert response.status_code == 200
    assert response.json()["needs_reconciliation"] is True
    blocked = client.post("/access", json=access_body(capability=token))
    assert blocked.status_code == 403
    assert blocked.json()["reason_code"] == "CONSENT_WITHDRAWN"


def test_audit_export_contains_events(client, cm_key):
    issue(client, cm_key)
    client.post("/access", json=access_body(capability=capability(client)))
    export = client.get("/audit").json()
    actions = [event["action"] for event in export["events"]]
    assert "consent.accepted" in actions and "access.allowed" in actions
