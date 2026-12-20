"""End-to-end demonstration, run against the real HTTP app in-process."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from .app import Service, create_app
from .jws import sign_detached
from .keys import KeyPair
from .models import iso, now_utc

PRINCIPAL = "pr_demo_001"
FIDUCIARY = "fid_payroll_demo"
CM_ID = "cm:sample-cm"
PROCESSOR = "processor:analytics-svc"


def _artefact(cm_key: KeyPair, **overrides):
    now = now_utc()
    body = {
        "artefact_id": "ca_demo_001",
        "version": 1,
        "issuer": CM_ID,
        "principal_ref": PRINCIPAL,
        "fiduciary_id": FIDUCIARY,
        "purposes": ["pp_payroll_analytics"],
        "data_categories": ["payroll"],
        "consent_mode": "VIEW",
        "fetch_type": "PERIODIC",
        "frequency": {"unit": "MONTH", "value": 3},
        "data_filter": {"from": "2026-01-01", "to": "2026-12-01"},
        "consent_start": iso(now - timedelta(minutes=1)),
        "consent_expiry": iso(now + timedelta(days=90)),
        "notice_ref": "notice_2026_12_payroll",
        "notice_hash": "sha256:" + "a" * 64,
        "given_by": "principal",
        "created_at": iso(now),
    }
    body.update(overrides)
    return body


def _request(token: str | None, **overrides):
    body = {
        "request_id": "req_demo_001",
        "consent_id": "ca_demo_001",
        "principal_ref": PRINCIPAL,
        "data_category": "payroll",
        "purpose_id": "pp_payroll_analytics",
        "from_date": "2026-07-01",
        "to_date": "2026-12-01",
        "requested_by": PROCESSOR,
        "capability": token,
    }
    body.update(overrides)
    return body


def main() -> None:
    cm_key = KeyPair.generate("cm-sample-2026")
    service = Service.build(issuer_key=cm_key)
    service.records.seed(PRINCIPAL)
    client = TestClient(create_app(service))

    def show(title: str) -> None:
        print(f"\n== {title}")

    artefact = _artefact(cm_key)
    signature = sign_detached(artefact, cm_key.private_key, cm_key.kid, cm_key.alg)
    show("1. Consent manager issues a signed artefact")
    print(client.post("/consents", json={"artefact": artefact, "signature": signature}).json())

    show("2. The fiduciary mints a capability for the analytics processor")
    broad = client.post(
        "/capabilities",
        json={
            "consent_id": "ca_demo_001",
            "subject": PROCESSOR,
            "actions": ["read"],
            "data_categories": ["payroll"],
            "from_date": "2026-07-01",
            "to_date": "2026-12-01",
        },
    ).json()
    print("capability:", broad["capability_id"], "expires:", broad["expires_at"])

    show("3. The processor narrows it for its own reporting bot")
    narrow = client.post(
        "/capabilities/attenuate",
        json={
            "token": broad["token"],
            "subject": PROCESSOR,
            "actions": ["read"],
            "data_categories": ["payroll"],
            "from_date": "2026-09-01",
            "to_date": "2026-12-01",
        },
    ).json()
    print("child:", narrow["capability_id"])

    show("4. It cannot widen it back")
    widened = client.post(
        "/capabilities/attenuate",
        json={
            "token": narrow["token"],
            "subject": PROCESSOR,
            "actions": ["read"],
            "data_categories": ["payroll"],
            "from_date": "2026-01-01",
            "to_date": "2026-12-01",
        },
    )
    print(widened.status_code, widened.json()["detail"])

    show("5. In-scope request with the narrowed capability")
    allowed = client.post(
        "/access", json=_request(narrow["token"], from_date="2026-09-01", to_date="2026-12-01")
    )
    print(allowed.status_code, allowed.json()["reason_code"], "rows:", len(allowed.json()["data"]))
    print(client.get(f"/receipts/{allowed.json()['receipt']['receipt_id']}/text").text)

    show("6. Same capability presented by a different caller")
    other = client.post(
        "/access",
        json=_request(
            narrow["token"],
            request_id="req_demo_002",
            requested_by="processor:someone-else",
            from_date="2026-09-01",
            to_date="2026-12-01",
        ),
    )
    print(other.status_code, other.json()["reason_code"], "-", other.json()["message"])

    show("7. A purpose the consent does not cover")
    marketing = client.post(
        "/access",
        json=_request(narrow["token"], request_id="req_demo_003", purpose_id="pp_marketing"),
    )
    print(marketing.status_code, marketing.json()["reason_code"])

    show("8. The parent purpose is not covered either (inheritance runs downwards only)")
    parent = client.post(
        "/access",
        json=_request(narrow["token"], request_id="req_demo_004", purpose_id="pp_payroll_processing"),
    )
    print(parent.status_code, parent.json()["reason_code"], "-", parent.json()["details"]["purpose_path"])

    show("9. A second source reports the purpose withdrawn")
    state = client.post(
        "/purpose-states",
        json={
            "principal_ref": PRINCIPAL,
            "purpose_id": "pp_payroll_analytics",
            "source": "cm:second-cm",
            "status": "withdrawn",
            "sequence": 2,
        },
    ).json()
    print(state)
    after = client.post(
        "/access",
        json=_request(narrow["token"], request_id="req_demo_005", from_date="2026-09-01", to_date="2026-12-01"),
    )
    print(after.status_code, after.json()["reason_code"], "-", after.json()["message"])

    show("10. The principal withdraws the whole consent; the processor must acknowledge")
    service.store.add_processor("proc_analytics", None, iso(now_utc()))
    revoked = client.post("/consents/ca_demo_001/revoke", json={"reason": "no longer needed"}).json()
    print(revoked["status"], revoked["revocation_ref"])
    print("propagation:", [(row["processor_id"], row["state"]) for row in revoked["propagation"]])
    print("ack:", client.post(f"/propagation/{revoked['propagation'][0]['id']}/ack").json())

    show("11. Audit chain")
    verdict = client.get("/audit/verify").json()
    print("chain verifies:", verdict["ok"], "events:", len(client.get("/audit").json()["events"]))


if __name__ == "__main__":
    main()
