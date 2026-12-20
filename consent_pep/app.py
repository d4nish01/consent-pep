"""HTTP surface: consent intake, capabilities, the guarded read, receipts, audit."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from . import __version__
from .audit import AuditLog
from .capabilities import CapabilityError, CapabilityService
from .enforcement import EnforcementPoint
from .fiduciary import FIELDS, PayrollRecords
from .keys import KeyPair, KeyRegistry
from .models import AccessRequest, iso, now_utc
from .purposes import DEFAULT_TREE, PurposeTree
from .receipts import build_receipt, render_text, sign_receipt
from .revocation import RevocationError, RevocationService
from .store import Store


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


@dataclass
class Service:
    store: Store
    keys: KeyRegistry
    audit: AuditLog
    signer: KeyPair
    capability_key: KeyPair
    capabilities: CapabilityService
    enforcement: EnforcementPoint
    revocations: RevocationService
    records: PayrollRecords
    purposes: PurposeTree

    @classmethod
    def build(
        cls,
        db_path: str = ":memory:",
        issuer_key: KeyPair | None = None,
        fiduciary_key: KeyPair | None = None,
        capability_key: KeyPair | None = None,
    ) -> "Service":
        store = Store(db_path)
        keys = KeyRegistry()
        if issuer_key is not None:
            keys.add(issuer_key)
        signer = fiduciary_key or KeyPair.generate("fid-payroll-demo")
        cap_key = capability_key or KeyPair.generate("consent-pep-capability")
        keys.add(cap_key)
        audit = AuditLog(store)
        purposes = PurposeTree()
        capabilities = CapabilityService(store=store, key=cap_key, keys=keys)
        enforcement = EnforcementPoint(
            store=store,
            keys=keys,
            audit=audit,
            capabilities=capabilities,
            purposes=purposes,
        )
        revocations = RevocationService(store=store, audit=audit, signer=signer)
        return cls(
            store=store,
            keys=keys,
            audit=audit,
            signer=signer,
            capability_key=cap_key,
            capabilities=capabilities,
            enforcement=enforcement,
            revocations=revocations,
            records=PayrollRecords(),
            purposes=purposes,
        )


def create_app(service: Service) -> FastAPI:
    app = FastAPI(
        title="consent-pep",
        version=__version__,
        description="A DPDP consent enforcement point in front of a fiduciary's data.",
    )
    app.state.service = service

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/jwks")
    def jwks() -> dict[str, Any]:
        return {"keys": [service.signer.public_jwk(), service.capability_key.public_jwk()]}

    @app.get("/purposes")
    def purposes() -> dict[str, Any]:
        return {
            "purposes": dict(DEFAULT_TREE),
            "paths": {purpose: service.purposes.path(purpose) for purpose in DEFAULT_TREE},
        }

    @app.post("/consents", status_code=201)
    def create_consent(payload: dict[str, Any]) -> dict[str, Any]:
        artefact = payload.get("artefact")
        signature = payload.get("signature")
        if not isinstance(artefact, dict) or not isinstance(signature, str):
            raise HTTPException(status_code=400, detail="body needs 'artefact' and 'signature'")
        try:
            accepted = service.enforcement.accept_consent(artefact, signature)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"artefact_id": accepted.artefact_id, "status": accepted.status, "version": accepted.version}

    @app.get("/consents/{consent_id}")
    def get_consent(consent_id: str) -> dict[str, Any]:
        stored = service.store.get_consent(consent_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="CONSENT_NOT_FOUND")
        return {"artefact": stored.artefact.to_dict(), "signature": stored.signature}

    @app.post("/consents/{consent_id}/revoke")
    def revoke(consent_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = payload or {}
        try:
            result = service.revocations.revoke(
                consent_id,
                actor=str(body.get("actor", "data-principal")),
                reason=str(body.get("reason", "withdrawn by the data principal")),
            )
        except RevocationError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        service.revocations.propagate(consent_id)
        result["propagation"] = [dict(row) for row in service.store.list_propagation(consent_id)]
        return result

    @app.post("/purpose-states")
    def purpose_state(payload: dict[str, Any]) -> dict[str, Any]:
        required = ("principal_ref", "purpose_id", "source", "status", "sequence")
        missing = [key for key in required if payload.get(key) in (None, "")]
        if missing:
            raise HTTPException(status_code=400, detail=f"missing {', '.join(missing)}")
        try:
            return service.enforcement.report_purpose_state(
                str(payload["principal_ref"]),
                str(payload["purpose_id"]),
                str(payload["source"]),
                str(payload["status"]),
                int(payload["sequence"]),
                payload.get("at"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/capabilities", status_code=201)
    def issue_capability(payload: dict[str, Any]) -> dict[str, Any]:
        stored = service.store.get_consent(str(payload.get("consent_id", "")))
        if stored is None:
            raise HTTPException(status_code=404, detail="CONSENT_NOT_FOUND")
        try:
            capability, token = service.capabilities.issue(
                stored.artefact,
                subject=str(payload.get("subject", "")),
                actions=[str(item) for item in payload.get("actions", ["read"])],
                data_categories=[str(item) for item in payload.get("data_categories", [])],
                from_date=str(payload.get("from_date", "")),
                to_date=str(payload.get("to_date", "")),
                expires_at=payload.get("expires_at"),
            )
        except CapabilityError as exc:
            raise HTTPException(status_code=400, detail=exc.reason) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"capability_id": capability.capability_id, "token": token, "expires_at": capability.expires_at}

    @app.post("/capabilities/attenuate", status_code=201)
    def attenuate(payload: dict[str, Any]) -> dict[str, Any]:
        token = payload.get("token")
        if not isinstance(token, str):
            raise HTTPException(status_code=400, detail="body needs 'token'")
        try:
            capability, child = service.capabilities.attenuate(
                token,
                subject=str(payload.get("subject", "")),
                actions=[str(item) for item in payload.get("actions", ["read"])],
                data_categories=[str(item) for item in payload.get("data_categories", [])],
                from_date=str(payload.get("from_date", "")),
                to_date=str(payload.get("to_date", "")),
                expires_at=payload.get("expires_at"),
            )
        except CapabilityError as exc:
            raise HTTPException(status_code=400, detail=exc.reason) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"capability_id": capability.capability_id, "token": child, "expires_at": capability.expires_at}

    @app.post("/access")
    def access(payload: dict[str, Any]) -> Response:
        try:
            request = AccessRequest.from_dict(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        duplicate = service.store.receipt_for_request(request.request_id)
        if duplicate is not None:
            receipt, signature = duplicate
            return JSONResponse(
                status_code=200 if receipt.status == "granted" else 403,
                content={
                    "duplicate": True,
                    "allowed": receipt.status == "granted",
                    "reason_code": receipt.reason_code,
                    "receipt": receipt.to_dict(),
                    "signature": signature,
                },
            )

        decision = service.enforcement.authorise(request)
        service.enforcement.record(request, decision)
        stored = service.store.get_consent(request.consent_id)
        artefact = stored.artefact if stored else None

        if not decision.allowed:
            receipt = sign_receipt(
                build_receipt(
                    request,
                    artefact,
                    status="denied",
                    reason_code=decision.reason_code,
                    receipt_id=_new_id("rcp"),
                ),
                service.signer,
            )
            service.store.save_receipt(receipt)
            return JSONResponse(
                status_code=403,
                content={
                    "allowed": False,
                    "reason_code": decision.reason_code,
                    "message": decision.message,
                    "details": decision.details,
                    "receipt": receipt.to_dict(),
                    "signature": receipt.signature,
                },
            )

        data = service.records.fetch(request.principal_ref, request.from_date, request.to_date)
        receipt = sign_receipt(
            build_receipt(
                request,
                artefact,
                status="granted",
                reason_code=decision.reason_code,
                fields_returned=list(FIELDS) if data else [],
                response=data,
                receipt_id=_new_id("rcp"),
            ),
            service.signer,
        )
        service.store.save_receipt(receipt)
        return JSONResponse(
            status_code=200,
            content={
                "allowed": True,
                "reason_code": decision.reason_code,
                "data": data,
                "receipt": receipt.to_dict(),
                "signature": receipt.signature,
            },
        )

    @app.get("/receipts/{receipt_id}")
    def get_receipt(receipt_id: str) -> dict[str, Any]:
        stored = service.store.get_receipt(receipt_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="RECEIPT_NOT_FOUND")
        receipt, signature = stored
        return {"receipt": receipt.to_dict(), "signature": signature}

    @app.get("/receipts/{receipt_id}/text", response_class=PlainTextResponse)
    def get_receipt_text(receipt_id: str) -> str:
        stored = service.store.get_receipt(receipt_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="RECEIPT_NOT_FOUND")
        return render_text(stored[0])

    @app.get("/audit")
    def audit_export() -> dict[str, Any]:
        ok, broken_at = service.audit.verify()
        return {"ok": ok, "broken_at": broken_at, "events": service.audit.export()}

    @app.get("/audit/verify")
    def audit_verify() -> dict[str, Any]:
        ok, broken_at = service.audit.verify()
        return {"ok": ok, "broken_at": broken_at}

    @app.post("/processors", status_code=201)
    def add_processor(payload: dict[str, Any]) -> dict[str, Any]:
        processor_id = payload.get("processor_id")
        if not processor_id:
            raise HTTPException(status_code=400, detail="processor_id is required")
        service.store.add_processor(str(processor_id), payload.get("endpoint"), iso(now_utc()))
        service.audit.append(
            actor="consent-pep",
            action="processor.registered",
            subject_ref=str(processor_id),
            details={"endpoint": payload.get("endpoint")},
        )
        return {"processor_id": str(processor_id), "endpoint": payload.get("endpoint")}

    @app.get("/propagation")
    def list_propagation() -> dict[str, Any]:
        return {"propagation": [dict(row) for row in service.store.list_propagation()]}

    @app.post("/propagation/{propagation_id}/ack")
    def acknowledge(propagation_id: int) -> dict[str, Any]:
        try:
            return service.revocations.acknowledge(propagation_id)
        except RevocationError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/propagation/run")
    def run_propagation() -> dict[str, Any]:
        return {"results": service.revocations.propagate()}

    return app
