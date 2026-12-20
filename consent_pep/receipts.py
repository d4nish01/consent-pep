"""Access receipts: a signed record of what was read, and a readable version.

A receipt answers the question a data principal actually asks: who looked at
what, when, under which consent, and for which purpose. The signed form is
what another system checks; the text form is what a person reads.
"""

from __future__ import annotations

from typing import Any

from .canonical import digest
from .jws import sign_detached
from .keys import KeyPair
from .models import AccessRequest, ConsentArtefact, Receipt, iso, now_utc

MONTHS = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)


def build_receipt(
    request: AccessRequest,
    artefact: ConsentArtefact | None,
    *,
    status: str,
    reason_code: str,
    fields_returned: list[str] | None = None,
    response: Any | None = None,
    receipt_id: str,
    at: str | None = None,
) -> Receipt:
    return Receipt(
        receipt_id=receipt_id,
        request_id=request.request_id,
        consent_id=request.consent_id,
        fiduciary_id=artefact.fiduciary_id if artefact else "",
        principal_ref=request.principal_ref,
        purpose_id=request.purpose_id,
        data_categories=[request.data_category],
        from_date=request.from_date,
        to_date=request.to_date,
        fields_returned=fields_returned or [],
        response_hash=digest(response) if response is not None else None,
        at=at or iso(now_utc()),
        status=status,
        reason_code=reason_code,
    )


def sign_receipt(receipt: Receipt, key: KeyPair) -> Receipt:
    receipt.signature = sign_detached(receipt.signed_body(), key.private_key, key.kid, key.alg)
    return receipt


def _pretty_instant(value: str) -> str:
    from .models import parse_instant

    moment = parse_instant(value)
    return f"{moment.day} {MONTHS[moment.month - 1]} {moment.year} at {moment:%H:%M} UTC"


def render_text(receipt: Receipt) -> str:
    """Plain-language version of a receipt."""
    lines: list[str] = []
    if receipt.status == "granted":
        lines.append(f"On {_pretty_instant(receipt.at)}, {receipt.fiduciary_id} read your "
                     f"{', '.join(receipt.data_categories)} data.")
        lines.append(f"Purpose: {receipt.purpose_id}.")
        lines.append(f"Period read: {receipt.from_date} to {receipt.to_date}.")
        if receipt.fields_returned:
            lines.append(f"Fields returned: {', '.join(receipt.fields_returned)}.")
        lines.append(f"Allowed by consent {receipt.consent_id}.")
    else:
        lines.append(f"On {_pretty_instant(receipt.at)}, {receipt.fiduciary_id or 'this system'} "
                     f"asked for your {', '.join(receipt.data_categories)} data and was refused.")
        lines.append(f"Reason: {receipt.reason_code}.")
        if receipt.consent_id:
            lines.append(f"Consent: {receipt.consent_id}.")
    if receipt.response_hash:
        lines.append(f"Response fingerprint: {receipt.response_hash}.")
    lines.append(f"Receipt {receipt.receipt_id}. Signed by the fiduciary; the signature can be "
                 f"checked against its published key.")
    return "\n".join(lines)
