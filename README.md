# consent-pep

A consent enforcement point for India's Digital Personal Data Protection Act.

Consent in DPDP is a legal condition on processing, not a setting. A signed consent
artefact proves what a person agreed to; it does not stop a service from asking for
more. This repository is the piece in between: a small service in front of a data
fiduciary's API that checks every request against the consent that authorises it and
the capability the caller holds, refuses anything out of scope with a machine-readable
reason, and leaves a receipt the person can read and a hash-chained log an auditor can
check.

```
consent manager --signed artefact--> consent-pep --allow/deny--> fiduciary data
                                          |
                                          +--> call-scoped capability (narrows only)
                                          +--> signed receipt, readable by the principal
                                          +--> hash-chained audit event
                                          +--> withdrawal -> processors -> acknowledgement
```

## Why this exists now

- The DPDP Rules were notified in November 2025 and the consent manager registration
  framework came into effect on 13 November 2026. The Data Protection Board is not yet
  staffed, no consent manager is registered, and no technical interoperability standard
  has been published. Substantive fiduciary duties apply from 13 May 2027.
- The RBI Account Aggregator ecosystem has run signed consent artefacts in production
  for years, so the shape of an artefact is known even though the DPDP version is not.
- OpenDPDP (`github.com/dpdpfoundation`) is a public v0.1 draft that fills the gap with
  canonical JSON, detached JWS, an audit chain and a conformance list. This project
  implements the parts that touch enforcement and says where it departs from it.

Nothing here claims to be a registered consent manager, an Account Aggregator, or
compliant with anything. It is the enforcement layer, built to a draft.

## What it does

| Piece | Behaviour |
| --- | --- |
| Consent intake | `POST /consents` verifies the issuer's detached JWS and stores the artefact exactly as signed |
| Capabilities | `POST /capabilities` mints a token for one caller, one action set, one resource set, one expiry. `POST /capabilities/attenuate` narrows one for a downstream processor and refuses anything wider |
| Purposes | Consent is granted in a purpose tree. A consent for a broad purpose covers the narrower purposes beneath it; a consent for a narrow purpose never covers its parent |
| Conflict resolution | Every source reports per purpose with a sequence number. The restrictive state wins, and a disagreement is flagged `needs_reconciliation` instead of being averaged away |
| Enforcement | `POST /access` decides allow or deny on status, validity window, principal, purpose coverage, category, date range, one-time use, periodic quota, then the capability |
| Reasons | Every refusal carries a stable code (`PURPOSE_MISMATCH`, `CAPABILITY_OUT_OF_SCOPE`, `CONSENT_WITHDRAWN`, `FREQUENCY_EXCEEDED`, ...) and the values that caused it |
| Receipts | Each access produces a signed receipt; `GET /receipts/{id}/text` renders it in plain language |
| Withdrawal | `POST /consents/{id}/revoke` stops access immediately, numbers the withdrawal, and opens one propagation row per processor |
| Propagation | Pending rows are delivered with a signed `consent.withdrawn` event; `ACKED`, `FAILED` and retry counts are recorded |
| Audit | Append-only and hash-chained (`prev_event_hash`), payload hashes only, never raw data; `GET /audit/verify` checks the chain |
| Duplicates | Replaying a `request_id` returns the original receipt instead of processing again |

## Run it

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m consent_pep.demo
python -m pytest
```

The demo prints the whole story: a consent manager signs an artefact, the fiduciary
mints a capability for a processor, the processor narrows it for a downstream bot and
is refused when it tries to widen it back, an in-scope read succeeds with a readable
receipt, a different caller presenting the same capability is refused, a purpose outside
the consent is refused, the parent purpose is refused, a second consent manager reports
the purpose withdrawn and access stops, the principal revokes, the processor
acknowledges, and the audit chain verifies.

To run it as a service, register the consent manager's key as trusted:

```python
from consent_pep.app import Service, create_app
from consent_pep.keys import KeyPair

cm_key = KeyPair.from_pem("cm-test-key", "cm_private.pem", alg="EdDSA")
service = Service.build(db_path="consent.db", issuer_key=cm_key)
app = create_app(service)          # uvicorn mymodule:app
```

`GET /jwks` publishes the receipt-signing key and the capability-signing key, so a
principal or an auditor can verify receipts without asking the fiduciary for anything
else.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/consents` | accept `{artefact, signature}` |
| `GET` | `/consents/{id}` | artefact as signed, plus local status |
| `POST` | `/consents/{id}/revoke` | withdraw, then attempt propagation |
| `POST` | `/capabilities` | mint a call-scoped capability from a consent |
| `POST` | `/capabilities/attenuate` | narrow a capability; widening is refused |
| `POST` | `/purpose-states` | a source reports given, withdrawn, denied or expired for one purpose |
| `GET` | `/purposes` | the purpose tree and each purpose's path |
| `POST` | `/access` | the guarded read: allow or deny with a reason |
| `GET` | `/receipts/{id}` | signed receipt |
| `GET` | `/receipts/{id}/text` | the same receipt in plain language |
| `GET` | `/audit` | export the chain with a verification verdict |
| `GET` | `/audit/verify` | chain verdict only |
| `POST` | `/processors` | register a processor and its callback URL |
| `GET` | `/propagation` | propagation rows and their state |
| `POST` | `/propagation/{id}/ack` | record a processor's acknowledgement |
| `POST` | `/propagation/run` | retry pending deliveries |
| `GET` | `/jwks`, `/healthz` | keys and liveness |

## Design decisions worth knowing

**Deny by default.** An unknown purpose, an unknown caller, a missing capability, a
purpose the tree cannot place: all refused. Nothing is allowed because it was not
explicitly forbidden.

**The signed body never changes.** Status and revocation reference live in their own
columns, not inside the artefact. Editing the artefact to record a withdrawal would
break the issuer's signature and destroy the evidence that consent was ever given. A
withdrawal is a separate fact recorded in the audit chain and the revocation table; the
artefact stays exactly what the consent manager issued.

**Capabilities only narrow.** A capability names one audience, one action set, one
resource set and one expiry, and it is checked twice: once when it is derived from its
parent, and again at decision time. A capability that is wider than its parent is
refused at both points, so a bug in a caller cannot become extra access.

**Inheritance runs downwards.** A consent for `pp_employment_administration` covers
`pp_payroll_analytics`. A consent for `pp_payroll_analytics` does not cover
`pp_payroll_processing`, its parent. Broadening by walking up the tree is the commonest
way consent quietly turns into something the person never agreed to.

**Withdrawal wins, and disagreement is visible.** Each source reports a status with a
sequence number. A stale report is ignored. If any source says withdrawn, denied or
expired, access stops even when another source still says given, and the response carries
`needs_reconciliation: true`. The safe reading is the one that stops processing.

**Denied requests do not consume quota.** Only allowed reads count towards a periodic
consent's frequency, so a client that keeps asking for the wrong thing does not burn the
principal's allowance.

**Receipts are signed by the fiduciary.** The fiduciary did the reading, so the fiduciary
signs the record of it.

## What this hides, and what it does not

Current work on selective-disclosure credentials shows that sharing less is not the same
as being unlinkable: a credential presented twice can still be tied together through a
stable identifier such as a status-list index, even when the disclosed attributes differ.
That matters here because a consent layer is exactly where someone will claim privacy by
construction.

What this design does hide: the caller never receives the consent artefact or the
credential, only the data the consent allows; the principal appears only as a
pseudonymous `principal_ref`; receipts and audit events carry payload hashes rather than
the data itself; and a capability discloses only its own scope, not the rest of the
consent.

What it does not hide: the `consent_id` and `capability_id` are stable across calls, so
two requests from the same consent are linkable by the fiduciary and by anyone holding
the audit log; request timing is visible; and the fiduciary still learns which principal
and which purpose each read served, because it has to, in order to honour the consent.
This design does not claim unlinkability. It claims that nothing is read outside the
consent and that the reading is provable afterwards.

## What is standard, what is draft, what is a choice

| Thing | Status |
| --- | --- |
| Consent free, specific, informed, unconditional, unambiguous, purpose-limited (s.6) | Law |
| Notice before or with the consent request (s.5, Rule 3) | Law |
| Withdrawal as easy as giving consent; processing stops (s.6(4), s.6(6)) | Law |
| Consent manager registration and duties (s.6(9), Rule 4, First Schedule) | Law |
| Canonical JSON, detached JWS, audit chain, endpoint shapes, receipt fields | OpenDPDP v0.1 **draft** |
| `consentMode`, `fetchType`, `Frequency`, `DataLife`, `DataFilter` field names | ReBIT Account Aggregator API specification |
| Purpose identifiers, the tree, the demo payroll, the receipt wording | Choices made here |
| Anything about being certified, registered or compliant | Not claimed |

`docs/CONFORMANCE.md` maps the code to OpenDPDP, to the ReBIT schema, and to the research
this borrows from, including what is not implemented.

## Limits

- No consent manager is registered, so there is no authority to exchange artefacts with.
  The demo consent manager is local.
- No interoperability standard exists yet. If the Board publishes one that differs from
  OpenDPDP, this code will need to change.
- SQLite, single tenant, no mTLS, no rate limiting, no key rotation. Keys are generated in
  memory unless you load them; a real deployment needs a KMS or HSM.
- Retention rules (one year for security logs, seven years for consent manager records)
  are documented but not enforced.
- The purpose tree is a small example, not a registry.
- All data is synthetic. No real person, employer or consent record appears anywhere.

## References

- Moran, M. "Selective Disclosure Does Not Guarantee Unlinkability: A Formal Analysis of
  RFC 9901 and the W3C Bitstring Status List." SIN 2026. https://doi.org/10.1109/sin71704.2026.11796876
- Agnihotri, D. "Capability-Bound Authorization for AI Agent Tool Calls." IEEE Internet
  Computing, 2026. https://doi.org/10.1109/mic.2026.3753356
- Ma, L., Wang, C., Zhang, L., Gan, L. "Consent-Based Access Control Model for
  Privacy-Preservation and Its TLA+ Specification and Verification." Journal of Computer
  Research and Development 63(11), 2026. https://doi.org/10.7544/issn1000-1239.202550653
- Flamini, A., Lehmann, A., Sciarretta, G., Scuro, M., Smaniotto, N., Tomasi, A.,
  Ranise, S. "Comparing Privacy-Preserving Revocation for the EUDI Wallet." WPES 2026,
  full version IACR ePrint 2026/1824. https://eprint.iacr.org/2026/1824

## Licence

MIT. The OpenDPDP specification is CC BY 4.0; the ReBIT Account Aggregator specifications
belong to ReBIT.
