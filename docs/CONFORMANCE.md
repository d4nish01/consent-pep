# Conformance and mapping

Three reference points: the OpenDPDP v0.1 draft (`github.com/dpdpfoundation/opendpdp-spec`),
the ReBIT Account Aggregator API specification (`api.rebit.org.in`), and the research the
decision rules borrow from. None of them is a DPDP standard. This document says exactly
where the code follows each and where it does not.

## Research the rules come from

| Rule in this code | Where it comes from |
| --- | --- |
| Deny by default; unknown purpose refused | Ma et al., consent-based access control with TLA+ verification (JCRD 2026) |
| Consent for a broad purpose covers narrower ones, never the reverse | Same, asymmetric consent inheritance over a purpose hierarchy |
| Restrictive state wins; disagreement flagged for reconciliation | Same, conflict resolution; also OpenDPDP 4.5 |
| Call-scoped capability with audience, action set, resources, expiry, narrowing only | Agnihotri, capability-bound authorization (IEEE Internet Computing 2026) |
| Withdrawal must propagate and be provable | Flamini et al., comparing privacy-preserving revocation (WPES 2026) |
| No unlinkability claim | Moran, selective disclosure does not guarantee unlinkability (SIN 2026) |

## OpenDPDP chapter 9 (security, signing, audit)

| Requirement | Here | Notes |
| --- | --- | --- |
| Canonical JSON, sorted keys, no floats, UTF-8 direct | Yes | `consent_pep/canonical.py`; floats are refused with an error |
| Detached JWS over the canonical body | Yes | `consent_pep/jws.py`; header is canonical JSON of `{alg, kid}` |
| EdDSA (Ed25519) and ES256 | Yes | ES256 uses the 64-byte r\|\|s form, not DER |
| `kid` selects the key; JWKS published | Yes | `GET /jwks` publishes the receipt key and the capability key |
| Audit event hash and `prev_event_hash` chain | Yes | `consent_pep/audit.py`; `GET /audit/verify` |
| Events hold payload hashes, never payloads | Yes | tested in `tests/test_audit.py` |
| No raw identifiers in logs | Partly | principal references are pseudonymous by contract; the code does not check the caller |
| mTLS or OAuth2 between parties | No | the propagation callback is a plain signed POST |
| Retention: one year for logs, seven years for consent manager records | Documented, not enforced | no deletion job exists |

## OpenDPDP chapter 10 (conformance tests)

| Id | Test | Status |
| --- | --- | --- |
| T04 | Unsigned or wrongly signed request rejected | Implemented as `SIGNATURE_INVALID`, checked on intake and again at decision time |
| T05 | Request after expiry returns `expired` | Implemented as `CONSENT_EXPIRED`, plus `CAPABILITY_EXPIRED` |
| T06 | Duplicate `request_id` returns the original | Implemented: the stored receipt is returned with `duplicate: true` |
| T09 | Withdrawal stops processing | Implemented locally; propagation rows carry `PENDING`/`ACKED`/`FAILED` and retry counts |
| T13 | Two sources disagree; withdrawal wins; reconciliation flagged | Partly: per-source states with sequence numbers, restrictive state wins, `needs_reconciliation` returned. No cross-issuer artefact ledger and no resolution workflow |
| T14 | Audit export hash chain verifies | Implemented |
| T01–T03, T07, T08, T10–T12 | Manual channel, discovery, rights requests, retention holds | Out of scope |

## ReBIT Account Aggregator mapping

| ReBIT consent artefact field | Here | Note |
| --- | --- | --- |
| `consentStart`, `consentExpiry` | `consent_start`, `consent_expiry` | ISO 8601 with timezone, required |
| `consentMode` | `consent_mode` | `VIEW`, `STORE`, `QUERY`, `STREAM` |
| `fetchType` | `fetch_type` | `ONETIME`, `PERIODIC` |
| `consentTypes` | not modelled | profile, summary and transactions are financial-data concepts |
| `fiTypes` | `data_categories` | generalised from financial instrument types to any data category |
| `Purpose` (code and text from a registry) | `purposes` (list of ids in a tree) | the tree is a small example, not a registry |
| `DataLife` | `data_life` | stored and validated, not yet enforced at read time |
| `Frequency` | `frequency` | `{unit, value}`, value = fetches per unit |
| `DataFilter` | `data_filter` | `{from, to}`; the request range must sit inside it |
| `signedConsent` (detached JWS over the artefact) | `signature` | same idea, canonicalised per OpenDPDP rather than ReBIT's serialisation |
| `consentId` / `id` | `artefact_id` | |
| — | `notice_ref`, `notice_hash` | DPDP s.5 notice reference; ReBIT has no equivalent |
| — | `principal_ref` | pseudonymous handle; ReBIT carries a customer address, which this project deliberately does not store |
| — | capabilities | no ReBIT equivalent; the AA's data flow is authorised by the artefact alone |

## Deliberate departures

1. **Status is not part of the signed artefact.** ReBIT keeps status in the artefact
   lifecycle at the AA. Here a withdrawal must not invalidate the issuer's signature on
   what was originally agreed, so status is local state backed by the audit chain.
2. **The fiduciary signs the receipt.** ReBIT receipts come from the AA. The party that
   performed the read is the party that must prove it.
3. **A second authorisation object.** The AA authorises a data flow with the artefact
   alone. Here a capability narrows that to one caller and one call, because the artefact
   is held by the fiduciary and would otherwise authorise every internal consumer equally.
4. **Purpose is a list of ids, not a registry lookup.** A real deployment needs the
   registry; shipping a fake one would be worse than shipping none.
