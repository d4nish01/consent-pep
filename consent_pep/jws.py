"""Detached JWS signing and verification (OpenDPDP chapter 9.4).

The signature covers the canonical JSON of the body, not the bytes as they
happen to be transmitted, so re-serialising a message on the wire cannot break
it. The header is the canonical JSON of ``{"alg": ..., "kid": ...}``.

Supported algorithms are EdDSA (Ed25519) and ES256 (P-256, signature in the
64-byte r||s form JWS requires, not DER).
"""

from __future__ import annotations

import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .canonical import canonical_json

ALGORITHMS = ("EdDSA", "ES256")
P256_ORDER_BYTES = 32


class JWSVerificationError(ValueError):
    """The signature is missing, malformed or does not verify."""


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def protected_header(alg: str, kid: str) -> str:
    if alg not in ALGORITHMS:
        raise ValueError(f"unsupported algorithm {alg!r}")
    return b64u_encode(canonical_json({"alg": alg, "kid": kid}))


def _der_to_p1363(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(P256_ORDER_BYTES, "big") + s.to_bytes(P256_ORDER_BYTES, "big")


def _p1363_to_der(raw: bytes) -> bytes:
    if len(raw) != 2 * P256_ORDER_BYTES:
        raise JWSVerificationError("ES256 signature must be 64 bytes")
    r = int.from_bytes(raw[:P256_ORDER_BYTES], "big")
    s = int.from_bytes(raw[P256_ORDER_BYTES:], "big")
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    return encode_dss_signature(r, s)


def signing_input(body: Any, header: str) -> bytes:
    return f"{header}.{b64u_encode(canonical_json(body))}".encode("ascii")


def sign_detached(body: Any, private_key: Any, kid: str, alg: str = "EdDSA") -> str:
    """Return a detached JWS (``header..signature``) over ``body``."""
    header = protected_header(alg, kid)
    message = signing_input(body, header)
    if alg == "EdDSA":
        signature = private_key.sign(message)
    elif alg == "ES256":
        signature = _der_to_p1363(private_key.sign(message, ec.ECDSA(hashes.SHA256())))
    else:  # pragma: no cover - guarded by protected_header
        raise ValueError(f"unsupported algorithm {alg!r}")
    return f"{header}..{b64u_encode(signature)}"


def verify_detached(body: Any, signature: str, public_key: Any) -> str:
    """Verify a detached JWS over ``body`` and return its ``kid``."""
    parts = signature.split(".")
    if len(parts) != 3:
        raise JWSVerificationError("signature is not a compact JWS")
    header_b64, payload_b64, signature_b64 = parts
    if payload_b64:
        raise JWSVerificationError("signature must be detached (empty payload segment)")
    try:
        header = __import__("json").loads(b64u_decode(header_b64))
    except Exception as exc:  # noqa: BLE001 - any decode failure is the same verdict
        raise JWSVerificationError("malformed protected header") from exc
    alg = header.get("alg")
    kid = header.get("kid")
    if alg not in ALGORITHMS:
        raise JWSVerificationError(f"unsupported algorithm {alg!r}")
    if not isinstance(kid, str) or not kid:
        raise JWSVerificationError("protected header is missing kid")
    message = signing_input(body, header_b64)
    raw = b64u_decode(signature_b64)
    try:
        if alg == "EdDSA":
            public_key.verify(raw, message)
        else:
            public_key.verify(_p1363_to_der(raw), message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise JWSVerificationError("signature does not verify") from exc
    return kid
