import pytest

from consent_pep.jws import JWSVerificationError, sign_detached, verify_detached
from consent_pep.keys import KeyPair

BODY = {"request_id": "r1", "status": "completed", "n": 42}


@pytest.mark.parametrize("alg", ["EdDSA", "ES256"])
def test_roundtrip(alg):
    key = KeyPair.generate(f"k-{alg}", alg)
    signature = sign_detached(BODY, key.private_key, key.kid, alg)
    assert signature.count(".") == 2
    assert verify_detached(BODY, signature, key.public_key) == key.kid


def test_tampered_body_fails():
    key = KeyPair.generate("k1")
    signature = sign_detached(BODY, key.private_key, key.kid)
    with pytest.raises(JWSVerificationError):
        verify_detached({**BODY, "n": 43}, signature, key.public_key)


def test_wrong_key_fails():
    signer = KeyPair.generate("k1")
    other = KeyPair.generate("k2")
    signature = sign_detached(BODY, signer.private_key, signer.kid)
    with pytest.raises(JWSVerificationError):
        verify_detached(BODY, signature, other.public_key)


def test_attached_payload_is_rejected():
    key = KeyPair.generate("k1")
    signature = sign_detached(BODY, key.private_key, key.kid)
    header, _, sig = signature.split(".")
    with pytest.raises(JWSVerificationError):
        verify_detached(BODY, f"{header}.{sig}.{sig}", key.public_key)


def test_key_order_does_not_matter():
    key = KeyPair.generate("k1")
    signature = sign_detached({"a": 1, "b": 2}, key.private_key, key.kid)
    assert verify_detached({"b": 2, "a": 1}, signature, key.public_key) == "k1"


def test_jwks_shape():
    key = KeyPair.generate("k1")
    jwk = key.public_jwk()
    assert jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519" and jwk["kid"] == "k1"
