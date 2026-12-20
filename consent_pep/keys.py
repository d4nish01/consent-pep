"""Signing keys and the JWKS a relying party publishes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .jws import b64u_encode


@dataclass(frozen=True)
class KeyPair:
    kid: str
    alg: str
    private_key: Any
    public_key: Any

    @classmethod
    def generate(cls, kid: str, alg: str = "EdDSA") -> "KeyPair":
        if alg == "EdDSA":
            private_key = ed25519.Ed25519PrivateKey.generate()
        elif alg == "ES256":
            private_key = ec.generate_private_key(ec.SECP256R1())
        else:
            raise ValueError(f"unsupported algorithm {alg!r}")
        return cls(kid=kid, alg=alg, private_key=private_key, public_key=private_key.public_key())

    @classmethod
    def from_pem(cls, kid: str, path: str, alg: str = "EdDSA") -> "KeyPair":
        """Load a private key from a PEM file (PKCS#8)."""
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        with open(path, "rb") as handle:
            private_key = load_pem_private_key(handle.read(), password=None)
        return cls(kid=kid, alg=alg, private_key=private_key, public_key=private_key.public_key())

    def public_jwk(self) -> dict[str, str]:
        if self.alg == "EdDSA":
            raw = self.public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            return {"kty": "OKP", "crv": "Ed25519", "x": b64u_encode(raw), "kid": self.kid}
        numbers = self.public_key.public_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": b64u_encode(numbers.x.to_bytes(32, "big")),
            "y": b64u_encode(numbers.y.to_bytes(32, "big")),
            "kid": self.kid,
        }


class KeyRegistry:
    """Public keys of issuers this party trusts, addressed by ``kid``."""

    def __init__(self) -> None:
        self._keys: dict[str, KeyPair] = {}

    def add(self, key: KeyPair) -> None:
        self._keys[key.kid] = key

    def get(self, kid: str) -> KeyPair:
        try:
            return self._keys[kid]
        except KeyError as exc:
            raise KeyError(f"unknown key id {kid!r}") from exc

    def __contains__(self, kid: str) -> bool:
        return kid in self._keys

    def jwks(self) -> dict[str, list[dict[str, str]]]:
        return {"keys": [key.public_jwk() for key in self._keys.values()]}
