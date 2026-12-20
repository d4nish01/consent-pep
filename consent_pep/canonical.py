"""Canonical JSON and hash helpers.

Follows the OpenDPDP canonicalisation rules (spec chapter 9.3): object keys
sorted by code point, no insignificant whitespace, UTF-8 with non-ASCII
characters written directly, and no floating point numbers anywhere.

For ASCII keys and integer-only numbers this is identical to RFC 8785 (JCS),
which matters because a signature has to survive a round trip through another
implementation.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


class CanonicalisationError(ValueError):
    """Raised when a value cannot be canonicalised under the spec rules."""


def _check(value: Any, path: str = "$") -> None:
    if isinstance(value, float):
        raise CanonicalisationError(f"floating point numbers are not allowed at {path}")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalisationError(f"object keys must be strings at {path}")
            _check(item, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]")
        return
    if value is None or isinstance(value, (str, int, bool)):
        return
    raise CanonicalisationError(f"unsupported type {type(value).__name__} at {path}")


def canonical_json(value: Any) -> bytes:
    """Serialise ``value`` to canonical JSON bytes."""
    _check(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    """``sha256:<hex>`` over the canonical form of ``value``."""
    return "sha256:" + sha256_hex(canonical_json(value))
