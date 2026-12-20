import pytest

from consent_pep.canonical import CanonicalisationError, canonical_json, digest


def test_keys_are_sorted_and_whitespace_removed():
    assert canonical_json({"b": 1, "a": [True, None]}) == b'{"a":[true,null],"b":1}'


def test_non_ascii_is_written_directly():
    assert canonical_json({"n": "ä"}) == '{"n":"ä"}'.encode("utf-8")


def test_floats_are_refused():
    with pytest.raises(CanonicalisationError):
        canonical_json({"amount": 1.5})


def test_non_string_keys_are_refused():
    with pytest.raises(CanonicalisationError):
        canonical_json({1: "x"})


def test_unsupported_type_is_refused():
    with pytest.raises(CanonicalisationError):
        canonical_json({"when": object()})


def test_digest_is_prefixed_sha256():
    value = digest({"a": 1})
    assert value.startswith("sha256:")
    assert len(value) == len("sha256:") + 64


def test_digest_is_order_independent():
    assert digest({"a": 1, "b": 2}) == digest({"b": 2, "a": 1})
