"""Audit F-09 / rows 36-37: oversized or pathological case input is rejected
with a clean error, not a 500 or resource exhaustion."""

from __future__ import annotations

import pytest

from marshall_x.gateway.validation import (
    InputTooLargeError,
    validate_case_input,
)

LIMITS = {
    "max_intent_length": 200,
    "max_input_bytes": 64 * 1024,
    "max_input_depth": 12,
    "max_input_items": 1000,
}


def _validate(intent, input_data, **over):
    limits = {**LIMITS, **over}
    validate_case_input(intent, input_data, **limits)


def test_ok_input_passes():
    _validate("iam.revoke_token", {"user_id": "u1", "token_id": "t1"})


def test_empty_intent_rejected():
    with pytest.raises(InputTooLargeError):
        _validate("   ", {})


def test_long_intent_rejected():
    with pytest.raises(InputTooLargeError):
        _validate("x" * 201, {})


def test_non_dict_input_rejected():
    with pytest.raises(InputTooLargeError):
        _validate("i", ["not", "a", "dict"])


def test_too_many_bytes_rejected():
    big = {"k": "a" * 2000}
    with pytest.raises(InputTooLargeError):
        _validate("i", big, max_input_bytes=1000)


def test_too_deep_rejected():
    node: dict = {}
    cur = node
    for _ in range(20):
        cur["child"] = {}
        cur = cur["child"]
    with pytest.raises(InputTooLargeError):
        _validate("i", node, max_input_depth=5)


def test_too_many_items_rejected():
    with pytest.raises(InputTooLargeError):
        _validate("i", {"list": list(range(100))}, max_input_items=10)


def test_deep_payload_does_not_recurse_unbounded():
    # A 10k-deep dict must fail fast with our error, not a RecursionError.
    node: dict = {}
    cur = node
    for _ in range(10_000):
        cur["c"] = {}
        cur = cur["c"]
    with pytest.raises(InputTooLargeError):
        _validate("i", node)
