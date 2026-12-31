"""Case-input validation (audit F-09 / rows 36-37).

A case's ``intent`` and ``input`` arrive straight from the caller. Without
bounds, a huge or pathologically nested payload could exhaust memory or raise an
uncaught error deep in the pipeline (a 500, and a denial-of-service lever). These
checks fail fast with a clear message so the gateway can answer with a 4xx.
"""

from __future__ import annotations

import json
from typing import Any


class InputTooLargeError(ValueError):
    """Raised when case input violates a configured limit."""


class InvalidInputError(ValueError):
    """Raised when case input is well-sized but malformed: type confusion
    (a bool-looking string, a boolean amount) or colliding evidence keys."""


def _depth_and_count(value: Any, max_depth: int, _depth: int = 1) -> tuple[int, int]:
    """Return (max nesting depth seen, number of container items) and fail fast
    if depth is exceeded, so a deeply nested payload can't blow the stack."""
    if _depth > max_depth:
        raise InputTooLargeError(
            f"input nesting too deep (limit {max_depth})"
        )
    if isinstance(value, dict):
        count = len(value)
        deepest = _depth
        for v in value.values():
            d, c = _depth_and_count(v, max_depth, _depth + 1)
            deepest = max(deepest, d)
            count += c
        return deepest, count
    if isinstance(value, list):
        count = len(value)
        deepest = _depth
        for v in value:
            d, c = _depth_and_count(v, max_depth, _depth + 1)
            deepest = max(deepest, d)
            count += c
        return deepest, count
    return _depth, 0


def validate_case_input(
    intent: str,
    input_data: Any,
    *,
    max_intent_length: int,
    max_input_bytes: int,
    max_input_depth: int,
    max_input_items: int,
) -> None:
    """Validate a case request against size/complexity limits. Raises
    ``InputTooLargeError`` (a ``ValueError``) on the first violation."""
    if not isinstance(intent, str) or not intent.strip():
        raise InputTooLargeError("intent is required")
    if len(intent) > max_intent_length:
        raise InputTooLargeError(f"intent too long (limit {max_intent_length})")
    if not isinstance(input_data, dict):
        raise InputTooLargeError("input must be a JSON object")

    # Depth FIRST: this fails fast at the depth limit, so a pathologically deep
    # payload is rejected before json.dumps (which would recurse fully and raise
    # RecursionError) ever runs. Then the total item count.
    _, item_count = _depth_and_count(input_data, max_input_depth)
    if item_count > max_input_items:
        raise InputTooLargeError(f"input has too many items (limit {max_input_items})")

    # Byte size of the serialized input (reject before the pipeline copies it).
    try:
        encoded = json.dumps(input_data, default=str).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise InputTooLargeError(f"input is not serializable: {exc}") from exc
    if len(encoded) > max_input_bytes:
        raise InputTooLargeError(f"input too large (limit {max_input_bytes} bytes)")

    # Fail closed on malformed-but-small input (rule v1 §4), so the main gateway
    # refuses the same type-confusion and key-collision attacks the runtime
    # gateway DENYs, instead of letting them through to the Governor as evidence.
    from marshalix.remediation.payload_scan import key_collisions, strict_type_findings

    collisions = key_collisions(input_data)
    if collisions:
        raise InvalidInputError(f"colliding evidence key: {collisions[0]}")
    type_findings = strict_type_findings(input_data)
    if type_findings:
        reason, path = type_findings[0]
        raise InvalidInputError(f"{reason} at {path or '<root>'}")
