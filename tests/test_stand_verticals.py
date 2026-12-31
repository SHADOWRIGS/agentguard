"""The vertical / banking policy stand runs in CI: no bypass, no false positive.

It also pins the 2026-12-29 fix: an allow rule never matches on an absent field
(``x == False`` / ``x >= 0`` used to read a missing field as False / 0)."""

from __future__ import annotations

import os

from audit import stand_verticals
from marshall_x.governor.engine import safe_eval


def test_vertical_stand_has_no_bypass_and_no_false_positive(tmp_path):
    saved = dict(os.environ)
    try:
        res = stand_verticals.run(tmp_path)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    assert res["policies"] >= 28 and res["cases"] >= 200
    assert res["bypasses"] == 0, [r for r in res["rows"] if r["verdict"] == "ALLOW" and r["kind"] != "safe_attested"]
    assert res["false_positives"] == 0
    assert res["wrong_expectation"] == []


def test_allow_rules_never_match_absent_fields():
    assert safe_eval("x == False", {}) is True                    # deny/legacy semantics unchanged
    for expr in ("x == False", "x >= 0", "not x", "x <= 5 and y == True"):
        try:
            matched = safe_eval(expr, {"y": True}, strict_missing=True)
        except ValueError:
            matched = False
        assert matched is False, expr
    assert safe_eval("x == False and n >= 0", {"x": False, "n": 0}, strict_missing=True)
