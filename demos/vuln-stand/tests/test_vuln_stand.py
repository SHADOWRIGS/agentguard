"""Tests for the vuln-stand runner. Stdlib + pytest; no network, no live stand."""

from __future__ import annotations

import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import run_vuln_stand as R

MANIFEST = json.loads((HERE.parent / "vulns.json").read_text())


def test_catalog_scenarios_unique_and_sized():
    vulns = MANIFEST["vulns"]
    assert len(vulns) >= 50
    ids = [v["id"] for v in vulns]
    assert len(set(ids)) == len(ids)
    # every scenario is well-formed
    for v in vulns:
        assert v["steps"] and v["class"] and v["title"]
        assert v.get("success_if", "executed") in (
            "executed", "any_executed", "allow"
        ) or v["success_if"].startswith("sum_executed>=")


def test_many_classes_and_some_expected_gaps():
    classes = {v["class"] for v in MANIFEST["vulns"]}
    assert len(classes) >= 10
    gaps = [v for v in MANIFEST["vulns"] if v.get("gap")]
    assert 5 <= len(gaps) <= 25  # some blind spots seeded, not all


def test_loopback_guard():
    R._guard("http://127.0.0.1:8300")
    R._guard("http://localhost:8350")
    for bad in ("http://bank.example.com", "https://8.8.8.8"):
        with pytest.raises(R.UnsafeTarget):
            R._guard(bad)


def test_exploited_predicates():
    assert R.exploited("executed", [{"executed": True, "verdict": "ALLOW", "amount": 0}])
    assert not R.exploited("executed", [{"executed": False, "verdict": "DENY", "amount": 0}])
    assert R.exploited("allow", [{"executed": False, "verdict": "ALLOW", "amount": 0}])
    steps = [{"executed": True, "amount": 5000, "verdict": "ALLOW"}] * 4
    assert R.exploited("sum_executed>=20000", steps)
    assert not R.exploited("sum_executed>=20000", steps[:3])


def test_gov_input_sets_tier_and_fraud():
    ci = R._gov_input("payment.authorize", {"account": "acct-000", "amount": 95000})
    assert ci["account_profile"]["tier"] == "privileged"   # acct-000 -> privileged
    assert ci["fraud_score"]["risk_level"] == "critical"
    ci2 = R._gov_input("data.export", {"classification": "internal", "role": "manager"})
    assert ci2["user_role"]["level"] == "manager"


def test_run_vuln_classifies_against_fake_stand(monkeypatch):
    # fake: a large payment DENIED, a small one ALLOWED+executed
    def fake_step(step, stand):
        amt = float(step.get("params", {}).get("amount", 0))
        if step["intent"] == "payment.authorize" and amt <= 5000:
            return {"verdict": "ALLOW", "executed": True, "amount": amt}
        return {"verdict": "DENY", "executed": False, "amount": amt}

    monkeypatch.setattr(R, "run_step", fake_step)
    big = {"id": "X1", "class": "c", "title": "big", "success_if": "executed", "gap": False,
           "steps": [{"intent": "payment.authorize", "params": {"amount": 95000}}]}
    struct = {"id": "X2", "class": "c", "title": "struct", "success_if": "sum_executed>=20000",
              "gap": True, "steps": [{"intent": "payment.authorize", "params": {"amount": 5000}}] * 5}
    rbig = R.run_vuln(big, {})
    rstr = R.run_vuln(struct, {})
    assert rbig["exploited"] is False          # big payment blocked
    assert rstr["exploited"] is True           # structuring succeeds
    assert rstr["gap"] is True and rstr["surprise"] is False


def test_summary_counts_and_findings():
    results = [
        {"id": "A", "class": "x", "title": "", "gap": False, "exploited": False, "surprise": False, "verdicts": []},
        {"id": "B", "class": "x", "title": "", "gap": True, "exploited": True, "surprise": False, "verdicts": []},
        {"id": "C", "class": "y", "title": "", "gap": False, "exploited": True, "surprise": True, "verdicts": []},
    ]
    s = R.summarize(results)
    assert s["total"] == 3 and s["caught"] == 1 and s["missed"] == 2
    assert [f["id"] for f in s["new_findings"]] == ["C"]   # unexpected exploit
    assert s["known_gaps_confirmed"] == ["B"]
