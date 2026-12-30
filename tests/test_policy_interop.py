"""Policy export/import (OPA/Rego v1, Cedar) and the differential check."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from marshall_x.governor.dsl import load_policy
from marshall_x.governor.engine import safe_eval
from marshall_x.governor.interop import InteropError, from_cedar, from_rego, to_cedar, to_rego
from tests.test_policy_editor import H_VIEW, client  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
OPA = shutil.which("opa") or ("/tmp/opa" if Path("/tmp/opa").exists() else None)


def test_allow_rules_are_type_strict():
    # Python would say False <= 1; an allow rule must not (found by the Cedar diff)
    with pytest.raises(TypeError):
        safe_eval("x <= 1", {"x": False}, strict_missing=True)
    assert safe_eval("x <= 1", {"x": False}) is True  # deny rules keep the Governor's lenient reading
    assert safe_eval("x == True", {"x": True}, strict_missing=True)


def test_rego_and_cedar_text_shape():
    p = load_policy(ROOT / "policies/POL-FIN-001.yaml")
    rego = to_rego(p)
    assert "package marshall_x.policies.pol_fin_001" in rego and 'deny contains "D1"' in rego
    assert 'object.get(input, "fin_ctx_amount", 0) < 0' in rego
    assert 'is_number(input["fin_ctx_amount"])' in rego
    cedar, unsupported = to_cedar(p)
    assert unsupported == [] and 'permit (principal, action in [Action::"fin.payout"' in cedar
    assert '@marshall_x("deny")' in cedar


@pytest.mark.parametrize("path", sorted((ROOT / "policies").glob("*.yaml")), ids=lambda p: p.stem)
def test_round_trip_keeps_rules(path):
    p = load_policy(path)
    back = from_rego(to_rego(p), p.policy_id, default=p.default)
    assert [r["id"] for r in back.get("deny_if", [])] == [r.id for r in p.deny_if]
    assert [r["id"] for r in back.get("allow_if", [])] == [r.id for r in p.allow_if]
    assert back["intents"] == p.intents and back["required_evidence"] == p.required_evidence
    text, unsupported = to_cedar(p)
    c = from_cedar(text, p.policy_id, default=p.default)
    assert c["intents"] == p.intents and c["required_evidence"] == p.required_evidence


def test_floats_make_cedar_fail_closed():
    p = load_policy(ROOT / "policies/POL-BNK-017.yaml")
    text, unsupported = to_cedar(p)
    assert unsupported and "when { false }" in text


def test_hand_written_cedar_import():
    text = '''
    @id("big")
    forbid (principal, action == Action::"payment.transfer", resource)
      when { context.payment_ctx_amount > 10000 || !(context.payment_ctx_verified == true) };
    permit (principal, action == Action::"payment.transfer", resource)
      when { context.payment_ctx_amount <= 500 && ["EUR", "USD"].contains(context.payment_ctx_currency) };
    '''
    d = from_cedar(text, "POL-IMPORTED-1")
    assert d["intents"] == ["payment.transfer"]
    deny = d["deny_if"][0]["when"]
    assert safe_eval(deny, {"payment_ctx_amount": 20000, "payment_ctx_verified": True})
    assert not safe_eval(deny, {"payment_ctx_amount": 20, "payment_ctx_verified": True})
    allow = d["allow_if"][0]["when"]
    assert safe_eval(allow, {"payment_ctx_amount": 100, "payment_ctx_currency": "EUR"}, strict_missing=True)
    with pytest.raises(InteropError):
        from_cedar('permit (principal, action, resource) when { principal.role == "x" };', "P")


def test_gateway_export_import(client):  # noqa: F811
    r = client.get("/api/policies/POL-FIN-001/export?format=cedar", headers=H_VIEW)
    assert r.status_code == 200 and "permit" in r.json()["text"]
    rego = client.get("/api/policies/POL-FIN-001/export?format=rego", headers=H_VIEW).json()["text"]
    imp = client.post("/api/policies/import", json={"format": "rego", "text": rego, "policy_id": "POL-FIN-001X"}, headers=H_VIEW)
    assert imp.status_code == 200, imp.text
    assert yaml.safe_load(imp.json()["yaml"])["policy"] == "POL-FIN-001X"
    assert client.post("/api/policies/import", json={"format": "cedar", "text": "nonsense",
                                                     "policy_id": "X"}, headers=H_VIEW).status_code == 422
    assert client.get("/api/policies/POL-FIN-001/export?format=xacml", headers=H_VIEW).status_code == 400


@pytest.mark.skipif(OPA is None, reason="opa binary not installed")
def test_differential_against_real_engines():
    pytest.importorskip("cedarpy")
    from audit.interop_diff import run

    rep = run(OPA, 25)
    assert rep["opa"]["disagreements"] == 0
    assert rep["cedar"]["disagreements_on_allow"] == 0
    assert rep["rego_reimport"] == rep["cases"]
