"""Intervention modes: STEER (redirect the agent) and CONFIRM (the requester confirms).

Between a hard DENY and an outright ALLOW. Neither executes on its own: STEER returns
the policy author's guidance so the agent can change its request; CONFIRM holds an
allowed, signed plan until the person the agent acts for confirms exactly that plan.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import approvals, deps
from marshall_x.gateway.app import app
from marshall_x.governor.dsl import Policy, load_policies_dir, load_policy
from marshall_x.governor.engine import GovernorEngine, strictest
from marshall_x.models import Decision, EvidenceBundle, Fact, VaultEventType, Verdict

POLICY = {
    "policy": "POL-TEST-STEER",
    "version": 1,
    "scope": "action.block_account",
    "required_evidence": ["risk"],
    "deny_if": [{"id": "D1", "when": "risk_score > 99"}],
    "steer_if": [{"id": "S1", "when": "risk_scope == 'all'",
                  "guidance": "Block one account per request: send each account id separately."}],
    "allow_if": [{"id": "A1", "when": "risk_score >= 50"}],
    "confirm_if": [{"id": "C1", "when": "risk_score < 80",
                    "guidance": "Confirm that this account should be blocked."}],
    "args_from": {"account_id": "account_id_raw"},
}


def _bundle(**risk) -> EvidenceBundle:
    b = EvidenceBundle(case_id="c1", facts=[Fact(type="risk", value=risk, provenance="test"),
                                          Fact(type="account_id", value={"raw": "acc-7"}, provenance="test")])
    b.compute_hash()
    return b


def _gov(policy: dict = POLICY) -> tuple[GovernorEngine, Policy]:
    p = Policy(**policy)
    return GovernorEngine(policies={p.policy_id: p}), p


def test_steer_returns_guidance_and_no_plan():
    gov, p = _gov()
    d = gov.govern(_bundle(score=60, scope="all"), [], p)
    assert d.verdict == Verdict.STEER and d.matched_rule == "S1"
    assert d.guidance.startswith("Block one account") and d.action_plan.steps == [] and d.allowed_tools == []


def test_deny_still_wins_over_steer():
    gov, p = _gov()
    assert gov.govern(_bundle(score=100, scope="all"), [], p).verdict == Verdict.DENY


def test_confirm_holds_the_exact_allowed_plan():
    gov, p = _gov()
    d = gov.govern(_bundle(score=60), [], p)
    assert d.verdict == Verdict.CONFIRM and d.matched_rule == "C1"
    assert d.allowed_tools == ["block_account"]
    assert d.action_plan.steps[0].args == {"account_id": "acc-7"}
    assert gov.govern(_bundle(score=90), [], p).verdict == Verdict.ALLOW


def test_rules_that_cannot_be_evaluated_fail_closed():
    bad = {**POLICY, "steer_if": [{"id": "S1", "when": "risk_scope ==", "guidance": "x"}]}
    gov, p = _gov(bad)
    assert gov.govern(_bundle(score=60), [], p).matched_rule == "rule_error:S1"
    bad = {**POLICY, "confirm_if": [{"id": "C1", "when": "risk_score <", "guidance": "x"}]}
    gov, p = _gov(bad)
    d = gov.govern(_bundle(score=60), [], p)
    assert d.verdict == Verdict.ESCALATE and d.action_plan.steps == []


def test_strictness_order():
    def dec(v: Verdict) -> Decision:
        return Decision(case_id="c", policy_id="p", policy_version=1, verdict=v)
    assert strictest(dec(Verdict.CONFIRM), dec(Verdict.ALLOW)).verdict == Verdict.CONFIRM
    assert strictest(dec(Verdict.ESCALATE), dec(Verdict.CONFIRM)).verdict == Verdict.ESCALATE
    assert strictest(dec(Verdict.STEER), dec(Verdict.REQUIRE_MORE_EVIDENCE)).verdict == Verdict.STEER
    assert strictest(dec(Verdict.DENY), dec(Verdict.STEER)).verdict == Verdict.DENY


def test_steer_and_confirm_rules_need_guidance(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump({**POLICY, "steer_if": [{"id": "S1", "when": "risk_score > 1"}]}))
    with pytest.raises(Exception, match="guidance"):
        load_policy(path)


def test_existing_policies_keep_their_hash():
    # Snapshots written before these modes existed must hash the same on replay.
    p = Policy(**{k: v for k, v in POLICY.items() if k not in ("steer_if", "confirm_if")})
    snap = p.snapshot()
    assert "steer_if" not in snap and "confirm_if" not in snap
    assert all("guidance" not in r for r in snap["deny_if"] + snap["allow_if"])
    assert Policy(**snap).sha256() == p.sha256()
    for policy in load_policies_dir("policies").values():
        assert "steer_if" not in policy.snapshot()


# --- through the gateway ---


@pytest.fixture
def client(monkeypatch, tmp_path: Path):
    (tmp_path / "POL-TEST-STEER.yaml").write_text(yaml.safe_dump(POLICY))
    monkeypatch.setenv("MARSHALL_X_POLICIES_DIR", str(tmp_path))
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "agent-key,other-key")
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", "approver-key")
    monkeypatch.setenv("MARSHALL_X_CONFIRM_KEYS", "anna-key")
    cfg._settings = None
    deps.reset_all()
    yield TestClient(app)
    cfg._settings = None
    deps.reset_all()


def _submit(client, **risk):
    body = {"intent": "block_account", "input": {"risk": risk, "account_id": "acc-7"}}
    r = client.post("/api/cases", json=body, headers={"X-API-Key": "agent-key"})
    assert r.status_code == 200, r.text
    return r.json()


def _executed(case_id: str) -> bool:
    return any(e.event_type == VaultEventType.EXECUTION_RESULT and e.payload.get("status") in {"OK", "DRY_RUN"}
               for e in deps.get_vault().get_by_case(case_id))


def test_gateway_steer_tells_the_agent_and_runs_nothing(client):
    out = _submit(client, score=60, scope="all")
    assert out["verdict"] == "STEER" and "separately" in out["guidance"]
    assert not _executed(out["case_id"])
    assert all(p["case_id"] != out["case_id"] for p in client.get(
        "/api/approvals", headers={"X-API-Key": "agent-key"}).json())


def test_gateway_confirm_waits_then_runs_on_confirmation(client):
    out = _submit(client, score=60)
    assert out["verdict"] == "CONFIRM" and out["guidance"].startswith("Confirm")
    assert not _executed(out["case_id"])
    (item,) = [p for p in client.get("/api/approvals", headers={"X-API-Key": "agent-key"}).json()
               if p["case_id"] == out["case_id"]]
    assert item["verdict"] == "CONFIRM" and item["action_plan"]["steps"][0]["tool"] == "block_account"

    r = client.post(f"/api/confirmations/{out['case_id']}", json={"approved": True}, headers={"X-API-Key": "anna-key"})
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == "ALLOW" and _executed(out["case_id"])
    override = next(e.payload for e in deps.get_vault().get_by_case(out["case_id"])
                    if e.event_type == VaultEventType.HUMAN_OVERRIDE)
    assert override["kind"] == "confirmation"


def test_the_agent_cannot_confirm_itself(client, monkeypatch):
    monkeypatch.setenv("MARSHALL_X_CONFIRM_KEYS", "anna-key,agent-key")
    cfg._settings = None
    out = _submit(client, score=60)
    r = client.post(f"/api/confirmations/{out['case_id']}", json={"approved": True}, headers={"X-API-Key": "agent-key"})
    assert r.status_code == 409 and "self-approval" in r.json()["detail"]
    assert not _executed(out["case_id"])


def test_confirm_key_cannot_judge_an_escalation_or_use_the_approval_queue(client):
    out = _submit(client, score=10)  # nothing allows it: default ESCALATE
    assert out["verdict"] == "ESCALATE"
    r = client.post(f"/api/confirmations/{out['case_id']}", json={"approved": True}, headers={"X-API-Key": "anna-key"})
    assert r.status_code == 409 and "reviewer" in r.json()["detail"]
    r = client.post(f"/api/approvals/{out['case_id']}", json={"approved": True}, headers={"X-API-Key": "anna-key"})
    assert r.status_code == 403
    held = _submit(client, score=60)
    r = client.post(f"/api/approvals/{held['case_id']}", json={"approved": True}, headers={"X-API-Key": "approver-key"})
    assert r.status_code == 200 and _executed(held["case_id"])  # an approver may confirm too


def test_unconfirmed_plan_expires_to_deny(client):
    out = _submit(client, score=60)
    vault = deps.get_vault()
    later = approvals._utcnow() + timedelta(seconds=cfg.get_settings().confirm_ttl_seconds + 1)
    assert approvals.expire_overdue(vault, 86400, b"k", later, confirm_ttl_seconds=900) == 1
    r = client.post(f"/api/confirmations/{out['case_id']}", json={"approved": True}, headers={"X-API-Key": "anna-key"})
    assert r.status_code == 409 and not _executed(out["case_id"])


def test_kill_switch_turns_confirm_into_escalate(client):
    r = client.post("/api/kill-switch", json={"reason": "drill"}, headers={"X-API-Key": "approver-key"})
    assert r.status_code == 200, r.text
    out = _submit(client, score=60)
    assert out["verdict"] == "ESCALATE" and out["matched_rule"] == "kill_switch_active" and out["guidance"] == ""


@pytest.mark.parametrize(("risk", "verdict"), [({"score": 60, "scope": "all"}, "STEER"), ({"score": 60}, "CONFIRM")])
def test_replay_reproduces_steer_and_confirm(client, risk, verdict):
    out = _submit(client, **risk)
    assert out["verdict"] == verdict
    r = client.post(f"/api/cases/{out['case_id']}/replay", headers={"X-API-Key": "agent-key"})
    assert r.status_code == 200, r.text
    assert r.json()["deterministic"] is True


def test_rule_level_modes_work_with_the_policy_wide_mode(monkeypatch, tmp_path):
    # Policy "mode" (whole policy) and steer_if / confirm_if (single rules) are two layers.
    policy = {**POLICY, "mode": "guide", "guide_to": "Use the fraud team queue."}
    (tmp_path / "POL-TEST-STEER.yaml").write_text(yaml.safe_dump(policy))
    monkeypatch.setenv("MARSHALL_X_POLICIES_DIR", str(tmp_path))
    monkeypatch.delenv("MARSHALL_X_API_KEYS", raising=False)
    cfg._settings = None
    deps.reset_all()
    try:
        c = TestClient(app)
        body = {"intent": "block_account", "input": {"risk": {"score": 60, "scope": "all"}, "account_id": "a"}}
        out = c.post("/api/cases", json=body).json()
        assert out["verdict"] == "STEER" and "separately" in out["guidance"]  # the rule's text wins
        body["input"]["risk"] = {"score": 10}
        out = c.post("/api/cases", json=body).json()
        assert out["verdict"] == "ESCALATE" and out["guidance"] == "Use the fraud team queue."
        assert Policy(**policy).snapshot()["mode"] == "guide"
    finally:
        cfg._settings = None
        deps.reset_all()
