"""Per-agent control: owner, 4 enforcement modes, kill-switch, JIT grants, risk."""

from __future__ import annotations

import pytest

from marshall_x.governance.agent_control import AgentControl, AgentControlError, apply_mode
from marshall_x.vault.store import VaultStore
from tests.test_runtime_gateway import SAFE_PAY, _eval, gw  # noqa: F401

DENY_PAY = {"payment_ctx": {**SAFE_PAY["payment_ctx"], "iban_homoglyph": True}}


def test_apply_mode_table():
    assert apply_mode("block", "DENY", "R") == ("DENY", True, "")
    assert apply_mode("confirm", "DENY", "R") == ("DENY", True, "")
    assert apply_mode("confirm", "ALLOW", "R") == ("ESCALATE", True, "")
    v, e, g = apply_mode("guide", "DENY", "R1")
    assert v == "DENY" and e and "R1" in g
    # no mode ever loosens a verdict
    for m in ("observe", "guide", "confirm", "block"):
        for v in ("DENY", "ESCALATE", "STEER"):
            assert apply_mode(m, v, "R")[0] != "ALLOW"
    assert apply_mode("observe", "DENY", "R") == ("DENY", False, "")
    assert apply_mode("guide", "ALLOW", "R") == ("ALLOW", True, "")


def test_state_folds_from_vault_and_survives_restart(tmp_path):
    path = str(tmp_path / "v.db")
    t = {"now": 1000.0}
    ctl = AgentControl(VaultStore(path), clock=lambda: t["now"])
    ctl.set_owner("default", "bot", "alice@corp", "admin")
    ctl.set_mode("default", "bot", "confirm", "admin")
    ctl.set_jit_prefixes("default", "bot", ["payment"], "admin")
    g = ctl.grant("default", "bot", "payment.transfer", 600, "admin", "month-end run")
    again = AgentControl(VaultStore(path), clock=lambda: t["now"])
    st = again.state("default", "bot")
    assert (st.owner, st.mode, st.jit_prefixes) == ("alice@corp", "confirm", ["payment"])
    assert again.gate("default", "bot", "payment.transfer")[0] is None
    assert again.gate("default", "bot", "payment.refund")[0] == "JIT_GRANT_REQUIRED"
    t["now"] += 601
    assert again.gate("default", "bot", "payment.transfer")[0] == "JIT_GRANT_REQUIRED"
    t["now"] -= 601
    again.revoke_grant("default", "bot", g["grant_id"], "op")
    assert again.gate("default", "bot", "payment.transfer")[0] == "JIT_GRANT_REQUIRED"
    # other tenant sees nothing
    assert again.state("other", "bot").owner == ""


@pytest.mark.parametrize("intent,ttl,reason", [("*", 60, "x"), ("payment.transfer", 0, "x"),
                                                 ("payment.transfer", 90000, "x"), ("payment.transfer", 60, "")])
def test_bad_grants_refused(tmp_path, intent, ttl, reason):
    ctl = AgentControl(VaultStore(str(tmp_path / "v.db")))
    with pytest.raises(AgentControlError):
        ctl.grant("default", "bot", intent, ttl, "admin", reason)


def test_prefix_grant(tmp_path):
    ctl = AgentControl(VaultStore(str(tmp_path / "v.db")))
    ctl.set_jit_prefixes("default", "bot", ["payment"], "a")
    ctl.grant("default", "bot", "payment.*", 60, "a", "batch")
    assert ctl.gate("default", "bot", "payment.refund")[0] is None
    assert ctl.gate("default", "bot", "paymentx.refund")[0] is None  # not under the prefix -> no grant needed


def test_kill_switch_blocks_even_safe_calls(gw):  # noqa: F811
    assert _eval(gw, "payment.transfer", SAFE_PAY)["verdict"] == "ALLOW"
    assert gw.post("/api/agents/bot-1/kill", json={"reason": "leaking data"}).status_code == 200
    d = _eval(gw, "payment.transfer", SAFE_PAY)
    assert d["verdict"] == "DENY" and d["matched_rule"] == "AGENT_KILLED" and not d["capability_token"]
    assert _eval(gw, "payment.transfer", SAFE_PAY | {})["verdict"] == "DENY"
    gw.post("/api/agents/bot-1/revive")
    # a new payment: the same one again would now be a possible duplicate
    again = {"payment_ctx": {**SAFE_PAY["payment_ctx"], "memo": "after revive"}}
    assert _eval(gw, "payment.transfer", again)["verdict"] == "ALLOW"


def test_modes_end_to_end(gw):  # noqa: F811
    assert _eval(gw, "payment.transfer", DENY_PAY)["verdict"] == "DENY"
    gw.post("/api/agents/bot-1/mode", json={"mode": "confirm"})
    d = _eval(gw, "payment.transfer", SAFE_PAY)
    assert d["verdict"] == "ESCALATE" and d["policy_verdict"] == "ALLOW" and d["agent_mode"] == "confirm"
    assert not d["capability_token"]
    assert _eval(gw, "payment.transfer", DENY_PAY)["verdict"] == "DENY"
    gw.post("/api/agents/bot-1/mode", json={"mode": "guide"})
    d = _eval(gw, "payment.transfer", DENY_PAY)
    assert d["verdict"] == "DENY" and d["guidance"] and not d["capability_token"]
    gw.post("/api/agents/bot-1/mode", json={"mode": "observe"})
    d = _eval(gw, "payment.transfer", SAFE_PAY)
    assert d["verdict"] == "ALLOW" and d["enforced"] is False and d["capability_token"] is None
    # hard guards are not softened by a mode
    gw.post("/api/agents/bot-1/mode", json={"mode": "confirm"})
    d = _eval(gw, "payment.transfer", {"payment_ctx": {"amount": 1, "note": "AKIAIOSFODNN7EXAMPLE"}})
    assert d["verdict"] == "DENY"
    assert gw.post("/api/agents/bot-1/mode", json={"mode": "yolo"}).status_code == 422


def test_jit_end_to_end(gw):  # noqa: F811
    gw.post("/api/agents/bot-1/jit-prefixes", json={"prefixes": ["payment"]})
    assert _eval(gw, "payment.transfer", SAFE_PAY)["matched_rule"] == "JIT_GRANT_REQUIRED"
    r = gw.post("/api/agents/bot-1/grants", json={"intent": "payment.transfer", "ttl_seconds": 300,
                                                  "reason": "invoice run"})
    assert r.status_code == 200
    assert _eval(gw, "payment.transfer", SAFE_PAY)["verdict"] == "ALLOW"
    gid = r.json()["grant_id"]
    gw.delete(f"/api/agents/bot-1/grants/{gid}")
    assert _eval(gw, "payment.transfer", SAFE_PAY)["matched_rule"] == "JIT_GRANT_REQUIRED"


def test_risk_and_owner(gw):  # noqa: F811
    for _ in range(3):
        _eval(gw, "payment.transfer", DENY_PAY)
    _eval(gw, "payment.transfer", SAFE_PAY)
    r = gw.get("/api/agents/bot-1").json()
    names = {f["name"] for f in r["factors"]}
    assert r["decisions"] == 4 and "deny_rate" in names and "no_owner" in names and r["score"] >= 30
    gw.post("/api/agents/bot-1/owner", json={"owner": "payments-team"})
    r2 = gw.get("/api/agents/bot-1").json()
    assert r2["owner"] == "payments-team" and r2["score"] == r["score"] - 10
    lst = gw.get("/api/agents").json()["agents"]
    assert lst[0]["agent_id"] == "bot-1"


def test_approver_needed_for_revive_and_mode(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from tests.test_runtime_gateway import _reset
    from marshall_x.gateway import runtime_app as rt_mod
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "op-key-" + "a" * 32)
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", "ap-key-" + "b" * 32)
    _reset()
    with TestClient(rt_mod.app) as c:
        op = {"X-API-Key": "op-key-" + "a" * 32}
        ap = {"X-API-Key": "ap-key-" + "b" * 32}
        assert c.post("/api/agents/bot/kill", json={}, headers=op).status_code == 200
        assert c.post("/api/agents/bot/revive", headers=op).status_code == 403
        assert c.post("/api/agents/bot/mode", json={"mode": "observe"}, headers=op).status_code == 403
        assert c.post("/api/agents/bot/revive", headers=ap).status_code == 200
    _reset()


def test_console_reaches_risk_and_cost(tmp_path, monkeypatch):
    """The console's Risk view reads /api/agents and /api/cost-value through the main app."""
    from tests.test_policy_editor import H_VIEW, client as _client  # noqa: F401
    from fastapi.testclient import TestClient

    from marshall_x.gateway.app import app
    from tests.test_policy_editor import _reset
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "viewer-key,approver-key")
    _reset()
    with TestClient(app) as c:
        assert c.get("/api/agents", headers=H_VIEW).status_code == 200
        assert c.get("/api/cost-value", headers=H_VIEW).json()["totals"]["calls"] == 0
        assert c.get("/api/agents").status_code == 401
    _reset()
