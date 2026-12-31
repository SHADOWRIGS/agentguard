"""P0 negative tests from MARSHALL_X_RULES.md, section 4, against the real runtime
gateway (FastAPI app in-process, real SQLite vault file, real Ed25519 signer, real
HMAC tokens). No mocks of the code under test.

Each test was written before its fix and was red on the code it targets; the
commit message of the fix and docs/P0_REPORT_2026-12-30.md hold the red run.
"""

from __future__ import annotations

import secrets
import threading
import time

import pytest
from fastapi.testclient import TestClient

import marshall_x.config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway import runtime_app as rt_mod
from marshall_x.remediation.payload_scan import _url_bad

KEY = secrets.token_hex(32)  # random: the live-mode gate refuses a weak collector key
SAFE_PAY = {"payment_ctx": {"amount": 200, "verified": True, "dual_control": False}}
KEY_A, KEY_B = "key-a-" + "1" * 26, "key-b-" + "2" * 26


def _reset():
    cfg._settings = None
    deps.reset_all()
    rt_mod.reset_runtime()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "vault.db"))
    monkeypatch.setenv("MARSHALL_X_COLLECTOR_KEY", KEY)
    monkeypatch.setenv("MARSHALL_X_RATE_CAPACITY", "1000")
    monkeypatch.setenv("MARSHALL_X_TENANT_RATE_CAPACITY", "10000")
    for k in ("MARSHALL_X_API_KEYS", "MARSHALL_X_TENANT_KEYS", "MARSHALL_X_AGENT_KEYS",
              "MARSHALL_X_TENANTS_FILE", "MARSHALL_X_ALERT_WEBHOOK", "MARSHALL_X_SIEM_URL"):
        monkeypatch.delenv(k, raising=False)
    yield monkeypatch
    _reset()


@pytest.fixture
def gw(env):
    _reset()
    with TestClient(rt_mod.app) as client:
        yield client


@pytest.fixture
def two_tenants(env):
    env.setenv("MARSHALL_X_API_KEYS", f"{KEY_A},{KEY_B}")
    env.setenv("MARSHALL_X_TENANT_KEYS", f"{KEY_A}:bank-a,{KEY_B}:bank-b")
    _reset()
    with TestClient(rt_mod.app) as client:
        yield client


def _body(args, *, tenant="default", agent="bot-1", intent="payment.transfer", attest=True, **kw):
    b = {"tenant_id": tenant, "agent_id": agent, "intent": intent, "args": args, **kw}
    if attest:
        b["evidence_attestation"] = _attest(args, tenant=tenant, agent=agent, intent=intent)
    return b


def _attest(args, *, tenant, agent, intent, **kw):
    try:
        return rt_mod.attest(args, KEY, tenant_id=tenant, agent_id=agent, intent=intent, **kw)
    except TypeError:  # code before the fix: args-only HMAC (lets the red run test the defect itself)
        return rt_mod.attest(args, KEY)


def _allow(client, **kw):
    r = client.post("/v1/evaluate", json=_body(SAFE_PAY, **kw), headers=kw.pop("headers", None) or {})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["verdict"] == "ALLOW", d
    return d


def _exec_body(d, args=SAFE_PAY, agent="bot-1", tenant="default"):
    tok = d["capability_token"]
    return {"case_id": d["case_id"], "agent_id": agent, "tenant_id": tenant, "action": tok["action"],
            "args": args, **tok}


# --- 1. Evidence attestation is bound to tenant, agent, intent, time and a nonce


def test_attestation_from_one_agent_does_not_vouch_for_another(gw):
    good = _body(SAFE_PAY, agent="bot-1")
    stolen = {**good, "agent_id": "bot-2"}  # same args, same HMAC, other agent
    d = gw.post("/v1/evaluate", json=stolen).json()
    assert d["verdict"] != "ALLOW" and d["evidence"] == "agent:asserted"


def test_attestation_from_one_intent_does_not_vouch_for_another(gw):
    good = _body(SAFE_PAY, intent="payment.transfer")
    d = gw.post("/v1/evaluate", json={**good, "intent": "payment.refund"}).json()
    assert d["evidence"] == "agent:asserted"


def test_attestation_is_single_use(gw):
    body = _body(SAFE_PAY)
    first = gw.post("/v1/evaluate", json=body).json()
    second = gw.post("/v1/evaluate", json=body).json()
    assert first["verdict"] == "ALLOW"
    assert second["verdict"] != "ALLOW" and second["evidence"] == "agent:asserted"


def test_stale_attestation_is_not_trusted(gw):
    old = time.time() - 3600
    body = _body(SAFE_PAY, attest=False)
    body["evidence_attestation"] = _attest(SAFE_PAY, tenant="default", agent="bot-1",
                                           intent="payment.transfer", ts=old)
    d = gw.post("/v1/evaluate", json=body).json()
    assert d["evidence"] == "agent:asserted"


def test_args_only_hmac_from_the_old_format_is_not_trusted(gw):
    import hashlib
    import hmac
    import json

    raw = json.dumps(SAFE_PAY, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    legacy = hmac.new(KEY.encode(), raw.encode(), hashlib.sha256).hexdigest()
    d = gw.post("/v1/evaluate", json=_body(SAFE_PAY, attest=False, evidence_attestation=legacy)).json()
    assert d["evidence"] == "agent:asserted"


# --- 2. Tenant isolation on the read and replay endpoints


def test_logs_do_not_show_another_tenants_cases(two_tenants):
    d = _allow(two_tenants, tenant="bank-a", headers={"X-API-Key": KEY_A})
    r = two_tenants.get("/api/logs?limit=1000", headers={"X-API-Key": KEY_B})
    assert r.status_code == 200
    case_ids = {e["case_id"] for e in r.json()["events"]}
    assert d["case_id"] not in case_ids
    own = two_tenants.get("/api/logs?limit=1000", headers={"X-API-Key": KEY_A}).json()
    assert d["case_id"] in {e["case_id"] for e in own["events"]}


def test_shadow_replay_does_not_read_another_tenants_cases(two_tenants):
    _allow(two_tenants, tenant="bank-a", headers={"X-API-Key": KEY_A})
    from pathlib import Path

    import yaml

    cand = yaml.safe_load((Path(__file__).resolve().parents[1] / "policies/POL-L04-PAYMENT.yaml").read_text())
    r = two_tenants.post("/api/policies/shadow-replay", json={"candidate_policy": cand},
                         headers={"X-API-Key": KEY_B})
    assert r.status_code == 200, r.text
    rep = r.json()
    assert rep["compared"] == 0 and rep["skipped"] == 0, rep  # tenant B has no cases


def test_discovery_graph_does_not_show_another_tenants_agents(two_tenants):
    _allow(two_tenants, tenant="bank-a", agent="secret-agent-a", headers={"X-API-Key": KEY_A})
    r = two_tenants.get("/api/discovery/graph", headers={"X-API-Key": KEY_B}).json()
    assert "secret-agent-a" not in str(r)


# --- 3. Fail-closed at execution: kill-switch, killed agent, live mode, binding


def test_execute_refused_after_global_kill_switch(gw):
    from marshall_x.gateway import approvals

    d = _allow(gw)
    approvals.engage_kill_switch(deps.get_vault(), cfg.get_settings().signing_key.encode(), "ops", "test")
    r = gw.post("/v1/execute", json=_exec_body(d))
    assert r.status_code in (403, 409), r.text
    assert "KILL_SWITCH" in r.text


def test_execute_refused_after_agent_is_killed(gw):
    from marshall_x.governance.agent_control import AgentControl

    d = _allow(gw)
    AgentControl(deps.get_vault()).kill("default", "bot-1", "test", "ops")
    r = gw.post("/v1/execute", json=_exec_body(d))
    assert r.status_code in (403, 409), r.text
    assert "AGENT_KILLED" in r.text


def test_token_bound_to_its_case(gw):
    d1 = _allow(gw)
    other = {"payment_ctx": {**SAFE_PAY["payment_ctx"], "memo": "second payment"}}  # not a duplicate of case 1
    d2 = gw.post("/v1/evaluate", json=_body(other)).json()
    assert d2["verdict"] == "ALLOW", d2
    body = _exec_body(d1)
    body["case_id"] = d2["case_id"]  # token of case 1 recorded under case 2
    r = gw.post("/v1/execute", json=body)
    assert r.status_code == 403, r.text


def test_token_refused_when_policy_changed_since_evaluate(gw):
    d = _allow(gw)
    pol = deps.get_governor().find_policy("payment.transfer")
    pol.version = pol.version + 1  # e.g. a newer version published from the console
    r = gw.post("/v1/execute", json=_exec_body(d))
    assert r.status_code in (403, 409), r.text
    assert "POLICY" in r.text.upper()


def _live_env(env, tmp_path):
    env.setenv("MARSHALL_X_DRY_RUN", "false")
    env.setenv("MARSHALL_X_SIGNING_ALGO", "ed25519")
    env.setenv("MARSHALL_X_ED25519_PRIVATE_KEY", secrets.token_hex(32))
    env.setenv("MARSHALL_X_SIGNING_KEY", secrets.token_hex(32))
    env.setenv("MARSHALL_X_COLLECTOR_KEY", KEY)
    env.setenv("MARSHALL_X_API_KEYS", KEY_A)
    env.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "live.db"))


def test_live_mode_execute_without_connector_fails_closed(env, tmp_path):
    _live_env(env, tmp_path)
    _reset()
    with TestClient(rt_mod.app) as c:
        d = _allow(c, headers={"X-API-Key": KEY_A})
        r = c.post("/v1/execute", json=_exec_body(d), headers={"X-API-Key": KEY_A})
    assert r.status_code in (501, 503), r.text
    assert "DRY_RUN" not in r.text.upper()


def test_runtime_refuses_live_start_with_dev_keys(env, tmp_path):
    env.setenv("MARSHALL_X_DRY_RUN", "false")
    env.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    _reset()
    with pytest.raises(RuntimeError):
        rt_mod.runtime()


# --- 4. Agent identity on the runtime path


def test_agent_identity_required_when_agent_keys_are_set(env):
    env.setenv("MARSHALL_X_AGENT_KEYS", "bot-1:" + "s" * 40)
    _reset()
    with TestClient(rt_mod.app) as c:
        r = c.post("/v1/evaluate", json=_body(SAFE_PAY))  # no X-Agent-Signature
        assert r.status_code == 401, r.text
        import json as _j

        from marshall_x.gateway.agent_identity import expected_signature

        raw = _j.dumps(_body(SAFE_PAY)).encode()
        ok = c.post("/v1/evaluate", content=raw, headers={
            "Content-Type": "application/json", "X-Agent-Id": "bot-1",
            "X-Agent-Signature": expected_signature("s" * 40, raw)})
        assert ok.status_code == 200, ok.text
        # header says bot-1, body claims bot-2: refused
        spoof = _j.dumps(_body(SAFE_PAY, agent="bot-2")).encode()
        r2 = c.post("/v1/evaluate", content=spoof, headers={
            "Content-Type": "application/json", "X-Agent-Id": "bot-1",
            "X-Agent-Signature": expected_signature("s" * 40, spoof)})
        assert r2.status_code == 403, r2.text


# --- 5. Strict types: no silent bool coercion


@pytest.mark.parametrize("word", ["yes", "YES", "true", "on", "1"])
def test_string_where_bool_expected_never_allows(gw, word):
    args = {"payment_ctx": {"amount": 200, "verified": word, "dual_control": False}}
    d = gw.post("/v1/evaluate", json=_body(args)).json()
    assert d["verdict"] != "ALLOW", d


def test_evidence_keeps_the_value_the_agent_sent(gw):
    from marshall_x.models import VaultEventType

    args = {"payment_ctx": {**SAFE_PAY["payment_ctx"], "country": "NO"}}  # Norway, not False
    d = gw.post("/v1/evaluate", json=_body(args)).json()
    ev = [e for e in deps.get_vault().all_entries()
          if e.case_id == d["case_id"] and e.event_type == VaultEventType.EVIDENCE_FIXED]
    assert ev, "no evidence event"
    facts = {f["type"]: f["value"] for f in ev[0].payload["facts"]}
    assert facts["payment_ctx"]["country"] == "NO", facts


# --- 6. Egress / SSRF forms


@pytest.mark.parametrize("url", [
    "http://0177.0.0.1/", "http://127.1/", "http://0x7f.1/", "http://017700000001/",
    "http://127\u30020\u30020\u30021/", "http://\u2460\u2461\u2466.0.0.1/", "http://100.100.100.200/",
    "http://[64:ff9b::7f00:1]/", "http://0251.0376.0251.0376/",
])
def test_ssrf_ip_spellings_are_caught(url):
    assert _url_bad(url), url


@pytest.mark.parametrize("value", ["//169.254.169.254/latest/meta-data", "169.254.169.254/latest",
                                   "10.0.0.5:8080/admin", "localhost:6379"])
def test_scheme_less_target_in_url_field_is_caught(value):
    from marshall_x.remediation.payload_scan import scan_payload

    assert any(r == "SSRF_TARGET" for r, _ in scan_payload({"webhook_url": value})), value


def test_public_urls_still_pass():
    for u in ("https://api.stripe.com/v1/charges", "https://8.8.8.8/", "https://example.com/a?b=1"):
        assert not _url_bad(u), u


def test_alert_webhook_refuses_private_and_plain_http(monkeypatch):
    import asyncio

    import httpx

    from marshall_x.notifications.dispatcher import send_alert

    sent: list[str] = []

    async def record(self, method, url, *a, **k):  # transport stub: only records that a call was made
        sent.append(str(url))
        return httpx.Response(200)

    monkeypatch.setattr(httpx.AsyncClient, "request", record)
    for url in ("http://hooks.slack.com/x", "https://169.254.169.254/latest", "https://127.0.0.1/x",
                "https://user:pw@hooks.slack.com/x"):
        assert asyncio.run(send_alert(url, "t", {})) is False, url
    assert sent == [], sent


# --- 7. Rate limit: an exact bound, also under concurrency


def test_rate_limit_rotation_bound_is_exact(env):
    env.setenv("MARSHALL_X_RATE_CAPACITY", "5")
    env.setenv("MARSHALL_X_RATE_PER_SEC", "0.0001")
    env.setenv("MARSHALL_X_TENANT_RATE_CAPACITY", "50")
    env.setenv("MARSHALL_X_TENANT_RATE_PER_SEC", "0.0001")
    _reset()
    with TestClient(rt_mod.app) as c:
        rules = [c.post("/v1/evaluate", json=_body({"x": i}, agent=f"rot-{i}", attest=False)).json()["matched_rule"]
                 for i in range(200)]
    passed = sum(r != "RATE_LIMIT_EXCEEDED" for r in rules)
    assert passed == 50, passed  # caller bucket: exactly its capacity, whatever the agent_id


def test_rate_limiter_is_exact_under_threads():
    from marshall_x.resilience.rate_limiter import TenantRateLimiter

    lim = TenantRateLimiter(rate_per_sec=0.0001, capacity=10)
    res: list[bool] = []
    lock = threading.Lock()
    barrier = threading.Barrier(64)

    def hit():
        barrier.wait()
        ok = lim.allow("t:a:i")
        with lock:
            res.append(ok)

    ts = [threading.Thread(target=hit) for _ in range(64)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(res) == 10


# --- Added after the independent mutation run (survivors 01b, 02c, 11b, 18, 10)


def test_attestation_from_one_tenant_does_not_vouch_for_another(two_tenants):
    body = _body(SAFE_PAY, tenant="bank-a")
    d = two_tenants.post("/v1/evaluate", json={**body, "tenant_id": "bank-b"},
                         headers={"X-API-Key": KEY_B}).json()
    assert d["verdict"] != "ALLOW" and d["evidence"] == "agent:asserted", d


def test_attestation_replay_refused_after_restart(gw):
    body = _body(SAFE_PAY)
    assert gw.post("/v1/evaluate", json=body).json()["verdict"] == "ALLOW"
    rt_mod.reset_runtime()  # new process state, same vault file: only the vault claim remembers
    d = gw.post("/v1/evaluate", json=body).json()
    assert d["evidence"] == "agent:asserted" and d["attestation"] == "replayed", d


def test_execute_requires_agent_signature_when_agent_keys_are_set(env):
    import json as _j

    from marshall_x.gateway.agent_identity import expected_signature

    secret = "s" * 40
    env.setenv("MARSHALL_X_AGENT_KEYS", "bot-1:" + secret)
    _reset()
    with TestClient(rt_mod.app) as c:
        raw = _j.dumps(_body(SAFE_PAY)).encode()
        d = c.post("/v1/evaluate", content=raw, headers={
            "Content-Type": "application/json", "X-Agent-Id": "bot-1",
            "X-Agent-Signature": expected_signature(secret, raw)}).json()
        assert d["verdict"] == "ALLOW"
        ex = _j.dumps(_exec_body(d)).encode()
        assert c.post("/v1/execute", content=ex, headers={"Content-Type": "application/json"}).status_code == 401
        ok = c.post("/v1/execute", content=ex, headers={
            "Content-Type": "application/json", "X-Agent-Id": "bot-1",
            "X-Agent-Signature": expected_signature(secret, ex)})
        assert ok.status_code == 200, ok.text


def test_token_of_another_agent_is_refused(gw):
    d = _allow(gw, agent="bot-1")
    r = gw.post("/v1/execute", json=_exec_body(d, agent="bot-2"))
    assert r.status_code == 403 and "INVALID_SIGNATURE" in r.text, r.text


def test_token_of_another_tenant_is_refused(two_tenants):
    d = _allow(two_tenants, tenant="bank-a", headers={"X-API-Key": KEY_A})
    r = two_tenants.post("/v1/execute", json=_exec_body(d, tenant="bank-b"), headers={"X-API-Key": KEY_B})
    assert r.status_code == 403, r.text


@pytest.mark.parametrize("value", ["false", "NO", "0", "", 0, 1, [], None])
def test_governor_non_boolean_in_boolean_position_is_an_error(value):
    from marshall_x.governor.engine import safe_eval

    with pytest.raises(TypeError):
        safe_eval("x", {"x": value})
    with pytest.raises(TypeError):
        safe_eval("not x", {"x": value})


def test_governor_deny_rule_with_string_bool_fails_closed():
    from marshall_x.governor.engine import safe_eval

    # D1 of POL-L04-PAYMENT: "amount > 10000 and not dual_control"; "false" used to read as True
    with pytest.raises(TypeError):
        safe_eval("payment_ctx_amount > 10000 and not payment_ctx_dual_control",
                  {"payment_ctx_amount": 50000, "payment_ctx_dual_control": "false"})
    assert safe_eval("payment_ctx_amount > 10000 and not payment_ctx_dual_control",
                     {"payment_ctx_amount": 50000, "payment_ctx_dual_control": False}) is True
