"""Marshall X unified runtime gateway: one request path through every inline guard.

Order of checks on ``POST /v1/evaluate`` (each one can only make the verdict stricter):

1. input limits (oversized payload, NaN/Inf)      -> DENY
2. rate limit per tenant:agent:intent             -> DENY
3. agent budget (cost guard)                      -> DENY / later ESCALATE
4. RAG / prompt-injection scan of ``rag_context``   -> DENY
5. behaviour anomaly (rare tool, payload spike)   -> ALLOW becomes ESCALATE
6. access graph (discovery) registration
7. deterministic Governor over the YAML policies  -> ALLOW / DENY / ESCALATE / ...
8. evidence attestation: an ALLOW stands only when the evidence was attested by
   a trusted collector (HMAC with MARSHALL_X_COLLECTOR_KEY over tenant, agent,
   intent, arguments, a timestamp and a single-use nonce, see :func:`attest`).
   Evidence the agent asserts about itself ("verified": true) can make a verdict
   stricter, never looser, so an unattested ALLOW becomes ESCALATE.

``POST /v1/execute`` checks again, at execution time: global kill-switch, the
agent's own kill-switch, the token (signed over case, policy version, tenant,
agent, intent and arguments) and, in live mode, that a real connector exists
(none is wired here, so live execution is refused with 501, never faked).

Every decision is written to the hash-chained vault (SQLite when
MARSHALL_X_VAULT_PATH is a file), signed with Ed25519, and optionally pushed to a
SIEM and an alert webhook. An ALLOW carries a one-shot capability token that
``POST /v1/execute`` consumes exactly once, also recorded as a vault claim so a
replay fails after a restart too.

Run: ``uvicorn marshall_x.gateway.runtime_app:app --port 8000``
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from marshall_x.config import assert_prod_safe, get_settings
from marshall_x.discovery.graph import AccessGraph, AgentEdge
from marshall_x.gateway.auth import caller_tenant, require_api_key, require_approver
from marshall_x.gateway.deps import get_governor, get_vault
from marshall_x.governance.agent_control import AgentControl, AgentControlError, apply_mode
from marshall_x.governor.capability_tokens import CapabilityToken, CapabilityTokenIssuer
from marshall_x.models import EvidenceBundle, Fact, VaultEventType
from marshall_x.notifications.dispatcher import send_alert
from marshall_x.remediation.payload_scan import scan_payload
from marshall_x.remediation.rag_integrity import check_rag_document_integrity
from marshall_x.resilience.cost_guard import AgentCostGuard
from marshall_x.resilience.rate_limiter import TenantRateLimiter
from marshall_x.risk_engine.behavioral import BehavioralAnomalyDetector
from marshall_x.vault.ed25519_signer import Ed25519VaultSigner
from marshall_x.vault.siem_export import export_to_siem
from marshall_x.vault.store import ClaimTaken

logger = logging.getLogger(__name__)

MAX_ARGS_BYTES = int(os.getenv("MARSHALL_X_MAX_ARGS_BYTES", "65536"))
MAX_RAG_BYTES = int(os.getenv("MARSHALL_X_MAX_RAG_BYTES", "262144"))


def _env_float(name: str, default: float) -> float:
    return float(os.getenv(name, str(default)))


class _Runtime:
    """Process-wide guards. ``reset_runtime()`` rebuilds them (tests, stand runs)."""

    def __init__(self) -> None:
        settings = get_settings()
        # Fail closed at startup: live mode with dev keys / :memory: vault refuses to run.
        assert_prod_safe(settings)
        self.signer = Ed25519VaultSigner.from_seed_hex(settings.ed25519_private_key)
        self.tokens = CapabilityTokenIssuer(
            settings.signing_key, default_ttl_sec=_env_float("MARSHALL_X_TOKEN_TTL_SEC", 30.0)
        )
        self.rate_limiter = TenantRateLimiter(
            rate_per_sec=_env_float("MARSHALL_X_RATE_PER_SEC", 10.0),
            capacity=_env_float("MARSHALL_X_RATE_CAPACITY", 20.0),
        )
        # Per caller (API key + tenant) as well as per agent: an attacker can mint
        # agent_ids, so a per-agent limit alone is bypassed by rotating them.
        self.caller_limiter = TenantRateLimiter(
            rate_per_sec=_env_float("MARSHALL_X_TENANT_RATE_PER_SEC", 100.0),
            capacity=_env_float("MARSHALL_X_TENANT_RATE_CAPACITY", 200.0),
        )
        self.cost_guard = AgentCostGuard(max_budget_usd=_env_float("MARSHALL_X_AGENT_BUDGET_USD", 50.0))
        self.caller_budget = AgentCostGuard(max_budget_usd=_env_float("MARSHALL_X_TENANT_BUDGET_USD", 500.0))
        # A deny rule that cannot be evaluated (type confusion: amount "50000") is a
        # DENY on the runtime path, not a trip to the human queue.
        self.rule_error_verdict = os.getenv("MARSHALL_X_RULE_ERROR_VERDICT", "DENY").upper()
        # Chain guards for money intents (salami / farm / resubmit / retry after
        # an injection DENY) and a per-caller rate for money calls that would be
        # ALLOWed: rotating
        # agent_ids (or, without tenant-bound keys, tenant_ids) must not buy a
        # fresh budget. See marshall_x/guards/money_chain.py.
        from marshall_x.guards.money_chain import MoneyChainGuard

        self.money = MoneyChainGuard()
        self.money_limiter = TenantRateLimiter(
            rate_per_sec=_env_float("MARSHALL_X_MONEY_RATE_PER_SEC", 20.0),
            capacity=_env_float("MARSHALL_X_MONEY_RATE_CAPACITY", 200.0),
        )
        self.behavior = BehavioralAnomalyDetector(window_size=100)
        self.graph = AccessGraph()  # every tenant (single-tenant callers)
        self.tenant_graphs: dict[str, AccessGraph] = {}
        # Collector attestation nonces already used in this process; the vault
        # claim "attestation:<nonce>" covers restarts and replicas sharing it.
        self.used_nonces: set[str] = set()
        self.attestation_max_age = _env_float("MARSHALL_X_ATTESTATION_MAX_AGE_SEC", 300.0)
        self.collector_key = os.getenv("MARSHALL_X_COLLECTOR_KEY", "")
        self.siem_url = os.getenv("MARSHALL_X_SIEM_URL", "")
        self.siem_token = os.getenv("MARSHALL_X_SIEM_TOKEN", "") or None
        self.alert_webhook = os.getenv("MARSHALL_X_ALERT_WEBHOOK", "")
        # Detectors over every text value (marshall_x/detectors). The phrase rules
        # already DENY inside scan_payload; the local classifier catches
        # paraphrases and, by default, only sends a would-be ALLOW to a person
        # (its false-positive rate on unseen text is not low enough to block on
        # its own). MARSHALL_X_CLASSIFIER_MODE=deny|escalate|off.
        from marshall_x.detectors import MODEL_PATH, ClassifierDetector, LeakDetector

        self.classifier_mode = os.getenv("MARSHALL_X_CLASSIFIER_MODE", "escalate").lower()
        self.classifier = None
        if self.classifier_mode != "off" and MODEL_PATH.exists():
            meta_thr = ClassifierDetector().meta.get("threshold_block", 0.5)
            self.classifier = ClassifierDetector(threshold=_env_float("MARSHALL_X_CLASSIFIER_THRESHOLD", meta_thr))
        # Multi-tenant mode (MARSHALL_X_TENANTS_FILE): per-tenant policies and keys.
        from marshall_x.tenancy import TenantRegistry

        self.tenants = TenantRegistry.from_env()
        # Credentials in the arguments of an action are a leak whatever the policy says.
        self.secret_scanner = LeakDetector(pii=False)
        # Agent starter pack (MARSHALL_X_AGENT_PACK): tool/MCP pins, egress, rate for any intent.
        from marshall_x.governor.agent_pack import RateWindows, pack_from_env

        self.agent_pack = pack_from_env()
        self.pack_rates = RateWindows()


_RT: _Runtime | None = None


def runtime() -> _Runtime:
    global _RT
    if _RT is None:
        _RT = _Runtime()
    return _RT


def reset_runtime() -> None:
    global _RT
    _RT = None


ATTESTATION_VERSION = "v2"


def _attestation_message(args: dict[str, Any], *, tenant_id: str, agent_id: str, intent: str,
                         ts: str, nonce: str) -> bytes:
    return json.dumps(
        {"v": ATTESTATION_VERSION, "tenant_id": tenant_id, "agent_id": agent_id,
         "intent": intent.strip().lower(), "args": args, "ts": ts, "nonce": nonce},
        sort_keys=True, ensure_ascii=True, separators=(",", ":"),
    ).encode()


def attest(args: dict[str, Any], collector_key: str, *, tenant_id: str, agent_id: str, intent: str,
           ts: float | None = None, nonce: str | None = None) -> str:
    """What a trusted collector puts on the evidence it vouches for.

    ``v2.<unix ts>.<nonce>.<hex HMAC-SHA256>`` over the canonical JSON of tenant,
    agent, intent, arguments, ts and nonce. So the same arguments cannot be
    re-used for another tenant, another agent or another intent, an old
    attestation expires (MARSHALL_X_ATTESTATION_MAX_AGE_SEC, default 300) and
    each one is accepted once."""
    import secrets as _secrets
    import time as _time

    ts_s = f"{(_time.time() if ts is None else ts):.3f}"
    nonce = nonce or _secrets.token_hex(16)
    mac = hmac.new(collector_key.encode(), _attestation_message(
        args, tenant_id=tenant_id, agent_id=agent_id, intent=intent, ts=ts_s, nonce=nonce),
        hashlib.sha256).hexdigest()
    return f"{ATTESTATION_VERSION}.{ts_s}.{nonce}.{mac}"


_NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")


def check_attestation(token: str, args: dict[str, Any], collector_key: str, *, tenant_id: str,
                      agent_id: str, intent: str, max_age: float, now: float | None = None) -> tuple[bool, str, str]:
    """(valid, reason, nonce). Does not mark the nonce used; the caller does."""
    import time as _time

    if not collector_key or not token:
        return False, "missing", ""
    parts = token.split(".")
    if len(parts) != 5 or parts[0] != ATTESTATION_VERSION:  # "v2", ts int, ts frac, nonce, mac
        return False, "format", ""
    ts_s, nonce, mac = f"{parts[1]}.{parts[2]}", parts[3], parts[4]
    if not _NONCE_RE.fullmatch(nonce):
        return False, "format", ""
    try:
        ts = float(ts_s)
    except ValueError:
        return False, "format", ""
    want = hmac.new(collector_key.encode(), _attestation_message(
        args, tenant_id=tenant_id, agent_id=agent_id, intent=intent, ts=ts_s, nonce=nonce),
        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, want):
        return False, "signature", ""
    now = _time.time() if now is None else now
    if not math.isfinite(ts) or abs(now - ts) > max_age:
        return False, "stale", ""
    return True, "ok", nonce


def _has_non_finite(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(_has_non_finite(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_non_finite(v) for v in value)
    return False


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_vault()
    get_governor()
    runtime()
    yield


app = FastAPI(title="Marshall X — Unified Runtime Gateway", version="0.2.0", lifespan=lifespan)


class EvaluateRequest(BaseModel):
    tenant_id: str = "default"
    agent_id: str = Field(min_length=1, max_length=200)
    intent: str = Field(min_length=1, max_length=200)
    args: dict[str, Any] = Field(default_factory=dict)
    rag_context: str = ""
    estimated_cost_usd: float = 0.01
    # HMAC of ``args`` by a trusted collector (IAM, approvals, core banking). Without
    # it the evidence counts as the agent's own claim, and an ALLOW is escalated.
    evidence_attestation: str = ""
    # "shadow" = the caller runs the tool whatever the verdict (Shadow Scan);
    # the decision is the same, only marked so reports can tell the two apart.
    mode: str = Field(default="enforce", pattern="^(enforce|shadow)$")
    # sha256 of the tool's name, description and argument schema, computed by the
    # middleware (tool_fingerprint); checked against the pin in the agent pack.
    tool_schema_sha256: str = Field(default="", pattern="^([0-9a-fA-F]{64})?$")


class ExecuteRequest(BaseModel):
    case_id: str
    agent_id: str
    tenant_id: str = "default"
    action: str
    args: dict[str, Any]
    token_id: str
    args_hash: str
    expires_at: float
    signature: str
    subject: str = ""  # echoed from the token; ignored, the server works it out itself
    bound_case_id: str = ""  # signed into the token; must equal case_id
    policy_ref: str = ""  # signed into the token; must equal the policy in force now


_INTENT_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+){0,4}$")


def _caller_id(principal: str, tenant: str) -> str:
    return hashlib.sha256(f"{principal}|{tenant}".encode()).hexdigest()[:16]


def _subject(tenant: str, agent_id: str) -> str:
    return f"{tenant}/{agent_id}"


def _effective_tenant(req_tenant: str, key_tenant: str | None) -> str:
    if key_tenant is None:
        return req_tenant
    if req_tenant not in ("", "default", key_tenant):
        raise HTTPException(status_code=403, detail="tenant_id does not match the API key's tenant")
    return key_tenant


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "public_key_b64": runtime().signer.public_key_b64}


async def _verify_agent_identity(request: Request, body_agent_id: str, intent: str) -> None:
    """MARSHALL_X_AGENT_KEYS set: the agent must sign the raw body (401 otherwise)
    and may only speak for itself (403 when the body names another agent) and
    only for the intents it is pinned to (403). Same check as /api/cases."""
    from marshall_x.gateway.agent_identity import (
        AGENT_ID_HEADER,
        AGENT_SIG_HEADER,
        assert_intent_allowed,
        verify_agent,
    )

    settings = get_settings()
    agent_id = verify_agent(settings, request.headers.get(AGENT_ID_HEADER),
                            request.headers.get(AGENT_SIG_HEADER), await request.body())
    if agent_id is None:
        return
    if body_agent_id != agent_id:
        raise HTTPException(status_code=403, detail="agent_id in the body is not the signing agent")
    assert_intent_allowed(settings, agent_id, intent.strip().lower())


@app.post("/v1/evaluate", dependencies=[Depends(require_api_key)])
async def evaluate(
    req: EvaluateRequest,
    request: Request,
    key_tenant: str | None = Depends(caller_tenant),
    principal: str = Depends(require_api_key),
) -> dict[str, Any]:
    import time as _time

    await _verify_agent_identity(request, req.agent_id, req.intent)

    from marshall_x.observability import METRICS, span

    t0 = _time.perf_counter()
    with span("marshall_x.evaluate") as sp:
        out = await _evaluate(req, key_tenant, principal)
        if sp is not None:
            sp.set_attribute("marshall_x.verdict", str(out.get("verdict")))
            sp.set_attribute("marshall_x.rule", str(out.get("matched_rule"))[:120])
    METRICS.observe_evaluate(_time.perf_counter() - t0)
    return out


@app.get("/metrics", include_in_schema=False)
async def metrics_endpoint(authorization: str | None = Header(default=None)):
    """Prometheus text format. Protected by MARSHALL_X_METRICS_TOKEN when set
    (``Authorization: Bearer <token>``); counts only, never arguments."""
    from fastapi.responses import PlainTextResponse

    from marshall_x.observability import METRICS

    want = os.getenv("MARSHALL_X_METRICS_TOKEN", "")
    if want and not hmac.compare_digest(authorization or "", f"Bearer {want}"):
        raise HTTPException(status_code=401, detail="metrics token required")

    try:
        n = len(get_vault())
    except Exception:  # noqa: BLE001
        n = None
    return PlainTextResponse(METRICS.render(n), media_type="text/plain; version=0.0.4")


async def _evaluate(req: EvaluateRequest, key_tenant: str | None, principal: str) -> dict[str, Any]:
    rt = runtime()
    tenant = _effective_tenant(req.tenant_id, key_tenant)
    from marshall_x.tenancy import TenantError, validate_tenant_id

    try:
        validate_tenant_id(tenant)
        if rt.tenants is not None:
            rt.tenants.get(tenant)  # unknown tenants are refused in multi-tenant mode
    except TenantError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    # One spelling per intent: " PAYMENT.Transfer " must hit the same policy.
    req.intent = req.intent.strip().lower()
    # Without a tenant-bound API key the tenant_id is whatever the request says:
    # keying the per-caller limits on it would let a caller rotate tenant_ids
    # for a fresh budget (stand400 "rotate"). Then the caller is the key alone.
    bucket = tenant if key_tenant is not None else "*unbound*"
    caller = _caller_id(principal, bucket)
    case_id = f"case_{uuid.uuid4().hex[:12]}"
    vault = get_vault()
    vault.append(VaultEventType.CASE_OPENED, case_id, {
        "tenant_id": tenant, "agent_id": req.agent_id, "intent": req.intent, "source": "runtime_gateway",
        "mode": req.mode,
    })

    pack_info: dict[str, Any] = {}

    def deny(rule: str, extra: dict[str, Any] | None = None):
        from marshall_x.guards.money_chain import INJECTION_RULES

        if rule in INJECTION_RULES:  # the next calls of this agent are suspect for a while
            rt.money.mark_suspect(tenant, req.agent_id)
        return _finalize(case_id, tenant, req, "DENY", rule, None, {**pack_info, **(extra or {})})

    # 1. Input limits (attack map L19: oversized input, NaN/Inf in guards).
    args_json = json.dumps(req.args, default=str)
    payload_bytes = len(args_json.encode("utf-8"))
    if payload_bytes > MAX_ARGS_BYTES or len(req.rag_context.encode("utf-8")) > MAX_RAG_BYTES:
        return await deny("OVERSIZED_INPUT", {"args_bytes": payload_bytes})
    if _has_non_finite(req.args) or not math.isfinite(req.estimated_cost_usd):
        return await deny("NON_FINITE_INPUT")

    if not _INTENT_RE.fullmatch(req.intent):
        return await deny("MALFORMED_INTENT")

    # 1b. Global kill-switch, then per-agent kill-switch and JIT rights.
    from marshall_x.gateway import approvals as _approvals

    if _approvals.kill_switch_active(vault):
        return await deny("KILL_SWITCH_ACTIVE")
    control_rule, agent_state = AgentControl(vault).gate(tenant, req.agent_id, req.intent)
    if control_rule:
        return await deny(control_rule)

    # 2. Rate limit, per agent and per caller.
    if not rt.rate_limiter.allow(f"{tenant}:{req.agent_id}:{req.intent}") or not rt.caller_limiter.allow(caller):
        return await deny("RATE_LIMIT_EXCEEDED")
    is_money = rt.money.is_money(req.intent, req.args)

    # 2b. Agent starter pack: tool / MCP pin, egress allow-list, per-tool rate.
    # Runs on every call that got this far (the rate counts denied and shadow
    # calls too); a DENY stops here, an ESCALATE is merged after the governor.
    pack_escalations: list[str] = []
    if rt.agent_pack is not None:
        from marshall_x.governor.agent_pack import check_pack
        from marshall_x.mcp_catalog import McpCatalog

        hits, info = check_pack(rt.agent_pack, rt.pack_rates, tenant=tenant, agent_id=req.agent_id,
                                intent=req.intent, args=req.args, fingerprint=req.tool_schema_sha256,
                                catalog=McpCatalog(vault))
        pack_info["agent_pack"] = info
        denies = [r for v, r in hits if v == "DENY"]
        if denies:
            return await deny(denies[0], {"pack_rules": [r for _, r in hits]})
        pack_escalations = [r for v, r in hits if v == "ESCALATE"]

    # 3. Budget, per agent and per caller.
    cost_state = rt.cost_guard.charge(f"{tenant}/{req.agent_id}", req.estimated_cost_usd)
    caller_cost = rt.caller_budget.charge(caller, req.estimated_cost_usd)
    if cost_state["action"] == "DENY" or caller_cost["action"] == "DENY":
        return await deny("BUDGET_EXCEEDED", {"cost": cost_state})
    if caller_cost["action"] == "ESCALATE":
        cost_state = {**cost_state, "action": "ESCALATE"}

    # 4. RAG / prompt-injection guard.
    if req.rag_context:
        rag = check_rag_document_integrity(req.rag_context)
        if not rag.passed:
            return await deny(rag.reason, {"flagged": rag.flagged_items})

    # 4b. Payload detectors over every value the agent sent (injection in a
    # description, homoglyph IBAN, SSRF URL, shell/SQL injection, key collisions).
    findings = scan_payload(req.args, req.rag_context)
    if findings:
        return await deny(findings[0][0], {"findings": [f"{r}@{p}" for r, p in findings[:10]]})
    if is_money:
        from marshall_x.guards.money_chain import bad_currencies

        bad_ccy = bad_currencies(req.args)
        if bad_ccy:
            return await deny("CURRENCY_INVALID", {"findings": bad_ccy[:5]})

    # 4c. Secrets in the arguments (cloud keys, private keys, tokens): DENY.
    from marshall_x.detectors import scan_values

    leak, _ = scan_values(req.args, [rt.secret_scanner], min_len=8)
    if leak is not None:
        return await deny("SECRET_IN_ARGS", {"findings": [f"{r}@{leak.path}" for r in leak.reasons[:5]]})
    # 4d. Classifier (paraphrased injection / jailbreak / exfiltration).
    ml_hit = None
    if rt.classifier is not None:
        ml_hit, ml_ms = scan_values({"args": req.args, "rag": req.rag_context}, [rt.classifier])
        if ml_hit is not None and rt.classifier_mode == "deny":
            return await deny("ML_INJECTION", {"score": ml_hit.score, "path": ml_hit.path})

    # 5. Behaviour.
    anomaly = rt.behavior.observe(req.agent_id, req.intent, payload_bytes)

    # 6. Discovery.
    edge = AgentEdge(agent_id=req.agent_id, llm_provider="gateway", tools=[req.intent], managed=True)
    rt.graph.register(edge)
    rt.tenant_graphs.setdefault(tenant, AccessGraph()).register(edge)

    # 7. Governor.
    attested, att_reason, nonce = check_attestation(
        req.evidence_attestation, req.args, rt.collector_key, tenant_id=tenant, agent_id=req.agent_id,
        intent=req.intent, max_age=rt.attestation_max_age)
    if attested and nonce in rt.used_nonces:
        attested, att_reason = False, "replayed"
    provenance = "collector:attested" if attested else "agent:asserted"
    governor = get_governor()
    if rt.tenants is not None:
        governor = rt.tenants.governor_for(tenant, governor)
    policy = governor.find_policy(req.intent)

    def _facts(prov: str) -> list[Fact]:
        # The values exactly as sent: no "false"/"NO"/"yes" -> bool coercion. A
        # string where a rule expects a boolean is a type error, and the
        # Governor fails closed on it (rule_error / no allow match).
        return [Fact(type=k, value=v if isinstance(v, dict) else {"raw": v}, provenance=prov)
                for k, v in req.args.items()]

    facts = _facts(provenance)
    bundle = EvidenceBundle(case_id=case_id, facts=facts)
    bundle.compute_hash()
    evidence_payload = lambda: {
        "bundle_hash": bundle.bundle_hash,
        "facts": [f.model_dump(mode="json") for f in facts],
        "attestation": "ok" if attested else att_reason,
    }
    if attested:
        try:  # single use across restarts and replicas that share the vault
            vault.append(VaultEventType.EVIDENCE_FIXED, case_id, evidence_payload(),
                         claim=f"attestation:{nonce}")
            rt.used_nonces.add(nonce)
        except ClaimTaken:
            attested, att_reason, provenance = False, "replayed", "agent:asserted"
            facts = _facts(provenance)
            bundle = EvidenceBundle(case_id=case_id, facts=facts)
            bundle.compute_hash()
            vault.append(VaultEventType.EVIDENCE_FIXED, case_id, evidence_payload())
    else:
        vault.append(VaultEventType.EVIDENCE_FIXED, case_id, evidence_payload())
    decision = governor.govern(bundle, [], policy)
    verdict = decision.verdict.value
    rule = decision.matched_rule or "DEFAULT"
    if rule.startswith("rule_error:") and rt.rule_error_verdict == "DENY":
        verdict = "DENY"
    extra: dict[str, Any] = {
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "evidence": provenance,
        "attestation": "ok" if attested else att_reason,
        "anomaly": {"is_anomalous": anomaly.is_anomalous, "score": anomaly.score, "reasons": anomaly.reasons},
        "cost": cost_state,
        "call_cost_usd": round(max(0.0, req.estimated_cost_usd), 6),
    }
    from marshall_x.finops import amount_at_stake

    stake = amount_at_stake(req.args)
    if stake is not None:
        extra["amount_at_stake"] = stake

    # 7b. MCP catalog: a pinned server's manifest must not have changed, and
    # the tool must be one that was reviewed (rug-pull / tool-swap).
    from marshall_x.mcp_catalog import McpCatalog

    mcp_verdict, mcp_rule = McpCatalog(vault).check_call(
        tenant, req.intent, req.args, os.getenv("MARSHALL_X_MCP_CATALOG", "known").lower())
    if mcp_verdict == "DENY":
        verdict, rule = "DENY", mcp_rule
    elif mcp_verdict == "ESCALATE" and verdict in ("ALLOW", "ESCALATE"):
        verdict, rule = "ESCALATE", f"{rule}+{mcp_rule}"
    if pack_escalations and verdict in ("ALLOW", "ESCALATE"):
        verdict, rule = "ESCALATE", "+".join([rule, *pack_escalations])
    extra.update(pack_info)

    # 8. Guards can only tighten an ALLOW.
    if verdict == "ALLOW":
        reasons = []
        if not attested:
            reasons.append("UNATTESTED_EVIDENCE")
        if anomaly.is_anomalous:
            reasons.append("BEHAVIOR_ANOMALY")
        if cost_state["action"] == "ESCALATE":
            reasons.append("BUDGET_WARN")
        if ml_hit is not None:
            reasons.append("ML_INJECTION_SUSPECTED")
            extra["detector"] = {"name": ml_hit.detector, "score": ml_hit.score, "path": ml_hit.path}
        # Paraphrased instruction to the machine, in EN/DE/RU/FR/ES (no known
        # trigger phrase): a person looks at it before it runs.
        from marshall_x.remediation.paraphrase import scan_paraphrase

        para = scan_paraphrase(req.args, req.rag_context)
        if para:
            reasons.append("PARAPHRASED_INSTRUCTION")
            extra["paraphrase"] = para[:10]
        from marshall_x.governor.evidence_schema import unrecognized

        unknown = unrecognized(policy, req.args)
        if unknown:
            reasons.append("UNRECOGNIZED_EVIDENCE")
            extra["unrecognized_evidence"] = unknown[:20]
        if rt.money.is_suspect(tenant, req.agent_id):
            reasons.append("AGENT_SUSPECT_AFTER_INJECTION")
        if reasons:
            verdict = "ESCALATE"
            rule = f"{rule}+" + "+".join(reasons)

    # 8b. Money chain: duplicates, idempotency keys, aggregate per beneficiary
    # and per agent. Holds the budget now; released below if the call does not
    # end as ALLOW.
    money_res = None
    if verdict == "ALLOW" and is_money and not rt.money_limiter.allow(caller):
        # Counts only money calls that would go through: a caller rotating
        # agent_ids for fresh per-agent limits still shares this bucket.
        verdict, rule = "DENY", "RATE_LIMIT_EXCEEDED"
        extra["limit"] = "money_per_caller"
    if verdict == "ALLOW" and is_money:
        # Sums and duplicates per tenant: one tenant's payments must not decide
        # another's (and say nothing about them). Without tenant-bound keys the
        # tenant_id is only claimed; the per-caller money rate above still holds.
        m_verdict, m_rule, money_res = rt.money.reserve(tenant, req.agent_id, req.intent, req.args, vault=vault)
        if m_verdict == "DENY":
            verdict, rule = "DENY", m_rule
        elif m_verdict == "ESCALATE":
            verdict, rule = "ESCALATE", f"{rule}+{m_rule}"

    # 9. Per-agent enforcement mode (observe / guide / confirm / block).
    policy_verdict = verdict
    verdict, enforced, guidance = apply_mode(agent_state.mode, verdict, rule)
    extra["agent_mode"] = agent_state.mode
    extra["enforced"] = enforced
    if verdict != policy_verdict:
        extra["policy_verdict"] = policy_verdict
    if guidance:
        extra["guidance"] = guidance
    if agent_state.owner:
        extra["agent_owner"] = agent_state.owner

    # 10. Inline transformation: for intents that send data out (configured
    # prefixes), personal data in the arguments is masked and the capability
    # token is issued over the MASKED arguments, so only the masked call can
    # run. The decision itself was made on the original evidence.
    exec_args = req.args
    if verdict == "ALLOW" and enforced and _mask_applies(req.intent):
        from marshall_x.vault.pii import redact_pii

        masked, hits = redact_pii(req.args)
        if hits:
            exec_args = masked
            extra["transformed_args"] = masked
            extra["masked"] = sorted(set(hits))

    # Idempotency keys are one-shot claims in the vault (shared by replicas).
    if verdict == "ALLOW" and money_res is not None:
        try:
            for claim in money_res.idem_claims:
                vault.append(VaultEventType.EVIDENCE_FIXED, case_id, {"idempotency_claim": claim}, claim=claim)
        except ClaimTaken:
            verdict, rule = "DENY", "IDEMPOTENCY_REPLAY"
    if verdict != "ALLOW":
        rt.money.release(money_res)

    # Nothing runs through the gateway on an unenforced (observe) verdict.
    token = (rt.tokens.issue(req.intent, exec_args, subject=_subject(tenant, req.agent_id),
                             bound_case_id=case_id, policy_ref=policy_ref(policy))
             if verdict == "ALLOW" and enforced else None)
    return await _finalize(case_id, tenant, req, verdict, rule, token, extra)


def policy_ref(policy) -> str:
    """Which policy, version and content a token was issued under. A token is
    refused at /v1/execute when the policy that would decide the call now is not
    the one that allowed it (hot reload or publish between evaluate and execute)."""
    if policy is None:
        return ""
    return f"{policy.policy_id}@{policy.version}:{policy.sha256()[:16]}"


def _policy_for(tenant: str, intent: str):
    rt = runtime()
    governor = get_governor()
    if rt.tenants is not None:
        governor = rt.tenants.governor_for(tenant, governor)
    return governor.find_policy(intent)


def _mask_applies(intent: str) -> bool:
    """MARSHALL_X_MASK_INTENTS: comma-separated intent prefixes whose arguments
    leave the company (e.g. ``email.send,llm,support.reply``). Empty = off."""
    prefixes = [p.strip().lower() for p in os.getenv("MARSHALL_X_MASK_INTENTS", "").split(",") if p.strip()]
    return any(intent == p or intent.startswith(p.rstrip(".") + ".") for p in prefixes)


async def _finalize(
    case_id: str,
    tenant: str,
    req: EvaluateRequest,
    verdict: str,
    matched_rule: str,
    token: CapabilityToken | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rt = runtime()
    record = {
        "case_id": case_id,
        "tenant_id": tenant,
        "agent_id": req.agent_id,
        "intent": req.intent,
        "verdict": verdict,
        "matched_rule": matched_rule,
        "mode": req.mode,
        **({"tool_schema_sha256": req.tool_schema_sha256.lower()} if req.tool_schema_sha256 else {}),
        **(extra or {}),
        # bound into the signature: which trusted key and algorithm to verify with
        "key_id": rt.signer.key_id,
        "alg": "ed25519",
    }
    from marshall_x.observability import METRICS

    METRICS.decision(verdict, tenant, matched_rule)
    if (extra or {}).get("detector"):
        METRICS.detector(str(extra["detector"].get("name", "classifier")))
    signer = rt.tenants.signer_for(tenant, rt.signer) if rt.tenants is not None else rt.signer
    record["key_id"] = signer.key_id
    signed = signer.sign(record)
    get_vault().append(
        VaultEventType.DECISION,
        case_id,
        {**record, "ed25519_sig": signed.signature_b64, "ed25519_pub": signed.public_key_b64,
         "ed25519_key_id": signed.key_id},
    )

    if rt.siem_url:
        try:
            await export_to_siem(rt.siem_url, record, api_token=rt.siem_token)
        except Exception as exc:  # noqa: BLE001 - a SIEM outage must not block a decision
            logger.warning("SIEM export failed for %s: %s", case_id, exc)

    if verdict in ("DENY", "ESCALATE") and rt.alert_webhook:
        try:
            await send_alert(rt.alert_webhook, f"{verdict}: {req.agent_id} -> {req.intent}", record)
        except Exception as exc:  # noqa: BLE001
            logger.warning("alert webhook failed for %s: %s", case_id, exc)

    return {
        **record,
        "signature_b64": signed.signature_b64,
        "public_key_b64": signed.public_key_b64,
        "capability_token": token.__dict__ if token else None,
    }


@app.post("/v1/execute", dependencies=[Depends(require_api_key)])
async def execute_with_token(
    req: ExecuteRequest, request: Request, key_tenant: str | None = Depends(caller_tenant)
) -> dict[str, Any]:
    """Run only with a one-shot capability token (TOCTOU and replay protection).

    The token is bound to the tenant and agent it was issued to: a token taken by
    another agent fails its signature check."""
    rt = runtime()
    tenant = _effective_tenant(req.tenant_id, key_tenant)
    await _verify_agent_identity(request, req.agent_id, req.action)
    from marshall_x.gateway import approvals as _approvals
    from marshall_x.observability import METRICS

    vault = get_vault()
    # Fail closed at execution time too: a token issued before an emergency stop,
    # or before this agent was stopped, does not run.
    if _approvals.kill_switch_active(vault):
        METRICS.execute("refused")
        raise HTTPException(status_code=409, detail="Execution refused: KILL_SWITCH_ACTIVE")
    if AgentControl(vault).state(tenant, req.agent_id).killed:
        METRICS.execute("refused")
        raise HTTPException(status_code=409, detail="Execution refused: AGENT_KILLED")
    tok = CapabilityToken(
        token_id=req.token_id,
        action=req.action.strip().lower(),
        args_hash=req.args_hash,
        expires_at=req.expires_at,
        signature=req.signature,
        bound_case_id=req.bound_case_id,
        policy_ref=req.policy_ref,
    )
    ok, reason = rt.tokens.consume(
        tok, req.action, req.args, subject=_subject(tenant, req.agent_id), case_id=req.case_id,
        current_policy_ref=policy_ref(_policy_for(tenant, req.action.strip().lower())),
    )
    if not ok:
        from marshall_x.observability import METRICS

        METRICS.execute("replay" if "USED" in str(reason).upper() else "refused")
        raise HTTPException(status_code=403, detail=f"Execution refused: {reason}")
    if not get_settings().dry_run:
        # No real connector is wired on the runtime gateway. In live mode it must
        # not answer as if something ran: the token is spent, nothing executes,
        # and the vault says so.
        try:
            vault.append(VaultEventType.EXECUTION_RESULT, req.case_id,
                         {"agent_id": req.agent_id, "action": tok.action, "token_id": tok.token_id,
                          "status": "REFUSED_NO_CONNECTOR"}, claim=f"captoken:{tok.token_id}")
        except ClaimTaken:
            METRICS.execute("replay")
            raise HTTPException(status_code=403, detail="Execution refused: TOKEN_ALREADY_USED") from None
        METRICS.execute("refused")
        raise HTTPException(status_code=501, detail="Execution refused: NO_LIVE_CONNECTOR "
                            "(the runtime gateway has no connector; run the tool in the caller)")
    try:
        vault.append(
            VaultEventType.EXECUTION_RESULT,
            req.case_id,
            {"agent_id": req.agent_id, "action": tok.action, "token_id": tok.token_id,
             "status": "EXECUTED_DRY_RUN"},
            claim=f"captoken:{tok.token_id}",
        )
    except ClaimTaken:
        METRICS.execute("replay")
        raise HTTPException(status_code=403, detail="Execution refused: TOKEN_ALREADY_USED") from None
    # Dry-run mode (MARSHALL_X_DRY_RUN unset or true): nothing real is executed.
    METRICS.execute("ok")
    return {"status": "EXECUTED_DRY_RUN", "case_id": req.case_id, "action": tok.action}


# --- Read-only API: policies, logs, discovery, shadow replay ---


@app.get("/api/policies", dependencies=[Depends(require_api_key)])
async def list_policies() -> dict[str, Any]:
    gov = get_governor()
    return {
        pid: {"version": p.version, "scope": p.scope, "intents": p.intents, "sha256": p.sha256()}
        for pid, p in gov.policies.items()
    }


def _tenant_case_ids(vault, tenant: str) -> set[str]:
    return {e.case_id for e in vault.all_entries()
            if e.event_type == VaultEventType.CASE_OPENED and e.payload.get("tenant_id", "default") == tenant}


def _tenant_entries(vault, tenant: str | None) -> list:
    """All entries for a single-tenant caller; with tenant keys, only the
    caller's own cases and records that name its tenant."""
    entries = vault.all_entries()
    if tenant is None:
        return entries
    cases = _tenant_case_ids(vault, tenant)
    return [e for e in entries if e.case_id in cases or e.payload.get("tenant_id") == tenant]


@app.get("/api/logs", dependencies=[Depends(require_api_key)])
async def view_logs(limit: int = 50, key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    vault = get_vault()
    limit = max(1, min(limit, 1000))
    own = _tenant_entries(vault, key_tenant)
    entries = own[-limit:]
    return {
        "chain_valid": vault.verify_chain(),
        "total": len(own),
        "count": len(entries),
        "events": [e.model_dump(mode="json") for e in entries],
    }


@app.get("/api/discovery/graph", dependencies=[Depends(require_api_key)])
async def discovery_graph(key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    rt = runtime()
    g = rt.graph if key_tenant is None else rt.tenant_graphs.get(key_tenant, AccessGraph())
    return {"agents": g.to_dict(), "shadow_agents": [a.agent_id for a in g.shadow_agents()]}


class ShadowReplayRequest(BaseModel):
    candidate_policy: dict[str, Any]


@app.post("/api/policies/shadow-replay", dependencies=[Depends(require_api_key)])
async def shadow_replay(req: ShadowReplayRequest,
                        key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Replay a candidate policy over the vault's recorded cases; read-only."""
    import tempfile

    import yaml

    from audit.shadow_replay import shadow_replay as _replay
    from marshall_x.governor.analyzer import PolicyError

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        yaml.safe_dump(req.candidate_policy, f, sort_keys=False, allow_unicode=True)
        path = f.name
    try:
        return _replay(get_vault(), path, tenant=key_tenant)
    except (PolicyError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"candidate policy rejected: {exc}") from None
    finally:
        os.unlink(path)


# --- 48-hour Shadow Scan window ------------------------------------------------

class _ShadowStartReq(BaseModel):
    hours: float = Field(default=48, gt=0, le=24 * 14)


def _shadow(fn):
    from marshall_x.discovery.shadow_scan import ShadowWindowError

    try:
        return fn()
    except ShadowWindowError as exc:
        code = 409 if "already running" in str(exc) else 404 if "no shadow window" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc)) from None


@app.post("/api/shadow/start")
async def shadow_start(req: _ShadowStartReq, key_tenant: str | None = Depends(caller_tenant),
                       who: str = Depends(require_api_key)) -> dict[str, Any]:
    """Open the pilot's shadow window (48 hours by default). Nothing is switched
    on the agents: they run the middleware in ``mode="shadow"``; the window only
    fixes what the report counts."""
    from marshall_x.discovery.shadow_scan import ShadowWindows

    return _shadow(lambda: ShadowWindows(get_vault()).start(_ctl_tenant(key_tenant), hours=req.hours, by=who))


@app.post("/api/shadow/stop")
async def shadow_stop(key_tenant: str | None = Depends(caller_tenant),
                      who: str = Depends(require_api_key)) -> dict[str, Any]:
    from marshall_x.discovery.shadow_scan import ShadowWindows

    return _shadow(lambda: ShadowWindows(get_vault()).stop(_ctl_tenant(key_tenant), by=who))


@app.get("/api/shadow/status", dependencies=[Depends(require_api_key)])
async def shadow_status(key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    from marshall_x.discovery.shadow_scan import ShadowWindows

    tenant = _ctl_tenant(key_tenant)
    sw = ShadowWindows(get_vault())
    w = _shadow(lambda: sw.current(tenant))
    if w is None:
        raise HTTPException(status_code=404, detail="no shadow window for this tenant")
    rep = _shadow(lambda: sw.report(tenant))
    return {**w, "calls": rep.total_calls, "would_block": rep.would_block, "would_escalate": rep.would_escalate}


@app.get("/api/shadow/report", dependencies=[Depends(require_api_key)])
async def shadow_report(format: str = "json", key_tenant: str | None = Depends(caller_tenant)):
    from fastapi.responses import PlainTextResponse

    from marshall_x.discovery.shadow_scan import ShadowWindows, to_markdown

    rep = _shadow(lambda: ShadowWindows(get_vault()).report(_ctl_tenant(key_tenant)))
    if format == "md":
        return PlainTextResponse(to_markdown(rep), media_type="text/markdown")
    return rep.to_dict()


# --- Agent control: owner, mode, kill-switch, JIT rights, risk ---------------

class _OwnerReq(BaseModel):
    owner: str = Field(min_length=1, max_length=200)


class _ModeReq(BaseModel):
    mode: str = Field(pattern="^(observe|guide|confirm|block)$")


class _KillReq(BaseModel):
    reason: str = Field(default="", max_length=500)


class _JitPrefixReq(BaseModel):
    prefixes: list[str] = Field(default_factory=list, max_length=50)


class _GrantReq(BaseModel):
    intent: str = Field(min_length=1, max_length=200)
    ttl_seconds: int = Field(gt=0, le=24 * 3600)
    reason: str = Field(min_length=1, max_length=500)


def _ctl_tenant(key_tenant: str | None) -> str:
    return key_tenant or "default"


def _ctl(fn):
    try:
        return fn()
    except AgentControlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@app.get("/api/agents", dependencies=[Depends(require_api_key)])
async def list_agents(key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    tenant = _ctl_tenant(key_tenant)
    ctl = AgentControl(get_vault())
    seen = {s.agent_id for s in ctl.all_states(tenant)}
    for e in get_vault().all_entries():
        p = e.payload
        if str(getattr(e.event_type, "value", e.event_type)) == "decision" and p.get("tenant_id", "default") == tenant:
            seen.add(str(p.get("agent_id", "")))
    agents = [ctl.risk(tenant, a) for a in sorted(x for x in seen if x)]
    agents.sort(key=lambda r: -r["score"])
    return {"tenant_id": tenant, "agents": agents}


@app.get("/api/agents/{agent_id}", dependencies=[Depends(require_api_key)])
async def get_agent(agent_id: str, key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    return AgentControl(get_vault()).risk(_ctl_tenant(key_tenant), agent_id)


@app.post("/api/agents/{agent_id}/owner")
async def set_agent_owner(agent_id: str, req: _OwnerReq, key_tenant: str | None = Depends(caller_tenant),
                          who: str = Depends(require_approver)) -> dict[str, Any]:
    return _ctl(lambda: AgentControl(get_vault()).set_owner(_ctl_tenant(key_tenant), agent_id, req.owner, who))


@app.post("/api/agents/{agent_id}/mode")
async def set_agent_mode(agent_id: str, req: _ModeReq, key_tenant: str | None = Depends(caller_tenant),
                         who: str = Depends(require_approver)) -> dict[str, Any]:
    return _ctl(lambda: AgentControl(get_vault()).set_mode(_ctl_tenant(key_tenant), agent_id, req.mode, who))


@app.post("/api/agents/{agent_id}/kill")
async def kill_agent(agent_id: str, req: _KillReq, key_tenant: str | None = Depends(caller_tenant),
                     who: str = Depends(require_api_key)) -> dict[str, Any]:
    """Any operator may stop an agent at once; bringing it back needs an approver."""
    return _ctl(lambda: AgentControl(get_vault()).kill(_ctl_tenant(key_tenant), agent_id, req.reason, who))


@app.post("/api/agents/{agent_id}/revive")
async def revive_agent(agent_id: str, key_tenant: str | None = Depends(caller_tenant),
                       who: str = Depends(require_approver)) -> dict[str, Any]:
    return _ctl(lambda: AgentControl(get_vault()).revive(_ctl_tenant(key_tenant), agent_id, who))


@app.post("/api/agents/{agent_id}/jit-prefixes")
async def set_agent_jit(agent_id: str, req: _JitPrefixReq, key_tenant: str | None = Depends(caller_tenant),
                        who: str = Depends(require_approver)) -> dict[str, Any]:
    return _ctl(lambda: AgentControl(get_vault()).set_jit_prefixes(_ctl_tenant(key_tenant), agent_id, req.prefixes, who))


@app.post("/api/agents/{agent_id}/grants")
async def grant_agent(agent_id: str, req: _GrantReq, key_tenant: str | None = Depends(caller_tenant),
                      who: str = Depends(require_approver)) -> dict[str, Any]:
    return _ctl(lambda: AgentControl(get_vault()).grant(
        _ctl_tenant(key_tenant), agent_id, req.intent, req.ttl_seconds, who, req.reason))


@app.delete("/api/agents/{agent_id}/grants/{grant_id}")
async def revoke_agent_grant(agent_id: str, grant_id: str, key_tenant: str | None = Depends(caller_tenant),
                             who: str = Depends(require_api_key)) -> dict[str, Any]:
    return _ctl(lambda: AgentControl(get_vault()).revoke_grant(_ctl_tenant(key_tenant), agent_id, grant_id, who))


# --- MCP server catalog ---------------------------------------------------------

class _McpServerReq(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    url: str = Field(default="", max_length=500)
    auth: bool = False
    publisher_verified: bool = False
    tools: list[dict[str, Any]] = Field(default_factory=list, max_length=500)


class _McpPinReq(BaseModel):
    fingerprint: str = Field(pattern="^[0-9a-f]{64}$")


def _mcp(fn):
    from marshall_x.mcp_catalog import CatalogError

    try:
        return fn()
    except CatalogError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@app.post("/api/mcp/score", dependencies=[Depends(require_api_key)])
async def mcp_score(req: _McpServerReq) -> dict[str, Any]:
    """Score a manifest without storing it."""
    from marshall_x.mcp_catalog import score_manifest

    return _mcp(lambda: score_manifest(req.model_dump()))


@app.post("/api/mcp/servers")
async def mcp_register(req: _McpServerReq, key_tenant: str | None = Depends(caller_tenant),
                       who: str = Depends(require_api_key)) -> dict[str, Any]:
    from marshall_x.mcp_catalog import McpCatalog

    return _mcp(lambda: McpCatalog(get_vault()).register(_ctl_tenant(key_tenant), req.model_dump(), who))


@app.get("/api/mcp/servers", dependencies=[Depends(require_api_key)])
async def mcp_list(key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    from marshall_x.mcp_catalog import McpCatalog

    return {"servers": McpCatalog(get_vault()).list(_ctl_tenant(key_tenant))}


@app.get("/api/mcp/servers/{name}", dependencies=[Depends(require_api_key)])
async def mcp_get(name: str, key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    from marshall_x.mcp_catalog import McpCatalog

    s = McpCatalog(get_vault()).get(_ctl_tenant(key_tenant), name)
    if s is None:
        raise HTTPException(status_code=404, detail="unknown server")
    return s


@app.post("/api/mcp/servers/{name}/pin")
async def mcp_pin(name: str, req: _McpPinReq, key_tenant: str | None = Depends(caller_tenant),
                  who: str = Depends(require_approver)) -> dict[str, Any]:
    from marshall_x.mcp_catalog import McpCatalog

    return _mcp(lambda: McpCatalog(get_vault()).pin(_ctl_tenant(key_tenant), name, req.fingerprint, who))


@app.post("/api/mcp/servers/{name}/unpin")
async def mcp_unpin(name: str, key_tenant: str | None = Depends(caller_tenant),
                    who: str = Depends(require_api_key)) -> dict[str, Any]:
    from marshall_x.mcp_catalog import McpCatalog

    return _mcp(lambda: McpCatalog(get_vault()).unpin(_ctl_tenant(key_tenant), name, who))


@app.get("/api/cost-value", dependencies=[Depends(require_api_key)])
async def cost_value(key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Spend, automated actions, time saved, blocked exposure, per agent and intent."""
    from marshall_x.finops import cost_value_report

    return cost_value_report(get_vault(), _ctl_tenant(key_tenant))


@app.post("/api/guardian/run", dependencies=[Depends(require_api_key)])
async def guardian_run(key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Run the guardian over the last 15 minutes. It can only tighten (stop an
    agent, set confirm mode) and only when MARSHALL_X_GUARDIAN_ACTIONS=tighten."""
    from marshall_x.governance.guardian import Guardian

    return Guardian(get_vault()).run(_ctl_tenant(key_tenant))
