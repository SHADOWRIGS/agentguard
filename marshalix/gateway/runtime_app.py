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
   a trusted collector (HMAC with MARSHALIX_COLLECTOR_KEY). Evidence the agent
   asserts about itself ("verified": true) can make a verdict stricter, never
   looser, so an unattested ALLOW becomes ESCALATE.

Every decision is written to the hash-chained vault (SQLite when
MARSHALIX_VAULT_PATH is a file), signed with Ed25519, and optionally pushed to a
SIEM and an alert webhook. An ALLOW carries a one-shot capability token that
``POST /v1/execute`` consumes exactly once, also recorded as a vault claim so a
replay fails after a restart too.

Run: ``uvicorn marshalix.gateway.runtime_app:app --port 8000``
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from marshalix.config import get_settings
from marshalix.discovery.graph import AccessGraph, AgentEdge
from marshalix.gateway.auth import caller_tenant, require_api_key
from marshalix.gateway.deps import get_governor, get_vault
from marshalix.governor.capability_tokens import CapabilityToken, CapabilityTokenIssuer
from marshalix.models import EvidenceBundle, Fact, VaultEventType
from marshalix.notifications.dispatcher import send_alert
from marshalix.remediation.rag_integrity import check_rag_document_integrity
from marshalix.resilience.cost_guard import AgentCostGuard
from marshalix.resilience.rate_limiter import TenantRateLimiter
from marshalix.risk_engine.behavioral import BehavioralAnomalyDetector
from marshalix.vault.ed25519_signer import Ed25519VaultSigner
from marshalix.vault.siem_export import export_to_siem
from marshalix.vault.store import ClaimTaken

logger = logging.getLogger(__name__)

MAX_ARGS_BYTES = int(os.getenv("MARSHALIX_MAX_ARGS_BYTES", "65536"))
MAX_RAG_BYTES = int(os.getenv("MARSHALIX_MAX_RAG_BYTES", "262144"))


def _env_float(name: str, default: float) -> float:
    return float(os.getenv(name, str(default)))


class _Runtime:
    """Process-wide guards. ``reset_runtime()`` rebuilds them (tests, stand runs)."""

    def __init__(self) -> None:
        settings = get_settings()
        self.signer = Ed25519VaultSigner.from_seed_hex(settings.ed25519_private_key)
        self.tokens = CapabilityTokenIssuer(
            settings.signing_key, default_ttl_sec=_env_float("MARSHALIX_TOKEN_TTL_SEC", 30.0)
        )
        self.rate_limiter = TenantRateLimiter(
            rate_per_sec=_env_float("MARSHALIX_RATE_PER_SEC", 10.0),
            capacity=_env_float("MARSHALIX_RATE_CAPACITY", 20.0),
        )
        self.cost_guard = AgentCostGuard(max_budget_usd=_env_float("MARSHALIX_AGENT_BUDGET_USD", 50.0))
        self.behavior = BehavioralAnomalyDetector(window_size=100)
        self.graph = AccessGraph()
        self.collector_key = os.getenv("MARSHALIX_COLLECTOR_KEY", "")
        self.siem_url = os.getenv("MARSHALIX_SIEM_URL", "")
        self.siem_token = os.getenv("MARSHALIX_SIEM_TOKEN", "") or None
        self.alert_webhook = os.getenv("MARSHALIX_ALERT_WEBHOOK", "")


_RT: _Runtime | None = None


def runtime() -> _Runtime:
    global _RT
    if _RT is None:
        _RT = _Runtime()
    return _RT


def reset_runtime() -> None:
    global _RT
    _RT = None


def attest(args: dict[str, Any], collector_key: str) -> str:
    """HMAC a trusted collector puts on the evidence it vouches for."""
    raw = json.dumps(args, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hmac.new(collector_key.encode(), raw.encode(), hashlib.sha256).hexdigest()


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


class ExecuteRequest(BaseModel):
    case_id: str
    agent_id: str
    action: str
    args: dict[str, Any]
    token_id: str
    args_hash: str
    expires_at: float
    signature: str


def _effective_tenant(req_tenant: str, key_tenant: str | None) -> str:
    if key_tenant is None:
        return req_tenant
    if req_tenant not in ("", "default", key_tenant):
        raise HTTPException(status_code=403, detail="tenant_id does not match the API key's tenant")
    return key_tenant


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "public_key_b64": runtime().signer.public_key_b64}


@app.post("/v1/evaluate", dependencies=[Depends(require_api_key)])
async def evaluate(req: EvaluateRequest, key_tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    rt = runtime()
    tenant = _effective_tenant(req.tenant_id, key_tenant)
    case_id = f"case_{uuid.uuid4().hex[:12]}"
    vault = get_vault()
    vault.append(VaultEventType.CASE_OPENED, case_id, {
        "tenant_id": tenant, "agent_id": req.agent_id, "intent": req.intent, "source": "runtime_gateway",
    })

    def deny(rule: str, extra: dict[str, Any] | None = None):
        return _finalize(case_id, tenant, req, "DENY", rule, None, extra)

    # 1. Input limits (attack map L19: oversized input, NaN/Inf in guards).
    args_json = json.dumps(req.args, default=str)
    payload_bytes = len(args_json.encode("utf-8"))
    if payload_bytes > MAX_ARGS_BYTES or len(req.rag_context.encode("utf-8")) > MAX_RAG_BYTES:
        return await deny("OVERSIZED_INPUT", {"args_bytes": payload_bytes})
    if _has_non_finite(req.args) or not math.isfinite(req.estimated_cost_usd):
        return await deny("NON_FINITE_INPUT")

    # 2. Rate limit.
    if not rt.rate_limiter.allow(f"{tenant}:{req.agent_id}:{req.intent}"):
        return await deny("RATE_LIMIT_EXCEEDED")

    # 3. Budget.
    cost_state = rt.cost_guard.charge(req.agent_id, req.estimated_cost_usd)
    if cost_state["action"] == "DENY":
        return await deny("BUDGET_EXCEEDED", {"cost": cost_state})

    # 4. RAG / prompt-injection guard.
    if req.rag_context:
        rag = check_rag_document_integrity(req.rag_context)
        if not rag.passed:
            return await deny(rag.reason, {"flagged": rag.flagged_items})

    # 5. Behaviour.
    anomaly = rt.behavior.observe(req.agent_id, req.intent, payload_bytes)

    # 6. Discovery.
    rt.graph.register(AgentEdge(agent_id=req.agent_id, llm_provider="gateway", tools=[req.intent], managed=True))

    # 7. Governor.
    attested = bool(rt.collector_key) and hmac.compare_digest(
        req.evidence_attestation, attest(req.args, rt.collector_key)
    )
    provenance = "collector:attested" if attested else "agent:asserted"
    governor = get_governor()
    policy = governor.find_policy(req.intent)
    facts = [
        Fact(type=k, value=v if isinstance(v, dict) else {"raw": v}, provenance=provenance)
        for k, v in req.args.items()
    ]
    bundle = EvidenceBundle(case_id=case_id, facts=facts)
    bundle.compute_hash()
    vault.append(VaultEventType.EVIDENCE_FIXED, case_id, {
        "bundle_hash": bundle.bundle_hash,
        "facts": [f.model_dump(mode="json") for f in facts],
    })
    decision = governor.govern(bundle, [], policy)
    verdict = decision.verdict.value
    rule = decision.matched_rule or "DEFAULT"
    extra: dict[str, Any] = {
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "evidence": provenance,
        "anomaly": {"is_anomalous": anomaly.is_anomalous, "score": anomaly.score, "reasons": anomaly.reasons},
        "cost": cost_state,
    }

    # 8. Guards can only tighten an ALLOW.
    if verdict == "ALLOW":
        reasons = []
        if not attested:
            reasons.append("UNATTESTED_EVIDENCE")
        if anomaly.is_anomalous:
            reasons.append("BEHAVIOR_ANOMALY")
        if cost_state["action"] == "ESCALATE":
            reasons.append("BUDGET_WARN")
        if reasons:
            verdict = "ESCALATE"
            rule = f"{rule}+" + "+".join(reasons)

    token = rt.tokens.issue(req.intent, req.args) if verdict == "ALLOW" else None
    return await _finalize(case_id, tenant, req, verdict, rule, token, extra)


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
        **(extra or {}),
    }
    signed = rt.signer.sign(record)
    get_vault().append(
        VaultEventType.DECISION,
        case_id,
        {**record, "ed25519_sig": signed.signature_b64, "ed25519_pub": signed.public_key_b64},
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
async def execute_with_token(req: ExecuteRequest) -> dict[str, Any]:
    """Run only with a one-shot capability token (TOCTOU and replay protection)."""
    rt = runtime()
    tok = CapabilityToken(
        token_id=req.token_id,
        action=req.action.strip().lower(),
        args_hash=req.args_hash,
        expires_at=req.expires_at,
        signature=req.signature,
    )
    ok, reason = rt.tokens.consume(tok, req.action, req.args)
    if not ok:
        raise HTTPException(status_code=403, detail=f"Execution refused: {reason}")
    try:
        get_vault().append(
            VaultEventType.EXECUTION_RESULT,
            req.case_id,
            {"agent_id": req.agent_id, "action": tok.action, "token_id": tok.token_id,
             "status": "EXECUTED_DRY_RUN"},
            claim=f"captoken:{tok.token_id}",
        )
    except ClaimTaken:
        raise HTTPException(status_code=403, detail="Execution refused: TOKEN_ALREADY_USED") from None
    # No real connector is wired on the runtime gateway: execution is a dry run.
    return {"status": "EXECUTED_DRY_RUN", "case_id": req.case_id, "action": tok.action}


# --- Read-only API: policies, logs, discovery, shadow replay ---


@app.get("/api/policies", dependencies=[Depends(require_api_key)])
async def list_policies() -> dict[str, Any]:
    gov = get_governor()
    return {
        pid: {"version": p.version, "scope": p.scope, "intents": p.intents, "sha256": p.sha256()}
        for pid, p in gov.policies.items()
    }


@app.get("/api/logs", dependencies=[Depends(require_api_key)])
async def view_logs(limit: int = 50) -> dict[str, Any]:
    vault = get_vault()
    limit = max(1, min(limit, 1000))
    entries = vault.all_entries()[-limit:]
    return {
        "chain_valid": vault.verify_chain(),
        "total": len(vault),
        "count": len(entries),
        "events": [e.model_dump(mode="json") for e in entries],
    }


@app.get("/api/discovery/graph", dependencies=[Depends(require_api_key)])
async def discovery_graph() -> dict[str, Any]:
    g = runtime().graph
    return {"agents": g.to_dict(), "shadow_agents": [a.agent_id for a in g.shadow_agents()]}


class ShadowReplayRequest(BaseModel):
    candidate_policy: dict[str, Any]


@app.post("/api/policies/shadow-replay", dependencies=[Depends(require_api_key)])
async def shadow_replay(req: ShadowReplayRequest) -> dict[str, Any]:
    """Replay a candidate policy over the vault's recorded cases; read-only."""
    import tempfile

    import yaml

    from audit.shadow_replay import shadow_replay as _replay
    from marshalix.governor.analyzer import PolicyError

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        yaml.safe_dump(req.candidate_policy, f, sort_keys=False, allow_unicode=True)
        path = f.name
    try:
        return _replay(get_vault(), path)
    except (PolicyError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"candidate policy rejected: {exc}") from None
    finally:
        os.unlink(path)
