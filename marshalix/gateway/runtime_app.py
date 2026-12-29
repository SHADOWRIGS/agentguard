"""Unified Runtime Gateway (Marshall X v0.2) — Inline Proxy + runtime guards.

Wraps the deterministic Governor with the inline controls the full-product map
calls for: rate limiting, agent cost budget, RAG/prompt-injection screening,
behavioural anomaly detection, agent discovery graph, Ed25519-signed decisions,
one-time capability tokens (TOCTOU/replay-safe execution), SIEM export and
alerting. Evidence and decisions are still written to the hash-chained Vault.
"""
from __future__ import annotations

import contextlib
import json
import os
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from marshalix.discovery.graph import AccessGraph, AgentEdge
from marshalix.gateway.auth import require_api_key
from marshalix.gateway.deps import get_governor, get_vault
from marshalix.governor.capability_tokens import CapabilityToken, CapabilityTokenIssuer
from marshalix.governor.shadow_replay import run_shadow_replay
from marshalix.models import EvidenceBundle, Fact, VaultEventType
from marshalix.notifications.dispatcher import send_alert
from marshalix.remediation.rag_integrity import check_rag_document_integrity
from marshalix.resilience.cost_guard import AgentCostGuard
from marshalix.resilience.rate_limiter import TenantRateLimiter
from marshalix.risk_engine.behavioral import BehavioralAnomalyDetector
from marshalix.vault.ed25519_signer import Ed25519VaultSigner
from marshalix.vault.siem_export import export_to_siem

# --- In-memory / singleton runtime guards ---
SIGNER = Ed25519VaultSigner()
TOKENS = CapabilityTokenIssuer(os.getenv("MARSHALIX_SIGNING_KEY", "dev-secret-change-me"))
RATE_LIMITER = TenantRateLimiter(rate_per_sec=10.0, capacity=20.0)
COST_GUARD = AgentCostGuard(max_budget_usd=float(os.getenv("MARSHALIX_AGENT_BUDGET_USD", "50.0")))
BEHAVIOR = BehavioralAnomalyDetector(window_size=100)
ACCESS_GRAPH = AccessGraph()

SIEM_URL = os.getenv("MARSHALIX_SIEM_URL", "")
ALERT_WEBHOOK = os.getenv("MARSHALIX_ALERT_WEBHOOK", "")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_vault()
    get_governor()
    yield


app = FastAPI(
    title="Marshalix / Marshall X — Unified Runtime Gateway",
    version="0.2.0",
    lifespan=lifespan,
)


class EvaluateRequest(BaseModel):
    tenant_id: str = "default"
    agent_id: str
    intent: str
    args: dict[str, Any] = Field(default_factory=dict)
    rag_context: str = ""
    estimated_cost_usd: float = 0.01


class ExecuteRequest(BaseModel):
    case_id: str
    agent_id: str
    action: str
    args: dict[str, Any]
    token_id: str
    args_hash: str
    expires_at: float
    signature: str


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "public_key_b64": SIGNER.public_key_b64}


@app.post("/v1/evaluate", dependencies=[Depends(require_api_key)])
async def evaluate(req: EvaluateRequest) -> dict[str, Any]:
    case_id = f"case_{uuid.uuid4().hex[:10]}"
    vault = get_vault()
    governor = get_governor()

    # 1. Rate limit
    rl_key = f"{req.tenant_id}:{req.agent_id}:{req.intent}"
    if not RATE_LIMITER.allow(rl_key):
        return await _finalize(vault, case_id, req, "DENY", "RATE_LIMIT_EXCEEDED", None)

    # 2. Cost guard
    cost_state = COST_GUARD.charge(req.agent_id, req.estimated_cost_usd)
    if cost_state["action"] == "DENY":
        return await _finalize(vault, case_id, req, "DENY", "BUDGET_EXCEEDED", None, extra={"cost": cost_state})

    # 3. RAG / prompt-injection guard
    if req.rag_context:
        rag_check = check_rag_document_integrity(req.rag_context)
        if not rag_check.passed:
            return await _finalize(
                vault, case_id, req, "DENY", rag_check.reason, None, extra={"flagged": rag_check.flagged_items}
            )

    # 4. Behavioural anomaly
    payload_bytes = len(json.dumps(req.args, default=str).encode("utf-8"))
    anomaly = BEHAVIOR.observe(req.agent_id, req.intent, payload_bytes)

    # 5. Discovery access graph (auto-register the agent)
    ACCESS_GRAPH.register(
        AgentEdge(agent_id=req.agent_id, llm_provider="gateway", tools=[req.intent], managed=True)
    )

    # 6. Policy store + deterministic Governor
    policy = governor.find_policy(req.intent)
    facts = [
        Fact(type=k, value=v if isinstance(v, dict) else {"raw": v}, provenance="gateway")
        for k, v in req.args.items()
    ]
    bundle = EvidenceBundle(case_id=case_id, facts=facts)
    bundle.compute_hash()
    vault.append(
        VaultEventType.EVIDENCE_FIXED,
        case_id,
        {"bundle_hash": bundle.bundle_hash, "facts": [f.model_dump(mode="json") for f in facts]},
    )

    decision = governor.govern(bundle, [], policy)
    verdict = decision.verdict.value
    rule = decision.matched_rule or "DEFAULT"

    # Escalate on anomaly or budget-warn even if the Governor allowed
    if verdict == "ALLOW" and (anomaly.is_anomalous or cost_state["action"] == "ESCALATE"):
        verdict = "ESCALATE"
        rule = f"{rule}+GUARD_ESCALATE"

    token = TOKENS.issue(req.intent, req.args) if verdict == "ALLOW" else None
    return await _finalize(
        vault, case_id, req, verdict, rule, token,
        extra={"anomaly": anomaly.__dict__, "cost": cost_state},
    )


async def _finalize(
    vault: Any,
    case_id: str,
    req: EvaluateRequest,
    verdict: str,
    matched_rule: str,
    token: CapabilityToken | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record = {
        "case_id": case_id,
        "tenant_id": req.tenant_id,
        "agent_id": req.agent_id,
        "intent": req.intent,
        "verdict": verdict,
        "matched_rule": matched_rule,
        **(extra or {}),
    }
    signed = SIGNER.sign(record)
    vault.append(
        VaultEventType.DECISION,
        case_id,
        {**record, "ed25519_sig": signed.signature_b64, "ed25519_pub": signed.public_key_b64},
    )

    if SIEM_URL:
        with contextlib.suppress(Exception):  # best-effort export; never block a decision
            await export_to_siem(SIEM_URL, record)

    if verdict in ("DENY", "ESCALATE") and ALERT_WEBHOOK:
        with contextlib.suppress(Exception):  # best-effort alert; never block a decision
            await send_alert(ALERT_WEBHOOK, f"{verdict}: {req.agent_id} -> {req.intent}", record)

    return {
        **record,
        "signature_b64": signed.signature_b64,
        "public_key_b64": signed.public_key_b64,
        "capability_token": token.__dict__ if token else None,
    }


@app.post("/v1/execute", dependencies=[Depends(require_api_key)])
async def execute_with_token(req: ExecuteRequest) -> dict[str, Any]:
    """Execute only against a one-time CapabilityToken (TOCTOU + replay safe)."""
    tok = CapabilityToken(
        token_id=req.token_id,
        action=req.action.strip().lower(),
        args_hash=req.args_hash,
        expires_at=req.expires_at,
        signature=req.signature,
    )
    ok, reason = TOKENS.consume(tok, req.action, req.args)
    if not ok:
        raise HTTPException(status_code=403, detail=f"Execution refused: {reason}")
    return {"status": "EXECUTED_DRY_RUN", "case_id": req.case_id, "action": req.action}


@app.get("/api/policies", dependencies=[Depends(require_api_key)])
async def list_policies() -> dict[str, Any]:
    gov = get_governor()
    return {
        pid: {"version": p.version, "scope": p.scope, "intents": p.intents}
        for pid, p in gov.policies.items()
    }


@app.get("/api/logs", dependencies=[Depends(require_api_key)])
async def view_logs(limit: int = 50) -> dict[str, Any]:
    vault = get_vault()
    entries = vault.all_entries()[-limit:]
    return {
        "chain_valid": vault.verify_chain(),
        "count": len(entries),
        "events": [e.model_dump(mode="json") for e in entries],
    }


@app.get("/api/discovery/graph", dependencies=[Depends(require_api_key)])
async def discovery_graph() -> dict[str, Any]:
    return {"agents": ACCESS_GRAPH.to_dict()}


@app.post("/api/policies/shadow-replay", dependencies=[Depends(require_api_key)])
async def shadow_replay(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Replay historical cases to preview a candidate policy's verdict changes."""
    report = run_shadow_replay(
        historical_cases=cases,
        current_eval=lambda c: c.get("old_verdict", "ESCALATE"),
        candidate_eval=lambda c: c.get("new_verdict", c.get("old_verdict", "ESCALATE")),
    )
    return report.__dict__
