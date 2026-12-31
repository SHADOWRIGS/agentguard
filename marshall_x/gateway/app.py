"""FastAPI gateway — main API for Marshall X."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from marshall_x.config import get_settings
from marshall_x.debate.orchestrator import debate_degraded
from marshall_x.evidence.collector import bundle_is_trusted, redact_pii
from marshall_x.gateway import approvals
from marshall_x.gateway.agent_identity import (
    AGENT_ID_HEADER,
    AGENT_SIG_HEADER,
    assert_intent_allowed,
    verify_agent,
)
from marshall_x.gateway.auth import (
    caller_tenant,
    require_api_key,
    require_approver,
    require_confirmer,
    require_console_login,
    require_principal,
)
from marshall_x.gateway.deps import (
    get_debate,
    get_evidence,
    get_executor,
    get_governor,
    get_vault,
)
from marshall_x.gateway.replay_guard import ReplayCache, ReplayInFlight
from marshall_x.gateway.reviewer_keys import ReviewerKeyRegistry
from marshall_x.gateway.validation import InputTooLargeError, validate_case_input
from marshall_x.models import (
    ActionPlan,
    Case,
    DebateOutput,
    Decision,
    EvidenceBundle,
    VaultEventType,
    Verdict,
)

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Marshall X",
    description="Runtime governance for AI agents: prove every decision.",
    version="0.1.0",
)

_AUTH = [Depends(require_api_key)]
_CONSOLE = [Depends(require_console_login)]


@app.middleware("http")
async def refuse_other_sites(request: Request, call_next):
    """The browser attaches the console login to any request for this address, so a page on
    another site must not be able to answer an approval or press the emergency stop."""
    origin = request.headers.get("sec-fetch-site", "none")
    if request.method not in ("GET", "HEAD") and origin not in ("same-origin", "none"):
        return JSONResponse({"detail": "Requests from other sites are refused"}, status_code=403)
    return await call_next(request)


def _signing_key() -> bytes:
    return get_settings().signing_key.encode()

_CONSOLE_DIR = Path(__file__).resolve().parent.parent / "console" / "static"
_CONSOLE_HEADERS = {
    # Case data comes from agents. Even if it reached the page as markup, nothing in it could run.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _reviewer_registry() -> ReviewerKeyRegistry:
    """Per-reviewer Ed25519 keys from config (empty = HMAC fallback for all)."""
    return ReviewerKeyRegistry.from_mapping(get_settings().reviewer_keys)


# --- Request / Response schemas ---

class CaseRequest(BaseModel):
    intent: str
    input: dict[str, Any] = Field(default_factory=dict)
    # Accepted for back-compat but NOT trusted: the tenant is bound to the
    # caller's key (MARSHALL_X_TENANT_KEYS). Without tenant keys every case is
    # "default"; this field never selects another tenant's namespace.
    tenant_id: str = "default"


class CaseResponse(BaseModel):
    case_id: str
    verdict: str
    matched_rule: str
    vault_ref: str
    execution_status: str
    dry_run: bool
    # Set when this request repeated an earlier identical signed request: the
    # earlier result is returned and nothing executed again.
    replay_of: str | None = None
    # STEER: what the agent should change before it asks again. CONFIRM: the question
    # the person it acts for answers at POST /api/confirmations/{case_id}.
    guidance: str = ""


class CaseSummary(BaseModel):
    case_id: str
    intent: str
    verdict: str
    created_at: str
    tenant_id: str
    matched_rule: str = ""
    policy_id: str = ""
    agent_id: str = ""
    # What people did with it: "", "waiting", "first_approval", "approved" or "refused".
    human: str = ""


# --- API Endpoints ---

@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "marshall_x"}


@app.post("/api/cases", response_model=CaseResponse)
async def create_case_api(
    req: CaseRequest,
    request: Request,
    principal: str = Depends(require_principal),
    tenant: str | None = Depends(caller_tenant),
) -> CaseResponse:
    # Agent identity (pre-policy): authenticate the agent behind this case and
    # check it is allowed this intent BEFORE any evidence/debate/policy runs. The
    # signature is over the RAW request body, so intent/input cannot be altered
    # in flight. No-op unless MARSHALL_X_AGENT_KEYS is configured.
    settings = get_settings()
    raw_body = await request.body()
    agent_id = verify_agent(
        settings,
        request.headers.get(AGENT_ID_HEADER),
        request.headers.get(AGENT_SIG_HEADER),
        raw_body,
    )
    assert_intent_allowed(settings, agent_id, req.intent)
    # H7 / anti-spoof: the tenant is the one cryptographically bound to the
    # caller's key, never a value from the request body. When tenant scoping is
    # off (no MARSHALL_X_TENANT_KEYS) there is no key→tenant binding to trust, so
    # every case lands in the single "default" namespace and the body's
    # tenant_id is ignored. Real multi-tenant isolation requires tenant keys.
    tenant_id = tenant if tenant is not None else "default"

    async def work() -> CaseResponse:
        return await _process_case(
            req.intent, req.input, tenant_id, submitted_by=principal, agent_id=agent_id
        )

    cache = _replay_cache(settings) if agent_id is not None else None
    if cache is None:
        return await work()
    try:
        result, is_replay = await cache.run_once(
            ReplayCache.key(tenant_id, agent_id, raw_body), work
        )
    except ReplayInFlight:
        raise HTTPException(
            status_code=409,
            detail="the same signed request is already being processed",
        ) from None
    if is_replay:
        logger.warning("agent %s: replayed signed request for case %s — not re-executed",
                       agent_id, result.case_id)
        return result.model_copy(update={"replay_of": result.case_id,
                                         "execution_status": "replay_not_executed"})
    return result


_REPLAY: ReplayCache | None = None


def _replay_cache(settings) -> ReplayCache | None:
    global _REPLAY
    if settings.replay_window_seconds <= 0:
        return None
    if _REPLAY is None or _REPLAY.window != settings.replay_window_seconds:
        # Kept beside a durable vault so a restart or a second replica does not
        # forget which signed bodies were already processed (SEC-03).
        durable = settings.vault_path not in ("", ":memory:")
        _REPLAY = ReplayCache(
            settings.replay_window_seconds,
            path=settings.vault_path + ".replay" if durable else None,
            encode=lambda r: r.model_dump_json(),
            decode=CaseResponse.model_validate_json,
        )
    return _REPLAY


@app.get("/api/cases", dependencies=_AUTH)
async def list_cases_api(tenant: str | None = Depends(caller_tenant)) -> list[CaseSummary]:
    vault = get_vault()
    cases: dict[str, CaseSummary] = {}
    for entry in vault.all_entries():
        if entry.event_type == VaultEventType.CASE_OPENED:
            payload = entry.payload
            # H7: a scoped caller only sees their own tenant's cases.
            if tenant is not None and payload.get("tenant_id", "default") != tenant:
                continue
            cases[entry.case_id] = CaseSummary(
                case_id=entry.case_id,
                intent=payload.get("intent", ""),
                verdict="PENDING",
                created_at=entry.timestamp.isoformat(),
                tenant_id=payload.get("tenant_id", "default"),
                agent_id=payload.get("agent_id") or "",
            )
        elif entry.case_id not in cases:
            continue
        elif entry.event_type == VaultEventType.DECISION:
            case = cases[entry.case_id]
            case.verdict = entry.payload.get("verdict", "UNKNOWN")
            case.matched_rule = entry.payload.get("matched_rule", "")
            case.policy_id = entry.payload.get("policy_id", "")
            if case.verdict == Verdict.ESCALATE.value:
                case.human = "waiting"
        elif entry.event_type == VaultEventType.HUMAN_OVERRIDE:
            if entry.payload.get("stage") == "first_approval":
                cases[entry.case_id].human = "first_approval"
            else:
                cases[entry.case_id].human = "approved" if entry.payload.get("approved") else "refused"
    return list(cases.values())


@app.get("/api/cases/{case_id}", dependencies=_AUTH)
async def get_case_api(
    case_id: str, tenant: str | None = Depends(caller_tenant)
) -> dict[str, Any]:
    vault = get_vault()
    entries = vault.get_by_case(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    _require_case_in_tenant(entries, tenant)
    return {
        "case_id": case_id,
        "timeline": [e.model_dump(mode="json") for e in entries],
    }


@app.post("/api/cases/{case_id}/replay", dependencies=_AUTH)
async def replay_case_api(
    case_id: str, tenant: str | None = Depends(caller_tenant)
) -> dict[str, Any]:
    _require_case_in_tenant(get_vault().get_by_case(case_id), tenant)
    return _replay(case_id)


@app.get("/api/cases/{case_id}/export", dependencies=_AUTH)
async def export_case_api(
    case_id: str, tenant: str | None = Depends(caller_tenant)
) -> JSONResponse:
    _require_case_in_tenant(get_vault().get_by_case(case_id), tenant)
    return _export(case_id)


@app.get("/api/cases/{case_id}/export.pdf", dependencies=_AUTH)
async def export_case_pdf(
    case_id: str, tenant: str | None = Depends(caller_tenant)
) -> Response:
    vault = get_vault()
    entries = vault.get_by_case(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    _require_case_in_tenant(entries, tenant)
    from marshall_x.vault.pdf_export import case_pdf
    pdf = case_pdf(vault, case_id)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="marshall_x_case_{case_id}.pdf"'},
    )


# --- Human-approval queue (ESCALATE) ---

class ApprovalRequest(BaseModel):
    approved: bool
    note: str = ""
    # `reviewer` is ignored if sent: the reviewer identity comes from the
    # authenticated principal, never from the request body (C3 / audit F-03).
    reviewer: str = ""
    # Reviewer's own Ed25519 signature over approvals.approval_statement(...),
    # made on their device (SEC-05). Required for approvals when
    # MARSHALL_X_REVIEWER_PUBLIC_KEYS is configured.
    client_signature: str = ""


@app.get("/api/approvals", dependencies=_AUTH)
async def list_approvals_api(tenant: str | None = Depends(caller_tenant)) -> list[dict[str, Any]]:
    vault = get_vault()
    settings = get_settings()
    pending = approvals.list_pending(vault, settings.approval_sla_seconds, _signing_key(),
                                     confirm_ttl_seconds=settings.confirm_ttl_seconds)
    if tenant is None:
        return pending
    # H7: the queue carries evidence, so a scoped caller only sees their own tenant's.
    return [p for p in pending if _case_tenant(vault.get_by_case(p["case_id"])) == tenant]


@app.post("/api/approvals/{case_id}")
async def resolve_approval_api(
    case_id: str,
    req: ApprovalRequest,
    reviewer: str = Depends(require_approver),
    tenant: str | None = Depends(caller_tenant),
) -> dict[str, Any]:
    # H7 tenant isolation: an approver may only resolve cases in their OWN
    # tenant — otherwise an approver key from one tenant could answer another
    # tenant's escalation. 404 (not 403) so a cross-tenant case id does not leak
    # that it exists. When scoping is off (no MARSHALL_X_TENANT_KEYS) tenant is
    # None and this is a no-op (single-tenant / dev), as elsewhere.
    if tenant is not None and approvals.case_tenant(get_vault(), case_id) != tenant:
        raise HTTPException(status_code=404, detail="case not found")
    result = await approvals.resolve(
        get_vault(),
        get_governor(),
        get_executor(),
        case_id,
        approved=req.approved,
        reviewer=reviewer,
        note=req.note,
        signing_key=_signing_key(),
        sla_seconds=get_settings().approval_sla_seconds,
        dual_approval_intents=get_settings().dual_approval_intents,
        reviewer_registry=_reviewer_registry(),
        client_signature=req.client_signature,
        reviewer_public_keys=get_settings().reviewer_public_keys,
        confirm_ttl_seconds=get_settings().confirm_ttl_seconds,
    )
    if "error" in result:
        raise HTTPException(status_code=409, detail=result["error"])
    return result


@app.post("/api/confirmations/{case_id}")
async def confirm_case_api(
    case_id: str,
    req: ApprovalRequest,
    confirmer: str = Depends(require_confirmer),
    tenant: str | None = Depends(caller_tenant),
) -> dict[str, Any]:
    """The person an agent acts for confirms (or refuses) a CONFIRM plan.

    Same checks as an approval (tenant, submitter may not confirm, deny and steer
    rules re-checked on the frozen evidence, dual control where configured), but it
    only answers CONFIRM cases and expires after MARSHALL_X_CONFIRM_TTL_SECONDS."""
    if tenant is not None and approvals.case_tenant(get_vault(), case_id) != tenant:
        raise HTTPException(status_code=404, detail="case not found")
    settings = get_settings()
    result = await approvals.resolve(
        get_vault(),
        get_governor(),
        get_executor(),
        case_id,
        approved=req.approved,
        reviewer=confirmer,
        note=req.note,
        signing_key=_signing_key(),
        sla_seconds=settings.approval_sla_seconds,
        dual_approval_intents=settings.dual_approval_intents,
        reviewer_registry=_reviewer_registry(),
        client_signature=req.client_signature,
        reviewer_public_keys=get_settings().reviewer_public_keys,
        confirm_only=True,
        confirm_ttl_seconds=settings.confirm_ttl_seconds,
    )
    if "error" in result:
        raise HTTPException(status_code=409, detail=result["error"])
    return result


# --- Journal and inventory (read-only, used by the console) ---

@app.get("/api/journal", dependencies=_AUTH)
async def journal_api(
    limit: int = Query(default=100, ge=1, le=500),
    tenant: str | None = Depends(caller_tenant),
) -> list[dict[str, Any]]:
    """Latest vault records, newest first, without their payloads."""
    entries = get_vault().all_entries()
    if tenant is not None:
        own = {
            e.case_id for e in entries
            if e.event_type == VaultEventType.CASE_OPENED and e.payload.get("tenant_id", "default") == tenant
        }
        entries = [e for e in entries if e.case_id in own]
    return [e.model_dump(mode="json", exclude={"payload"}) for e in reversed(entries[-limit:])]


@app.get("/api/journal/verify", dependencies=_AUTH)
async def verify_journal_api(tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Recompute every hash in the vault and compare the end with the checkpoint."""
    vault = get_vault()
    result: dict[str, Any] = {"valid": vault.verify_chain()}
    if tenant is None:  # the size and head of a shared vault are not one tenant's business
        result |= {"records": len(vault), "head": vault.last_hash()}
    return result


@app.post("/api/journal/anchor")
async def anchor_journal_api(_who: str = Depends(require_approver)) -> dict[str, Any]:
    """Publish a checkpoint (count, last hash, Merkle root) to the configured
    external anchor (MARSHALL_X_ANCHOR_PROVIDER) and record the receipt."""
    from marshall_x.vault.anchor import anchor_now, build_anchor_provider

    prov = build_anchor_provider()
    if prov is None:
        raise HTTPException(status_code=409, detail="no external anchor configured (MARSHALL_X_ANCHOR_PROVIDER)")
    return anchor_now(get_vault(), prov)


@app.get("/api/journal/anchors", dependencies=_AUTH)
async def verify_anchors_api(tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Re-check every recorded anchor against today's chain and the outside anchor."""
    from marshall_x.vault.anchor import build_anchor_provider, verify_anchors

    if tenant is not None:
        raise HTTPException(status_code=403, detail="anchors cover the whole journal")
    return verify_anchors(get_vault(), build_anchor_provider())


@app.get("/api/shadow-scan", dependencies=_AUTH)
async def shadow_scan_api(
    hours: float = Query(default=48, gt=0, le=24 * 31),
    tenant_id: str = Query(default="default", max_length=64),
    tenant: str | None = Depends(caller_tenant),
) -> dict[str, Any]:
    """What shadow-mode calls would have been blocked (48-hour Shadow Scan)."""
    from marshall_x.discovery.shadow_scan import run_shadow_scan, to_markdown

    tid = tenant if tenant is not None else tenant_id  # a scoped key sees only its tenant
    s = run_shadow_scan(get_vault(), tid, hours=hours)
    return {**s.to_dict(), "markdown": to_markdown(s)}


@app.get("/api/inventory", dependencies=_AUTH)
async def inventory_api(tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """The agent inventory written by the discovery module, if one is configured."""
    path = get_settings().inventory_path
    if not path or tenant is not None:  # the inventory covers the whole company
        return {"available": False}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return {"available": True, "agents": data["agents"], "coverage": data["coverage"]}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        logger.warning("inventory %s cannot be read: %s", path, exc)
        raise HTTPException(status_code=500, detail="The agent inventory file cannot be read") from exc


@app.get("/api/agent-cards", dependencies=_AUTH)
async def agent_cards_api(tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Agent passports: each owner's card next to what the gateway permits, what discovery
    saw and what the agent asked for in the vault. Company-wide, so not for scoped keys."""
    from collections import Counter

    from marshall_x.discovery.card import check_cards, load_cards, used_intents
    from marshall_x.discovery.models import Inventory

    settings = get_settings()
    if not settings.agent_cards_path or tenant is not None:
        return {"available": False}
    try:
        cards = load_cards(Path(settings.agent_cards_path))
    except (OSError, ValueError) as exc:
        # Fail closed: a guessed or partial card list would hide a mismatch.
        logger.warning("agent cards %s cannot be read: %s", settings.agent_cards_path, exc)
        raise HTTPException(status_code=500, detail="The agent card file cannot be read") from exc
    inventory = None
    if settings.inventory_path:
        try:
            inventory = Inventory.model_validate_json(Path(settings.inventory_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning("inventory %s cannot be read for cards: %s", settings.inventory_path, exc)
            raise HTTPException(status_code=500, detail="The agent inventory file cannot be read") from exc
    permitted = {a: list(i) for a, i in settings.agent_intents.items()} if settings.agent_intents else None
    used: dict[str, Counter] = used_intents(get_vault().all_entries())
    report = check_cards(cards, inventory, permitted, used)
    return {"available": True, **report.model_dump(mode="json")}


# --- Overview and signature check (used by the console) ---

def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))]


@app.get("/api/overview", dependencies=_AUTH)
async def overview_api(tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """One screen for the operator: counts, what waits and for how long, which rules
    stop agents most, how fast decisions are made. Read-only and tenant-scoped."""
    vault = get_vault()
    entries = vault.all_entries()
    opened: dict[str, Any] = {}
    first_decision: dict[str, Any] = {}
    last: dict[str, dict[str, Any]] = {}
    human: dict[str, str] = {}
    for e in entries:
        if e.event_type == VaultEventType.CASE_OPENED:
            if tenant is None or e.payload.get("tenant_id", "default") == tenant:
                opened[e.case_id] = e
        elif e.case_id not in opened:
            continue
        elif e.event_type == VaultEventType.DECISION:
            first_decision.setdefault(e.case_id, e)
            last[e.case_id] = e.payload
        elif e.event_type == VaultEventType.HUMAN_OVERRIDE:
            human[e.case_id] = e.payload.get("stage") or ("approved" if e.payload.get("approved") else "refused")

    counts = {"total": len(opened), "allowed": 0, "denied": 0, "waiting": 0}
    rules: dict[str, int] = {}
    agents: dict[str, int] = {}
    for case_id, entry in opened.items():
        verdict = last.get(case_id, {}).get("verdict", "PENDING")
        h = human.get(case_id, "")
        if h == "refused" or (verdict == Verdict.DENY.value and not h):
            counts["denied"] += 1
        elif h == "approved" or (verdict == Verdict.ALLOW.value and not h):
            counts["allowed"] += 1
        else:
            counts["waiting"] += 1
        if verdict != Verdict.ALLOW.value and case_id in last:
            rule = last[case_id].get("matched_rule") or "default"
            rules[rule] = rules.get(rule, 0) + 1
            agent = entry.payload.get("agent_id") or ""
            if agent:
                agents[agent] = agents.get(agent, 0) + 1

    millis = [
        (first_decision[c].timestamp - opened[c].timestamp).total_seconds() * 1000
        for c in first_decision
    ]
    pending = approvals.list_pending(vault, get_settings().approval_sla_seconds, _signing_key())
    pending = [p for p in pending if p["case_id"] in opened]
    deadlines = sorted(p["deadline"] for p in pending if p.get("deadline"))
    from datetime import UTC, datetime
    now = datetime.now(UTC).isoformat()
    top = lambda d: [{"name": k, "count": v} for k, v in sorted(d.items(), key=lambda kv: -kv[1])[:5]]
    return {
        "counts": counts,
        "waiting": {
            "count": len(pending),
            "overdue": sum(1 for d in deadlines if d < now),
            "next_deadline": next((d for d in deadlines if d >= now), None),
        },
        "top_rules": top(rules),
        "top_agents": top(agents),
        "decision_ms": {"p50": _percentile(millis, 0.5), "p95": _percentile(millis, 0.95), "n": len(millis)},
        "kill_switch": approvals.kill_switch_active(vault),
    }


@app.get("/api/cases/{case_id}/signature", dependencies=_AUTH)
async def verify_case_signature_api(case_id: str, tenant: str | None = Depends(caller_tenant)) -> dict[str, Any]:
    """Re-check every signed decision of a case against this server's TRUSTED key
    (never the public key written in the record). Tells the operator whether the
    record still says exactly what was signed: verdict, tools, plan, evidence, policy."""
    from datetime import datetime as _dt

    from marshall_x.governor.sign import verify_signature

    entries = get_vault().get_by_case(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    _require_case_in_tenant(entries, tenant)
    key = get_executor().signing_key
    results = []
    for e in entries:
        if e.event_type != VaultEventType.DECISION:
            continue
        p = e.payload
        try:
            decision = Decision(
                decision_id=p["decision_id"], case_id=case_id,
                policy_id=p.get("policy_id", ""), policy_version=p.get("policy_version", 0),
                verdict=Verdict(p["verdict"]), matched_rule=p.get("matched_rule", ""),
                allowed_tools=p.get("allowed_tools", []),
                action_plan=ActionPlan(**(p.get("action_plan") or {})),
                signature=p.get("signature", ""), sig_algo=p.get("sig_algo", ""),
                public_key=p.get("public_key", ""),
                evidence_bundle_hash=p.get("evidence_bundle_hash", ""),
                policy_sha256=p.get("policy_sha256", ""),
                expires_at=_dt.fromisoformat(p["expires_at"]) if p.get("expires_at") else None,
            )
            valid = verify_signature(decision, key)
        except (KeyError, ValueError, TypeError):
            valid = False
        results.append({
            "entry_hash": e.entry_hash, "verdict": p.get("verdict"),
            "sig_algo": p.get("sig_algo") or "hmac", "valid": valid,
        })
    return {"case_id": case_id, "decisions": results,
            "valid": bool(results) and all(r["valid"] for r in results)}


# --- Agent activity, behaviour drift and policies (used by the console) ---

_DRIFT_WINDOW = 20         # latest decisions per agent compared with everything before
_DRIFT_STOP_RATE = 0.25    # rise in the share of stopped actions that counts as drift


def _top(d: dict[str, int]) -> list[dict[str, Any]]:
    return [{"name": k, "count": v} for k, v in sorted(d.items(), key=lambda kv: -kv[1])[:5]]


def _outcome(verdict: str, human: str) -> str:
    if human == "refused" or (verdict == Verdict.DENY.value and not human):
        return "denied"
    if human == "approved" or (verdict == Verdict.ALLOW.value and not human):
        return "allowed"
    return "waiting"


def _cases_by_agent(tenant: str | None) -> dict[str, list[dict[str, Any]]]:
    """Every case of every agent, oldest first, with what was decided on it."""
    cases: dict[str, dict[str, Any]] = {}
    for e in get_vault().all_entries():
        if e.event_type == VaultEventType.CASE_OPENED:
            if tenant is None or e.payload.get("tenant_id", "default") == tenant:
                cases[e.case_id] = {"agent": e.payload.get("agent_id") or "", "intent": e.payload.get("intent", ""),
                                    "at": e.timestamp.isoformat(), "verdict": "PENDING", "rule": "", "tools": [], "human": ""}
        elif e.case_id not in cases:
            continue
        elif e.event_type == VaultEventType.DECISION and "first_rule" not in cases[e.case_id]:
            c = cases[e.case_id]
            c.update(verdict=e.payload.get("verdict", ""), rule=e.payload.get("matched_rule", ""), first_rule=True,
                     tools=[s.get("tool", "") for s in (e.payload.get("action_plan") or {}).get("steps", [])])
        elif e.event_type == VaultEventType.HUMAN_OVERRIDE:
            stage = e.payload.get("stage")
            cases[e.case_id]["human"] = stage or ("approved" if e.payload.get("approved") else "refused")
    by_agent: dict[str, list[dict[str, Any]]] = {}
    for c in cases.values():
        by_agent.setdefault(c["agent"], []).append(c)
    return by_agent


def _drift(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministic, explainable drift signals: the agent's latest decisions against
    its own earlier ones. Nothing here blocks anything; it tells a person where to look."""
    if len(history) < 2 * _DRIFT_WINDOW:
        return []
    before, recent = history[:-_DRIFT_WINDOW], history[-_DRIFT_WINDOW:]
    out: list[dict[str, Any]] = []
    seen_intents = {c["intent"] for c in before}
    new_intents = sorted({c["intent"] for c in recent} - seen_intents)
    if new_intents:
        out.append({"kind": "new_intent", "items": new_intents})
    seen_tools = {t for c in before for t in c["tools"]}
    new_tools = sorted({t for c in recent for t in c["tools"]} - seen_tools - {""})
    if new_tools:
        out.append({"kind": "new_tool", "items": new_tools})

    def stopped(cs: list[dict[str, Any]]) -> float:
        return sum(1 for c in cs if c["verdict"] != Verdict.ALLOW.value) / len(cs)

    was, now = stopped(before), stopped(recent)
    if now - was >= _DRIFT_STOP_RATE:
        out.append({"kind": "stop_rate_up", "before": round(was, 2), "now": round(now, 2)})
    return out


@app.get("/api/activity", dependencies=_AUTH)
async def activity_api(tenant: str | None = Depends(caller_tenant)) -> list[dict[str, Any]]:
    """What each agent asked for and what happened, plus behaviour drift."""
    out = []
    for agent, history in _cases_by_agent(tenant).items():
        counts = {"allowed": 0, "denied": 0, "waiting": 0}
        intents: dict[str, int] = {}
        rules: dict[str, int] = {}
        for c in history:
            counts[_outcome(c["verdict"], c["human"])] += 1
            intents[c["intent"]] = intents.get(c["intent"], 0) + 1
            if c["verdict"] != Verdict.ALLOW.value and c["rule"]:
                rules[c["rule"]] = rules.get(c["rule"], 0) + 1
        out.append({
            "agent_id": agent, "cases": len(history), **counts,
            "first_seen": history[0]["at"], "last_seen": history[-1]["at"],
            "intents": _top(intents), "stopped_by": _top(rules),
            "tools": sorted({t for c in history for t in c["tools"] if t}),
            "drift": _drift(history),
        })
    return sorted(out, key=lambda a: (not a["drift"], -a["cases"]))


@app.get("/api/policies", dependencies=_AUTH)
async def policies_api(tenant: str | None = Depends(caller_tenant)) -> list[dict[str, Any]]:
    """Loaded policies, their mode and rules, and how often each rule decided a case."""
    counts: dict[tuple[str, str], int] = {}
    own = None if tenant is None else {
        e.case_id for e in get_vault().all_entries()
        if e.event_type == VaultEventType.CASE_OPENED and e.payload.get("tenant_id", "default") == tenant
    }
    for e in get_vault().all_entries():
        if e.event_type == VaultEventType.DECISION and (own is None or e.case_id in own):
            key = (e.payload.get("policy_id", ""), str(e.payload.get("matched_rule", "")).removeprefix("mode_confirm:"))
            counts[key] = counts.get(key, 0) + 1
    def rules(pid: str, kind: str, items: list) -> list[dict[str, Any]]:
        return [{"id": r.id, "kind": kind, "description": r.description, "when": r.when,
                 "decided": counts.get((pid, r.id), 0)} for r in items]

    out = []
    for policy in get_governor().policies.values():
        out.append({
            "policy_id": policy.policy_id, "version": policy.version, "scope": policy.scope,
            "mode": policy.mode, "guide_to": policy.guide_to,
            "default": policy.default, "escalate_to": policy.escalate_to,
            "required_evidence": policy.required_evidence,
            "rules": rules(policy.policy_id, "deny", policy.deny_if) + rules(policy.policy_id, "allow", policy.allow_if),
            "fallthrough": counts.get((policy.policy_id, "no_rule_matched"), 0),
        })
    return out


class PolicyEdit(BaseModel):
    yaml: str = Field(max_length=64 * 1024)
    note: str = Field(default="", max_length=500)


@app.get("/api/policies/{policy_id}", dependencies=_AUTH)
async def policy_detail_api(policy_id: str) -> dict[str, Any]:
    """Current YAML of one policy and every published version (newest last)."""
    from marshall_x.governor import policy_store

    gov = get_governor()
    if policy_id not in gov.policies:
        raise HTTPException(status_code=404, detail="Policy not found")
    p = gov.policies[policy_id]
    return {"policy_id": policy_id, "version": p.version, "sha256": p.sha256(),
            "yaml": policy_store.current_yaml(gov, get_vault(), policy_id),
            "history": policy_store.history(get_vault(), policy_id)}


@app.get("/api/policies/{policy_id}/export", dependencies=_AUTH)
async def policy_export_api(policy_id: str, format: str = "rego") -> dict[str, Any]:
    """The policy as OPA/Rego (v1) or Cedar text. Marshall X stays the decision point."""
    from marshall_x.governor.interop import to_cedar, to_rego

    policy = get_governor().policies.get(policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="unknown policy")
    if format == "rego":
        return {"policy_id": policy_id, "format": "rego", "text": to_rego(policy), "unsupported": []}
    if format == "cedar":
        text, unsupported = to_cedar(policy)
        return {"policy_id": policy_id, "format": "cedar", "text": text, "unsupported": unsupported}
    raise HTTPException(status_code=400, detail="format must be rego or cedar")


class PolicyImport(BaseModel):
    format: str = Field(pattern="^(rego|cedar)$")
    text: str = Field(min_length=1, max_length=200_000)
    policy_id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    escalate_to: str = ""
    default: str = Field(default="escalate", pattern="^(escalate|deny)$")


@app.post("/api/policies/import", dependencies=_AUTH)
async def policy_import_api(req: PolicyImport) -> dict[str, Any]:
    """Rego or Cedar -> Marshall X YAML plus the analyzer's findings. Nothing is
    applied: the result goes through validate and an approver's publish."""
    import yaml as _yaml

    from marshall_x.governor.analyzer import analyze_policy
    from marshall_x.governor.interop import InteropError, from_cedar, from_rego, policy_from_dict

    try:
        fn = from_rego if req.format == "rego" else from_cedar
        d = fn(req.text, req.policy_id, escalate_to=req.escalate_to, default=req.default)
    except (InteropError, ValueError, SyntaxError) as exc:
        raise HTTPException(status_code=422, detail=f"cannot import: {str(exc)[:300]}") from None
    issues = analyze_policy(policy_from_dict(d))
    return {"policy_id": req.policy_id, "yaml": _yaml.safe_dump(d, sort_keys=False, allow_unicode=True),
            "issues": [{"code": i.code, "severity": i.severity, "message": i.message} for i in issues]}


@app.post("/api/policies/{policy_id}/validate", dependencies=_AUTH)
async def policy_validate_api(policy_id: str, req: PolicyEdit) -> dict[str, Any]:
    """Analyzer + dry-run diff over the vault's history. Changes nothing."""
    from marshall_x.governor import policy_store

    try:
        return policy_store.validate(get_governor(), get_vault(), policy_id, req.yaml)
    except policy_store.PolicyChangeRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:500]) from None


@app.post("/api/policies/{policy_id}/publish")
async def policy_publish_api(policy_id: str, req: PolicyEdit,
                             publisher: str = Depends(require_approver)) -> dict[str, Any]:
    """Publish the next version. Approvers only; recorded in the vault first."""
    from marshall_x.governor import policy_store
    from marshall_x.vault.store import ClaimTaken

    try:
        return policy_store.publish(get_governor(), get_vault(), policy_id, req.yaml,
                                    publisher=publisher, note=req.note)
    except policy_store.PolicyChangeRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:500]) from None
    except ClaimTaken:
        raise HTTPException(status_code=409, detail="this version was already published") from None


# --- Emergency stop and console ---

class KillSwitchRequest(BaseModel):
    # `operator` is a human-readable note only; the operator of record is the
    # AUTHENTICATED approver identity, never a name taken from the request body.
    operator: str = ""
    reason: str = ""


@app.post("/api/kill-switch")
async def kill_switch_api(
    req: KillSwitchRequest, operator: str = Depends(require_approver)
) -> dict[str, Any]:
    # Role gate (Strix finding): engaging the emergency stop is an operator
    # action, not something any API-key holder may trigger — it can deny every
    # pending escalation (availability impact). Require an approver key.
    return approvals.engage_kill_switch(
        get_vault(), _signing_key(), operator, req.reason,
        reviewer_registry=_reviewer_registry(),
    )


@app.post("/api/kill-switch/release")
async def kill_switch_release_api(
    req: KillSwitchRequest, operator: str = Depends(require_approver)
) -> dict[str, Any]:
    # Releasing the stop is equally privileged: a low-privilege key must not be
    # able to undo an operator's emergency stop.
    return approvals.release_kill_switch(
        get_vault(), _signing_key(), operator, req.reason,
        reviewer_registry=_reviewer_registry(),
    )


@app.get("/api/kill-switch", dependencies=_AUTH)
async def kill_switch_status_api() -> dict[str, Any]:
    return {"active": approvals.kill_switch_active(get_vault())}


@app.get("/", response_class=FileResponse, dependencies=_CONSOLE)
async def console() -> FileResponse:
    return FileResponse(_CONSOLE_DIR / "index.html", headers=_CONSOLE_HEADERS)


# Links to the old pages keep working: the case id is checked before it goes into a URL.
@app.get("/cases/{case_id}", dependencies=_CONSOLE)
async def case_link(case_id: str) -> RedirectResponse:
    if not get_vault().get_by_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    return RedirectResponse(url=f"/#case-{quote(case_id, safe='')}", status_code=307)


# Scripts, styles and the logo only: no data, so no login.
app.mount("/console", StaticFiles(directory=_CONSOLE_DIR), name="console")


def _mount_runtime_gateway() -> None:
    """Serve the unified runtime gateway (/v1/evaluate, /v1/execute, logs,
    discovery graph, shadow replay) from this same process, so an agent, the
    console and the export all see one vault. Paths this app already serves
    (/api/health, /api/policies) keep this app's handler."""
    from fastapi.routing import APIRoute

    from marshall_x.gateway import runtime_app
    from marshall_x.integrations.middleware import integration_router

    taken = {(r.path, tuple(sorted(getattr(r, "methods", None) or ()))) for r in app.router.routes}
    for route in runtime_app.app.router.routes:
        if isinstance(route, APIRoute) and (route.path, tuple(sorted(route.methods))) not in taken:
            app.router.routes.append(route)
    app.include_router(integration_router())


_mount_runtime_gateway()


# --- Internal helpers ---

def _case_tenant(entries: list) -> str:
    """The tenant a case belongs to, read from its CASE_OPENED record."""
    for e in entries:
        if e.event_type == VaultEventType.CASE_OPENED:
            return e.payload.get("tenant_id", "default")
    return "default"


def _require_case_in_tenant(entries: list, tenant: str | None) -> None:
    """Tenant isolation (H7): a scoped caller may only touch cases of their own
    tenant. A mismatch is a 404 (not 403) so a scoped caller can't even learn
    that another tenant's case id exists."""
    if tenant is not None and _case_tenant(entries) != tenant:
        raise HTTPException(status_code=404, detail="Case not found")


def _apply_fail_closed_downgrades(
    decision: Decision,
    *,
    outputs: list[DebateOutput],
    bundle: EvidenceBundle,
    dry_run: bool,
    allow_untrusted: bool,
) -> None:
    """Fail-closed post-governance downgrades, shared by live decisioning and
    replay so the two agree. An ALLOW is downgraded to ESCALATE when:
      - the debate was degraded (a live model fell back to stub) — H6 / 1.6; or
      - live execution is on and the ALLOW rests only on self-asserted,
        untrusted case-body evidence — C1 / F-01.
    Demos/sandboxes (dry_run, or allow_untrusted) keep the ALLOW as a simulation.
    """
    # CONFIRM carries an allowed plan too, so it is downgraded on the same grounds:
    # a person confirming a plan built on untrusted evidence is still the wrong check.
    if decision.verdict not in (Verdict.ALLOW, Verdict.CONFIRM):
        return
    if debate_degraded(outputs):
        logger.warning(
            "case %s: downgrading ALLOW to ESCALATE — debate degraded (live model unavailable)",
            decision.case_id,
        )
        decision.verdict = Verdict.ESCALATE
        decision.matched_rule = "llm_unavailable"
        decision.allowed_tools = []
        decision.action_plan = ActionPlan()
        decision.guidance = ""
        return
    if not dry_run and not allow_untrusted and not bundle_is_trusted(bundle):
        logger.warning(
            "case %s: downgrading ALLOW to ESCALATE — decision built only from "
            "self-asserted (untrusted) evidence and live execution is enabled",
            decision.case_id,
        )
        decision.verdict = Verdict.ESCALATE
        decision.matched_rule = "untrusted_evidence"
        decision.allowed_tools = []
        decision.action_plan = ActionPlan()
        decision.guidance = ""


async def _process_case(
    intent: str,
    input_data: dict[str, Any],
    tenant_id: str,
    submitted_by: str = "anonymous",
    agent_id: str | None = None,
) -> CaseResponse:
    settings = get_settings()
    # F-09: reject oversized / pathological input with a clean 422 before it
    # reaches the pipeline (DoS lever + would otherwise surface as a 500).
    try:
        validate_case_input(
            intent,
            input_data,
            max_intent_length=settings.max_intent_length,
            max_input_bytes=settings.max_input_bytes,
            max_input_depth=settings.max_input_depth,
            max_input_items=settings.max_input_items,
        )
    except InputTooLargeError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    vault = get_vault()
    evidence_collector = get_evidence()
    debate = get_debate()
    governor = get_governor()
    executor = get_executor()

    case = Case(intent=intent, input=input_data, tenant_id=tenant_id)
    case_opened = case.model_dump(mode="json")
    # Record who submitted the case (authenticated identity) so an approver can
    # never approve their own submission (C3 / audit F-03 self-approval).
    case_opened["submitted_by"] = submitted_by
    # Record the authenticated agent behind the case (least-privilege audit),
    # when agent identity is enabled; None otherwise.
    if agent_id is not None:
        case_opened["agent_id"] = agent_id
    # H2 / audit #5: redact PII from the stored case input too — not only the
    # evidence bundle — so no raw email/phone/card reaches the vault.
    case_opened["input"], _ = redact_pii(case_opened.get("input", {}))
    vault.append(VaultEventType.CASE_OPENED, case.case_id, case_opened)

    bundle = await evidence_collector.collect(case)
    # H2 / audit #5: strip PII (email / phone / card) BEFORE the bundle is frozen
    # into the vault, so the immutable audit trail and every export are clean.
    bundle = evidence_collector.redact(bundle)
    vault.append(VaultEventType.EVIDENCE_FIXED, case.case_id, {
        "bundle_id": bundle.bundle_id,
        "bundle_hash": bundle.bundle_hash,
        "facts": [f.model_dump(mode="json") for f in bundle.facts],
        "fact_count": len(bundle.facts),
    })

    outputs = await debate.run(case, bundle)
    for output in outputs:
        vault.append(VaultEventType.DEBATE_OUTPUT, case.case_id, output.model_dump(mode="json"))

    policy = governor.find_policy(intent)
    decision = governor.govern(bundle, outputs, policy)
    decision.case_id = case.case_id

    _apply_fail_closed_downgrades(
        decision,
        outputs=outputs,
        bundle=bundle,
        dry_run=executor.dry_run,
        allow_untrusted=settings.allow_untrusted_evidence,
    )
    from marshall_x.governor.modes import apply_mode
    mode_info = apply_mode(decision, policy, dry_run=executor.dry_run)

    # Guards (tighten-only): delegation scope, tool manifest pinning, velocity
    # budget. Recorded in the decision so the outcome is explainable/replayable.
    from marshall_x.gateway.deps import get_velocity
    from marshall_x.guards import apply_guards
    guard_result = apply_guards(
        decision,
        intent=intent,
        input_data=input_data,
        tenant_id=tenant_id,
        actor=agent_id or submitted_by,
        velocity=get_velocity(),
        tool_pins=settings.tool_pins or None,
        agent_intents=settings.agent_intents or None,
        tool_allowlist=settings.tool_allowlist or None,
        egress_domains=settings.egress_domains or None,
    )

    # Global emergency stop (EU AI Act art 14): while the kill-switch is engaged,
    # no new action may auto-execute. Downgrade an ALLOW to ESCALATE so it waits
    # for a human once the switch is released.
    held = decision.verdict in (Verdict.ALLOW, Verdict.CONFIRM)
    if held and approvals.kill_switch_active(vault):
        logger.warning("case %s: %s blocked — kill-switch engaged", case.case_id, decision.verdict.value)
        decision.verdict = Verdict.ESCALATE
        decision.matched_rule = "kill_switch_active"
        decision.allowed_tools = []
        decision.action_plan = ActionPlan()
        decision.guidance = ""

    from datetime import UTC, datetime, timedelta

    from marshall_x.governor.sign import sign_decision
    # Stamp a freshness window before signing (replay / stale-decision protection).
    decision.expires_at = datetime.now(UTC) + timedelta(seconds=settings.decision_ttl_seconds)
    # Bind the exact policy content hash into the signature (not just id+version).
    decision.policy_sha256 = policy.sha256() if policy is not None else ""
    sign_decision(decision, executor.signing_key)

    vault.append(VaultEventType.DECISION, case.case_id, {
        "decision_id": decision.decision_id,
        "verdict": decision.verdict.value,
        "matched_rule": decision.matched_rule,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "allowed_tools": decision.allowed_tools,
        "action_plan": decision.action_plan.model_dump(mode="json"),
        "signature": decision.signature,
        "sig_algo": decision.sig_algo,
        "public_key": decision.public_key,
        "evidence_bundle_hash": decision.evidence_bundle_hash,
        "expires_at": decision.expires_at.isoformat() if decision.expires_at else None,
        # Snapshot the exact rules used + their content hash (H9 / AI Act art 12),
        # so replay judges against the policy as it stood at decision time.
        "policy_snapshot": policy.snapshot() if policy is not None else None,
        # Exactly the value bound into the signature above.
        "policy_sha256": decision.policy_sha256,
        # Guard observations (velocity window, tool pin, delegation) — the
        # stateful facts replay cannot recompute, frozen with the decision.
        "guards": guard_result.as_record(),
        # What the debate models said (incl. role_conflict). Advisory only: shown
        # to reviewers, never used by a rule (SEC-04).
        "advisory": decision.advisory,
        # Intervention mode in effect (policy-wide "mode") and the guidance shown to
        # the agent or the person. A rule's own guidance (steer_if / confirm_if) wins
        # over the policy's "guide_to". Not signed on their own: both follow from the
        # signed policy_sha256 and matched_rule.
        **mode_info,
        "guidance": decision.guidance or mode_info.get("guidance", ""),
    })

    exec_result = await executor.run(decision)
    vault.append(VaultEventType.EXECUTION_RESULT, case.case_id, exec_result.model_dump(mode="json"))

    return CaseResponse(
        case_id=case.case_id,
        verdict=decision.verdict.value,
        matched_rule=decision.matched_rule,
        vault_ref=decision.decision_id,
        execution_status=exec_result.status.value,
        dry_run=executor.dry_run,
        guidance=decision.guidance or mode_info.get("guidance", ""),
    )


def _replay(case_id: str) -> dict[str, Any]:
    vault = get_vault()
    governor = get_governor()

    entries = vault.get_by_case(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")

    evidence_entry = next(
        (e for e in entries if e.event_type == VaultEventType.EVIDENCE_FIXED), None
    )
    debate_entries = [e for e in entries if e.event_type == VaultEventType.DEBATE_OUTPUT]
    decision_entry = next(
        (e for e in entries if e.event_type == VaultEventType.DECISION), None
    )

    if not evidence_entry or not debate_entries or not decision_entry:
        raise HTTPException(status_code=400, detail="Incomplete case — cannot replay")

    facts = evidence_entry.payload.get("facts", [])
    from marshall_x.models import Fact
    bundle = EvidenceBundle(
        bundle_id=evidence_entry.payload.get("bundle_id", ""),
        case_id=case_id,
        facts=[Fact(**f) for f in facts] if facts else [],
        bundle_hash=evidence_entry.payload.get("bundle_hash", ""),
    )

    outputs = [DebateOutput.model_validate(e.payload) for e in debate_entries]

    # Replay against the policy as it stood at decision time (H9 / row 35). A
    # later-edited policy must not change the verdict of a past case. Use the
    # snapshot frozen into the vault; fall back to the live registry only for
    # legacy records written before snapshots existed.
    from marshall_x.governor.dsl import Policy
    snapshot = decision_entry.payload.get("policy_snapshot")
    policy_source = "snapshot"
    if snapshot:
        policy = Policy.model_validate(snapshot)
    else:
        policy = governor.policies.get(decision_entry.payload.get("policy_id", ""))
        policy_source = "live_registry_fallback"

    replayed = governor.govern(bundle, outputs, policy)
    replayed.case_id = case_id
    # Apply the SAME fail-closed downgrades the gateway applied at decision time,
    # so the replayed verdict matches what was actually stored and executed
    # (fixes a display-only ALLOW/ESCALATE mismatch the auditor flagged). Use the
    # executor's current mode so replay mirrors how the case was decided.
    settings = get_settings()
    _apply_fail_closed_downgrades(
        replayed,
        outputs=outputs,
        bundle=bundle,
        dry_run=get_executor().dry_run,
        allow_untrusted=settings.allow_untrusted_evidence,
    )
    from marshall_x.governor.modes import apply_mode
    apply_mode(replayed, policy, dry_run=get_executor().dry_run)

    # Guards are tighten-only and partly stateful (velocity window): re-apply the
    # outcome recorded at decision time instead of recomputing it.
    rec_rule = decision_entry.payload.get("matched_rule", "")
    if decision_entry.payload.get("guards") and rec_rule.startswith("guard_"):
        from marshall_x.models import ActionPlan as _AP
        replayed.verdict = Verdict(decision_entry.payload.get("verdict", "DENY"))
        replayed.matched_rule = rec_rule
        replayed.allowed_tools = []
        replayed.action_plan = _AP()

    original_verdict = decision_entry.payload.get("verdict", "")
    original_rule = decision_entry.payload.get("matched_rule", "")
    original_tools = decision_entry.payload.get("allowed_tools", [])
    original_plan = decision_entry.payload.get("action_plan")

    # F-10 (row 38): compare the WHOLE decision, not just verdict + rule. A
    # replay that lands on the same verdict but different allowed tools or a
    # different action plan is NOT deterministic.
    replayed_plan = replayed.action_plan.model_dump(mode="json")
    verdict_match = replayed.verdict.value == original_verdict
    rule_match = replayed.matched_rule == original_rule
    tools_match = sorted(replayed.allowed_tools) == sorted(original_tools)
    plan_match = original_plan is None or replayed_plan == original_plan

    return {
        "case_id": case_id,
        "policy_source": policy_source,
        "original_verdict": original_verdict,
        "original_rule": original_rule,
        "replayed_verdict": replayed.verdict.value,
        "replayed_rule": replayed.matched_rule,
        "verdict_match": verdict_match,
        "rule_match": rule_match,
        "tools_match": tools_match,
        "plan_match": plan_match,
        "deterministic": verdict_match and rule_match and tools_match and plan_match,
    }


def _export(case_id: str) -> JSONResponse:
    vault = get_vault()
    entries = vault.get_by_case(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")

    export = {
        "case_id": case_id,
        "exported_by": "marshall_x/v0.1.0",
        "chain_integrity": "valid" if vault.verify_chain() else "BROKEN",
        "events": [e.model_dump(mode="json") for e in entries],
    }

    return JSONResponse(
        content=export,
        headers={
            "Content-Disposition": f'attachment; filename="marshall_x_case_{case_id}.json"',
        },
    )
