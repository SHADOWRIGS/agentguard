"""FastAPI gateway — main API for AgentGuard."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from agentguard.client import GovernorClient, GovernorRefused, GovernorUnavailable
from agentguard.config import get_settings
from agentguard.gateway import approvals
from agentguard.gateway.auth import require_api_key, require_console_key
from agentguard.gateway.deps import (
    get_debate,
    get_evidence,
    get_executor,
    get_governor,
    get_remote_governor,
    get_vault,
)
from agentguard.models import Case, DebateOutput, EvidenceBundle, VaultEntry, VaultEventType

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Marshalix",
    description="Runtime governance for AI agents: prove every decision. (engine: agentguard)",
    version="0.1.0",
)

_AUTH = [Depends(require_api_key)]
_CONSOLE_AUTH = [Depends(require_console_key)]


@app.exception_handler(GovernorUnavailable)
async def _governor_unavailable(_: Request, exc: GovernorUnavailable) -> JSONResponse:
    logger.error("Governor unavailable, nothing was executed: %s", exc)
    return JSONResponse({"detail": "Governor unavailable"}, status_code=503)


@app.exception_handler(GovernorRefused)
async def _governor_refused(_: Request, exc: GovernorRefused) -> JSONResponse:
    if exc.status_code == 401:  # our key, not the caller's
        logger.error("Governor rejected the gateway's key")
        return JSONResponse({"detail": "Governor rejected the gateway"}, status_code=502)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)


def _signing_key() -> bytes:
    return get_settings().signing_key.encode()

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "console" / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))


# --- Request / Response schemas ---

class CaseRequest(BaseModel):
    intent: str
    input: dict[str, Any] = Field(default_factory=dict)
    args: dict[str, Any] = Field(default_factory=dict)
    tenant_id: str = "default"


class CaseResponse(BaseModel):
    case_id: str
    verdict: str
    matched_rule: str
    vault_ref: str
    execution_status: str
    dry_run: bool


class CaseSummary(BaseModel):
    case_id: str
    intent: str
    verdict: str
    created_at: str
    tenant_id: str


# --- API Endpoints ---

@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "agentguard"}


@app.post("/api/cases", response_model=CaseResponse, dependencies=_AUTH)
async def create_case_api(req: CaseRequest) -> CaseResponse:
    return await _process_case(req.intent, req.input, req.tenant_id, req.args)


@app.get("/api/cases", dependencies=_AUTH)
async def list_cases_api() -> list[CaseSummary]:
    if remote := get_remote_governor():
        return [CaseSummary(**c) for c in await remote.list_cases()]
    vault = get_vault()
    cases: dict[str, CaseSummary] = {}
    for entry in vault.all_entries():
        if entry.event_type == VaultEventType.CASE_OPENED:
            payload = entry.payload
            cases[entry.case_id] = CaseSummary(
                case_id=entry.case_id,
                intent=payload.get("intent", ""),
                verdict="PENDING",
                created_at=entry.timestamp.isoformat(),
                tenant_id=payload.get("tenant_id", "default"),
            )
        elif entry.event_type == VaultEventType.DECISION and entry.case_id in cases:
            cases[entry.case_id].verdict = entry.payload.get("verdict", "UNKNOWN")
    return list(cases.values())


@app.get("/api/cases/{case_id}", dependencies=_AUTH)
async def get_case_api(case_id: str) -> dict[str, Any]:
    entries = await _case_entries(case_id)
    return {
        "case_id": case_id,
        "timeline": [e.model_dump(mode="json") for e in entries],
    }


@app.post("/api/cases/{case_id}/replay", dependencies=_AUTH)
async def replay_case_api(case_id: str) -> dict[str, Any]:
    return await _replay(case_id)


@app.get("/api/cases/{case_id}/export", dependencies=_AUTH)
async def export_case_api(case_id: str) -> JSONResponse:
    return await _export(case_id)


# --- Human-approval queue (ESCALATE) ---

class ApprovalRequest(BaseModel):
    reviewer: str
    approved: bool
    note: str = ""


def _approvals_are_local() -> None:
    # The gateway sits on the agent's side of the boundary, so it must neither
    # approve escalations nor see a reviewer's key.
    if get_remote_governor():
        raise HTTPException(
            status_code=403, detail="Approvals are handled by the Governor service itself"
        )


@app.get("/api/approvals", dependencies=_AUTH)
async def list_approvals_api() -> list[dict[str, Any]]:
    _approvals_are_local()
    settings = get_settings()
    return approvals.list_pending(get_vault(), settings.approval_sla_seconds, _signing_key())


@app.post("/api/approvals/{case_id}", dependencies=_AUTH)
async def resolve_approval_api(case_id: str, req: ApprovalRequest) -> dict[str, Any]:
    _approvals_are_local()
    approvals.expire_overdue(get_vault(), get_settings().approval_sla_seconds, _signing_key())
    result = await approvals.resolve(
        get_vault(),
        get_governor(),
        get_executor(),
        case_id,
        approved=req.approved,
        reviewer=req.reviewer,
        note=req.note,
        signing_key=_signing_key(),
    )
    if "error" in result:
        raise HTTPException(status_code=409, detail=result["error"])
    return result


# --- Console (HTML) Endpoints ---

@app.get("/", response_class=HTMLResponse, dependencies=_CONSOLE_AUTH)
async def dashboard(request: Request) -> HTMLResponse:
    if remote := get_remote_governor():
        return templates.TemplateResponse(
            request, "dashboard.html", {"cases": await remote.list_cases()}
        )
    vault = get_vault()
    cases: list[dict[str, Any]] = []
    case_map: dict[str, dict[str, Any]] = {}

    for entry in vault.all_entries():
        if entry.event_type == VaultEventType.CASE_OPENED:
            payload = entry.payload
            c = {
                "case_id": entry.case_id,
                "intent": payload.get("intent", ""),
                "verdict": "PENDING",
                "created_at": entry.timestamp.isoformat(),
                "tenant_id": payload.get("tenant_id", "default"),
            }
            case_map[entry.case_id] = c
            cases.append(c)
        elif entry.event_type == VaultEventType.DECISION and entry.case_id in case_map:
            case_map[entry.case_id]["verdict"] = entry.payload.get("verdict", "UNKNOWN")

    return templates.TemplateResponse(request, "dashboard.html", {"cases": cases})


@app.get("/cases/new", response_class=HTMLResponse, dependencies=_CONSOLE_AUTH)
async def new_case_form(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "new_case.html", {"error": None})


@app.post("/cases", response_model=None, dependencies=_CONSOLE_AUTH)
async def create_case_form(
    request: Request,
    intent: str = Form(...),
    tenant_id: str = Form("default"),
    input_json: str = Form("{}"),
    args_json: str = Form("{}"),
):
    try:
        input_data = json.loads(input_json)
        args = json.loads(args_json)
    except json.JSONDecodeError as e:
        return templates.TemplateResponse(
            request, "new_case.html", {"error": f"Invalid JSON: {e}"},
        )

    result = await _process_case(intent, input_data, tenant_id, args)
    return RedirectResponse(url=f"/cases/{result.case_id}", status_code=303)


@app.get("/cases/{case_id}", response_class=HTMLResponse, dependencies=_CONSOLE_AUTH)
async def case_detail(request: Request, case_id: str) -> HTMLResponse:
    entries = await _case_entries(case_id)

    timeline = [
        {
            "event_type": e.event_type.value,
            "timestamp": e.timestamp.isoformat(),
            "entry_hash": e.entry_hash,
            "payload": e.payload,
        }
        for e in entries
    ]

    return templates.TemplateResponse(
        request, "case_detail.html",
        {"case_id": case_id, "timeline": timeline, "replay_result": None},
    )


@app.post("/cases/{case_id}/replay", response_class=HTMLResponse, dependencies=_CONSOLE_AUTH)
async def replay_case_html(request: Request, case_id: str) -> HTMLResponse:
    entries = await _case_entries(case_id)

    replay_result = await _replay(case_id)

    timeline = [
        {
            "event_type": e.event_type.value,
            "timestamp": e.timestamp.isoformat(),
            "entry_hash": e.entry_hash,
            "payload": e.payload,
        }
        for e in entries
    ]

    return templates.TemplateResponse(
        request, "case_detail.html",
        {"case_id": case_id, "timeline": timeline, "replay_result": replay_result},
    )


@app.get("/cases/{case_id}/export", dependencies=_CONSOLE_AUTH)
async def export_case_html(case_id: str) -> JSONResponse:
    return await _export(case_id)


# --- Internal helpers ---

async def _case_entries(case_id: str) -> list[VaultEntry]:
    if remote := get_remote_governor():
        return [VaultEntry.model_validate(e) for e in await remote.timeline(case_id)]
    entries = get_vault().get_by_case(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    return entries


async def _process_case_remotely(
    remote: GovernorClient,
    intent: str,
    input_data: dict[str, Any],
    tenant_id: str,
    args: dict[str, Any],
) -> CaseResponse:
    """Ask the Governor service. ``input_data`` travels as unverified claims."""
    opened = await remote.open_case(intent, args, input_data, tenant_id)
    outputs: list[DebateOutput] = []
    if get_settings().use_llm:  # the service runs the offline debate itself
        bundle = EvidenceBundle.model_validate(opened["bundle"])
        outputs = await get_debate().run(opened["case_id"], bundle)
    result = await remote.decide(opened["case_id"], outputs)
    return CaseResponse(
        case_id=result["case_id"],
        verdict=result["verdict"],
        matched_rule=result["matched_rule"],
        vault_ref=result["decision_id"],
        execution_status=result["execution_status"],
        dry_run=result["dry_run"],
    )


async def _process_case(
    intent: str,
    input_data: dict[str, Any],
    tenant_id: str,
    args: dict[str, Any] | None = None,
) -> CaseResponse:
    args = args or {}
    if remote := get_remote_governor():
        return await _process_case_remotely(remote, intent, input_data, tenant_id, args)
    vault = get_vault()
    evidence_collector = get_evidence()
    debate = get_debate()
    governor = get_governor()
    executor = get_executor()

    case = Case(intent=intent, input=input_data, args=args, tenant_id=tenant_id)
    vault.append(VaultEventType.CASE_OPENED, case.case_id, case.model_dump(mode="json"))

    bundle = await evidence_collector.collect(case)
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
    decision = governor.govern(bundle, outputs, policy, args)
    decision.case_id = case.case_id

    from agentguard.governor.sign import sign_decision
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
    )


async def _replay(case_id: str) -> dict[str, Any]:
    if remote := get_remote_governor():
        return await remote.replay(case_id)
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
    from agentguard.models import Fact
    bundle = EvidenceBundle(
        bundle_id=evidence_entry.payload.get("bundle_id", ""),
        case_id=case_id,
        facts=[Fact(**f) for f in facts] if facts else [],
        bundle_hash=evidence_entry.payload.get("bundle_hash", ""),
    )

    outputs = [DebateOutput.model_validate(e.payload) for e in debate_entries]

    policy_id = decision_entry.payload.get("policy_id", "")
    policy = governor.policies.get(policy_id) or governor.find_policy(policy_id)

    replayed = governor.govern(bundle, outputs, policy)
    original_verdict = decision_entry.payload.get("verdict", "")
    original_rule = decision_entry.payload.get("matched_rule", "")

    match = replayed.verdict.value == original_verdict and replayed.matched_rule == original_rule

    return {
        "case_id": case_id,
        "original_verdict": original_verdict,
        "original_rule": original_rule,
        "replayed_verdict": replayed.verdict.value,
        "replayed_rule": replayed.matched_rule,
        "deterministic": match,
    }


async def _export(case_id: str) -> JSONResponse:
    if remote := get_remote_governor():
        export = await remote.export(case_id)
    else:
        entries = await _case_entries(case_id)
        export = {
            "case_id": case_id,
            "exported_by": "agentguard/v0.1.0",
            "chain_integrity": "valid" if get_vault().verify_chain() else "BROKEN",
            "events": [e.model_dump(mode="json") for e in entries],
        }

    return JSONResponse(
        content=export,
        headers={
            "Content-Disposition": f'attachment; filename="agentguard_case_{case_id}.json"',
        },
    )
