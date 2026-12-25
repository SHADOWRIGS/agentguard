"""Console UI — lightweight HTMX-based dashboard for cases, replay, and export."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader

from agentguard.models import VaultEventType

TEMPLATE_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

console_app = FastAPI(title="AgentGuard Console", version="0.1.0")
jinja_env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True)

if STATIC_DIR.exists():
    console_app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

_orchestrator = None


def get_orchestrator():
    global _orchestrator
    if _orchestrator is None:
        from agentguard.gateway.orchestrator import Orchestrator

        _orchestrator = Orchestrator()
    return _orchestrator


@console_app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    orch = get_orchestrator()
    cases: dict[str, dict[str, Any]] = {}
    for entry in orch.vault_store.entries:
        cid = entry.case_id
        if cid not in cases:
            cases[cid] = {"case_id": cid, "events": 0, "verdict": "", "created_at": ""}
        cases[cid]["events"] += 1
        if entry.event_type == VaultEventType.CASE_OPENED:
            cases[cid]["created_at"] = str(entry.created_at)
        if entry.event_type == VaultEventType.DECISION:
            cases[cid]["verdict"] = entry.data.get("verdict", "")

    tmpl = jinja_env.get_template("index.html")
    return HTMLResponse(tmpl.render(cases=list(cases.values())))


@console_app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail(case_id: str) -> HTMLResponse:
    orch = get_orchestrator()
    entries = orch.vault_store.get_entries(case_id)
    if not entries:
        return HTMLResponse("<h1>Case not found</h1>", status_code=404)

    timeline = []
    for e in entries:
        timeline.append(
            {
                "entry_id": e.entry_id,
                "event_type": e.event_type.value,
                "created_at": str(e.created_at),
                "data_preview": _truncate(str(e.data), 300),
                "data": e.data,
            }
        )

    chain_valid = orch.vault_store.verify_chain()
    tmpl = jinja_env.get_template("case_detail.html")
    return HTMLResponse(tmpl.render(case_id=case_id, timeline=timeline, chain_valid=chain_valid))


@console_app.get("/cases/{case_id}/replay", response_class=HTMLResponse)
def replay(case_id: str) -> HTMLResponse:
    orch = get_orchestrator()
    from agentguard.vault.replay import ReplayService

    entries = orch.vault_store.get_entries(case_id)
    decision_entries = [e for e in entries if e.event_type == VaultEventType.DECISION]
    if not decision_entries:
        return HTMLResponse("<h1>No decision to replay</h1>", status_code=404)

    decision_id = decision_entries[0].data.get("decision_id", "")
    replay_svc = ReplayService()
    result = replay_svc.replay(
        decision_id, orch.vault_store, orch.governor_engine, orch.policy_store
    )

    tmpl = jinja_env.get_template("replay.html")
    return HTMLResponse(
        tmpl.render(
            case_id=case_id,
            decision_id=decision_id,
            result=result,
        )
    )


@console_app.get("/cases/{case_id}/export")
def export(case_id: str, format: str = "json") -> JSONResponse:
    orch = get_orchestrator()
    import json

    from agentguard.vault.export import ExportService

    export_svc = ExportService()
    raw = export_svc.export_case(case_id, orch.vault_store, fmt=format)
    return JSONResponse(content=json.loads(raw))


def _truncate(s: str, length: int) -> str:
    return s[:length] + "..." if len(s) > length else s
