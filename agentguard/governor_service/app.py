"""HTTP API of the Governor service.

Three kinds of caller, three separate sets of keys:

* agents (and the gateway) open cases and ask for a verdict;
* connectors push evidence;
* reviewers approve or reject escalations and read everything.

There is no endpoint that runs a tool directly.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from agentguard.governor_service.config import GovernorSettings, load_governor_settings
from agentguard.governor_service.service import CaseNotFound, Conflict, GovernorService
from agentguard.models import DebateOutput


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OpenCaseRequest(_Strict):
    intent: str
    args: dict[str, Any] = Field(default_factory=dict)
    # What the agent says about the situation. Recorded, never used in rules.
    claims: dict[str, Any] = Field(default_factory=dict)
    tenant_id: str = "default"


class DecideRequest(_Strict):
    debate_outputs: list[DebateOutput] = Field(default_factory=list, max_length=8)


class EvidenceRequest(_Strict):
    subject: str = Field(min_length=1)
    type: str = Field(min_length=1)
    value: dict[str, Any]


class ApprovalRequest(_Strict):
    approved: bool
    note: str = ""


def _name_for(key: str | None, keys: dict[str, str]) -> str | None:
    supplied = (key or "").encode()
    found = None
    for known, name in keys.items():
        if hmac.compare_digest(supplied, known.encode()):
            found = name
    return found


def _require(keys: dict[str, str]) -> Callable[..., str]:
    def dependency(x_api_key: str | None = Header(default=None)) -> str:
        name = _name_for(x_api_key, keys)
        if name is None:
            raise HTTPException(status_code=401, detail="Key missing or not valid for this call")
        return name

    return dependency


def create_app(settings: GovernorSettings) -> FastAPI:
    service = GovernorService(settings)
    app = FastAPI(title="Marshalix Governor", version="0.1.0")
    app.state.service = service

    agent = Depends(_require(settings.agent_keys))
    connector = Depends(_require(settings.evidence_keys))
    reviewer = Depends(_require(settings.reviewer_keys))

    def reader(x_api_key: str | None = Header(default=None)) -> str | None:
        """Reviewers read every case (None); an agent only its own (its name)."""
        if _name_for(x_api_key, settings.reviewer_keys):
            return None
        return _require(settings.agent_keys)(x_api_key)

    reads = Depends(reader)

    @app.exception_handler(CaseNotFound)
    async def not_found(_: Request, __: CaseNotFound) -> JSONResponse:
        return JSONResponse({"detail": "Case not found"}, status_code=404)

    @app.exception_handler(Conflict)
    async def conflict(_: Request, exc: Conflict) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": "governor", "dry_run": settings.dry_run}

    @app.post("/v1/cases")
    async def open_case(req: OpenCaseRequest, caller: str = agent) -> dict[str, Any]:
        case, bundle = service.open_case(caller, req.intent, req.args, req.claims, req.tenant_id)
        return {"case_id": case.case_id, "bundle": bundle.model_dump(mode="json")}

    @app.post("/v1/cases/{case_id}/decide")
    async def decide(case_id: str, req: DecideRequest, caller: str = agent) -> dict[str, Any]:
        return await service.decide(caller, case_id, req.debate_outputs)

    @app.get("/v1/cases")
    async def list_cases(owner: str | None = reads) -> list[dict[str, Any]]:
        return service.list_cases(owner)

    @app.get("/v1/cases/{case_id}")
    async def get_case(case_id: str, owner: str | None = reads) -> dict[str, Any]:
        entries = service.entries(case_id, owner)
        return {"case_id": case_id, "timeline": [e.model_dump(mode="json") for e in entries]}

    @app.post("/v1/cases/{case_id}/replay")
    async def replay(case_id: str, owner: str | None = reads) -> dict[str, Any]:
        return service.replay(case_id, owner)

    @app.get("/v1/cases/{case_id}/export")
    async def export(case_id: str, owner: str | None = reads) -> dict[str, Any]:
        return service.export(case_id, owner)

    @app.post("/v1/evidence", status_code=201)
    async def add_evidence(req: EvidenceRequest, source: str = connector) -> dict[str, str]:
        service.add_evidence(source, req.subject, req.type, req.value)
        return {"status": "recorded"}

    @app.get("/v1/approvals")
    async def pending(_: str = reviewer) -> list[dict[str, Any]]:
        return service.pending_approvals()

    @app.post("/v1/approvals/{case_id}")
    async def resolve(case_id: str, req: ApprovalRequest, name: str = reviewer) -> dict[str, Any]:
        return await service.resolve_approval(name, case_id, req.approved, req.note)

    return app


def create_app_from_env() -> FastAPI:
    return create_app(load_governor_settings())
