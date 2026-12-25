"""FastAPI gateway — the single entry point for AgentGuard cases."""

from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from agentguard.gateway.orchestrator import Orchestrator
from agentguard.models import Case, VaultEventType, new_id

_DESCRIPTION = """\
**AgentGuard** is a deterministic governance layer for AI agents in regulated
environments (banking, fintech, healthcare).

It sits between LLM agents and real-world actions, ensuring every action is
policy-verified, cryptographically signed, and audit-reproducible.

### Architecture

```
REQUEST → EVIDENCE → DEBATE (LLM) → GOVERNOR (deterministic) → EXECUTION → VAULT
```

| Layer | Role |
|-------|------|
| **Evidence** | Collects and freezes facts (SIEM alerts, IAM logs, GeoIP) with PII redaction |
| **Debate** | Multiple LLM roles argue for/against an action on the same evidence snapshot |
| **Governor** | Deterministic YAML policy engine — no LLM. Ed25519-signed decisions |
| **Execution** | Allow-listed tool adapters, idempotency, dry-run by default |
| **Vault** | Append-only hash chain. Every decision can be replayed and proven to a regulator |

### Key invariants

- **LLM proposes, Governor decides** — architectural separation
- **No vault record → no action** — write-ahead guarantee
- **Replay = proof** — same inputs always produce the same verdict
- **Dry-run by default** — safe pilot deployments
"""

app = FastAPI(
    title="AgentGuard API",
    description=_DESCRIPTION,
    version="0.1.0",
    license_info={"name": "MIT"},
    openapi_tags=[
        {
            "name": "Cases",
            "description": "Create, inspect, replay, and export governance cases.",
        },
        {
            "name": "System",
            "description": "Health checks and operational endpoints.",
        },
    ],
)
orchestrator = Orchestrator()


# --- Request / Response models ---


class CaseRequest(BaseModel):
    """Payload to open a new governance case."""

    intent: str = Field(
        ...,
        description="The action intent to govern, e.g. `iam.revoke_token`.",
        json_schema_extra={"examples": ["iam.revoke_token"]},
    )
    tenant_id: str = Field(
        "default",
        description="Tenant identifier for multi-tenant deployments.",
    )
    input: dict[str, Any] = Field(
        default_factory=dict,
        description="Contextual data for evidence collection and policy evaluation.",
        json_schema_extra={
            "examples": [
                {
                    "user_id": "usr_42",
                    "token_id": "tok_abc",
                    "alert_severity": "critical",
                    "countries_10min": 3,
                    "distance_km": 8000,
                    "failed_attempts": 7,
                    "account_tier": "standard",
                }
            ]
        },
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "intent": "iam.revoke_token",
                    "tenant_id": "acme_bank",
                    "input": {
                        "user_id": "usr_42",
                        "token_id": "tok_abc",
                        "alert_severity": "critical",
                        "countries_10min": 3,
                        "distance_km": 8000,
                        "failed_attempts": 7,
                        "account_tier": "standard",
                    },
                }
            ]
        }
    }


class CaseResponse(BaseModel):
    """Result of governing a case."""

    case_id: str = Field(..., description="Unique case identifier.")
    verdict: str = Field(
        ...,
        description="Governor verdict: ALLOW, DENY, ESCALATE, or REQUIRE_MORE_EVIDENCE.",
    )
    matched_rule: str = Field("", description="The policy rule that triggered the verdict.")
    decision_id: str = Field("", description="Unique decision identifier for replay / audit.")
    vault_ref: str = Field(
        "", description="Vault entry ID anchoring this decision in the hash chain."
    )
    dry_run: bool = Field(False, description="Whether execution was simulated (dry-run mode).")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "case_id": "case_a1b2c3d4e5f6",
                    "verdict": "ALLOW",
                    "matched_rule": "A1",
                    "decision_id": "dec_f6e5d4c3b2a1",
                    "vault_ref": "ve_112233445566",
                    "dry_run": True,
                }
            ]
        }
    }


class CaseDetailResponse(BaseModel):
    """Full vault history for a case."""

    case_id: str
    entries: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Ordered vault entries for this case.",
    )
    chain_valid: bool = Field(
        ...,
        description="Whether the vault hash chain is intact (no tampering).",
    )


class ReplayResponse(BaseModel):
    """Result of replaying a past decision through the Governor."""

    original_verdict: str = Field("", description="Verdict from the original decision.")
    replay_verdict: str = Field("", description="Verdict produced by the replay run.")
    match: bool = Field(
        False, description="True when both verdicts are identical (determinism proof)."
    )
    details: dict[str, Any] = Field(default_factory=dict)


class ExportResponse(BaseModel):
    """Auditor-friendly timeline export of a case."""

    case_id: str
    exported_at: str = ""
    format: str = "json"
    chain_valid: bool = True
    entry_count: int = 0
    entries: list[dict[str, Any]] = Field(default_factory=list)


class HealthResponse(BaseModel):
    """Service health status."""

    status: str = "ok"
    version: str = "0.1.0"


# --- Routes ---


@app.post(
    "/cases",
    response_model=CaseResponse,
    tags=["Cases"],
    summary="Create a governance case",
    response_description="The Governor verdict and execution outcome.",
)
def create_case(req: CaseRequest) -> CaseResponse:
    """Open a new governance case.

    The full pipeline runs synchronously: evidence collection → LLM debate →
    deterministic policy evaluation → signed decision → execution (dry-run by
    default). Every step is recorded in the append-only Evidence Vault.
    """
    case = Case(
        case_id=new_id("case_"),
        tenant_id=req.tenant_id,
        intent=req.intent,
        input=req.input,
    )
    try:
        result = orchestrator.handle_case(case)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    return result


@app.get(
    "/cases/{case_id}",
    response_model=CaseDetailResponse,
    tags=["Cases"],
    summary="Get case details",
    response_description="All vault entries for the case plus chain integrity status.",
)
def get_case(case_id: str) -> CaseDetailResponse:
    """Retrieve the full vault history for a case.

    Returns every event (case opened, evidence fixed, debate outputs, decision,
    execution) in chronological order, along with chain validity.
    """
    entries = orchestrator.vault_store.get_entries(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    return CaseDetailResponse(
        case_id=case_id,
        entries=[e.model_dump() for e in entries],
        chain_valid=orchestrator.vault_store.verify_chain(),
    )


@app.get(
    "/cases/{case_id}/replay",
    tags=["Cases"],
    summary="Replay a decision",
    response_description="Comparison of the original and replayed verdicts.",
)
def replay_case(case_id: str) -> dict[str, Any]:
    """Replay a past decision through the Governor to prove determinism.

    Reconstructs the original evidence bundle and debate outputs from the Vault,
    re-runs the Governor, and compares the verdict. A match proves the decision
    is reproducible — the core audit guarantee.
    """
    from agentguard.vault.replay import ReplayService

    entries = orchestrator.vault_store.get_entries(case_id)
    decision_entries = [e for e in entries if e.event_type == VaultEventType.DECISION]
    if not decision_entries:
        raise HTTPException(status_code=404, detail="No decision found for case")

    decision_id = decision_entries[0].data.get("decision_id", "")
    replay_svc = ReplayService()
    result = replay_svc.replay(
        decision_id,
        orchestrator.vault_store,
        orchestrator.governor_engine,
        orchestrator.policy_store,
    )
    return result.model_dump() if hasattr(result, "model_dump") else result


@app.get(
    "/cases/{case_id}/export",
    response_model=ExportResponse,
    tags=["Cases"],
    summary="Export case for audit",
    response_description="A self-contained JSON timeline with chain validity for regulators.",
)
def export_case(
    case_id: str,
    fmt: str = Query("json", alias="format", description="Export format (`json` or `pdf`)."),
) -> dict[str, Any]:
    """Export a case as a self-contained audit timeline.

    The timeline includes every vault entry for the case, the hash-chain
    integrity status, and metadata. Designed to be handed to a regulator or
    compliance officer as evidence of the decision process.
    """
    from agentguard.vault.export import ExportService

    entries = orchestrator.vault_store.get_entries(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    entries = orchestrator.vault_store.get_entries(case_id)
    if not entries:
        raise HTTPException(status_code=404, detail="Case not found")
    export_svc = ExportService()
    raw = export_svc.export_case(case_id, orchestrator.vault_store, fmt=fmt)
    return json.loads(raw)


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["System"],
    summary="Health check",
)
def health() -> HealthResponse:
    """Returns service status and version. Use for liveness probes."""
    return HealthResponse()
