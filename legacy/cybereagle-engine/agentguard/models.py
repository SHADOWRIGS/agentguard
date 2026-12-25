"""Core domain models shared across all AgentGuard components."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- Enums ---


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ESCALATE = "ESCALATE"
    REQUIRE_MORE_EVIDENCE = "REQUIRE_MORE_EVIDENCE"


class DebateRole(str, Enum):
    ANALYST = "analyst"
    ADVERSARY = "adversary"
    COMPLIANCE = "compliance"
    PLANNER = "planner"


class ExecutionStatus(str, Enum):
    OK = "OK"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    DRY_RUN = "DRY_RUN"


class VaultEventType(str, Enum):
    CASE_OPENED = "case_opened"
    EVIDENCE_FIXED = "evidence_fixed"
    DEBATE_OUTPUT = "debate_output"
    DECISION = "decision"
    HUMAN_OVERRIDE = "human_override"
    EXECUTION = "execution"
    EXECUTION_STEP = "execution_step"
    POLICY_CHANGED = "policy_changed"


# --- Evidence ---


class Fact(BaseModel):
    id: str = Field(default_factory=lambda: new_id("ev_"))
    type: str
    value: dict[str, Any]
    timestamp: datetime = Field(default_factory=utcnow)
    provenance: str = ""


class Redaction(BaseModel):
    field_path: str
    original_hash: str
    method: str = "sha256"


class EvidenceBundle(BaseModel):
    bundle_id: str = Field(default_factory=lambda: new_id("bun_"))
    case_id: str
    facts: list[Fact] = Field(default_factory=list)
    redactions: list[Redaction] = Field(default_factory=list)
    bundle_hash: str = ""

    def compute_hash(self) -> str:
        data = canonical_json([f.model_dump() for f in self.facts])
        self.bundle_hash = sha256_hex(data)
        return self.bundle_hash

    def fact_ids(self) -> set[str]:
        return {f.id for f in self.facts}

    def facts_by_type(self, type_name: str) -> list[Fact]:
        return [f for f in self.facts if f.type == type_name]


# --- Case ---


class Case(BaseModel):
    case_id: str = Field(default_factory=lambda: new_id("case_"))
    tenant_id: str = "default"
    intent: str
    input: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utcnow)


# --- Debate ---


class Claim(BaseModel):
    claim: str
    evidence_ids: list[str]
    confidence: float = Field(ge=0.0, le=1.0)


class ModelInfo(BaseModel):
    name: str
    version: str
    prompt_hash: str


class DebateOutput(BaseModel):
    role: DebateRole
    case_id: str
    evidence_bundle_hash: str
    proposed_action: str
    claims: list[Claim] = Field(default_factory=list)
    risk_flags: list[str] = Field(default_factory=list)
    policy_refs: list[str] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    rationale: str = ""
    model: ModelInfo | None = None


# --- Governor / Decision ---


class ActionStep(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    timeout: int = 30
    on_fail: str = "STOP"


class ActionPlan(BaseModel):
    steps: list[ActionStep] = Field(default_factory=list)


class Decision(BaseModel):
    decision_id: str = Field(default_factory=lambda: new_id("dec_"))
    case_id: str
    policy_id: str
    policy_version: int
    verdict: Verdict
    matched_rule: str = ""
    allowed_tools: list[str] = Field(default_factory=list)
    action_plan: ActionPlan = Field(default_factory=ActionPlan)
    signature: str = ""
    vault_ref: str = ""
    created_at: datetime = Field(default_factory=utcnow)


# --- Execution ---


class StepResult(BaseModel):
    step: ActionStep
    status: ExecutionStatus
    output: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = ""


class ExecutionResult(BaseModel):
    decision_id: str
    status: ExecutionStatus
    steps: list[StepResult] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)


# --- Vault ---


class VaultEntry(BaseModel):
    entry_id: str = Field(default_factory=lambda: new_id("ve_"))
    event_type: VaultEventType
    case_id: str
    data: dict[str, Any]
    prev_hash: str = ""
    entry_hash: str = ""
    created_at: datetime = Field(default_factory=utcnow)

    def compute_hash(self) -> str:
        payload = canonical_json(
            {
                "entry_id": self.entry_id,
                "event_type": self.event_type.value,
                "case_id": self.case_id,
                "data": self.data,
                "prev_hash": self.prev_hash,
            }
        )
        self.entry_hash = sha256_hex(payload)
        return self.entry_hash
