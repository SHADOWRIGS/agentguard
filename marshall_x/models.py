"""Core domain models for Marshall X."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid() -> str:
    return str(uuid.uuid4())


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- Enums ---

class Verdict(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ESCALATE = "ESCALATE"
    REQUIRE_MORE_EVIDENCE = "REQUIRE_MORE_EVIDENCE"
    # Intervention modes between a hard block and an outright allow. Neither executes.
    # STEER: not like this; the agent gets the policy's guidance and may resubmit.
    STEER = "STEER"
    # CONFIRM: would be allowed, but the person the agent acts for confirms first.
    CONFIRM = "CONFIRM"


class Role(StrEnum):
    ANALYST = "analyst"
    ADVERSARY = "adversary"
    COMPLIANCE = "compliance"
    PLANNER = "planner"


class VaultEventType(StrEnum):
    CASE_OPENED = "case_opened"
    EVIDENCE_FIXED = "evidence_fixed"
    DEBATE_OUTPUT = "debate_output"
    DECISION = "decision"
    HUMAN_OVERRIDE = "human_override"
    EXECUTION_STEP = "execution_step"
    EXECUTION_RESULT = "execution_result"
    POLICY_CHANGED = "policy_changed"
    KILL_SWITCH = "kill_switch"
    ANCHOR = "anchor"
    AGENT_CONTROL = "agent_control"
    MCP_CATALOG = "mcp_catalog"
    SHADOW_WINDOW = "shadow_window"


class ExecutionStatus(StrEnum):
    OK = "OK"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    DRY_RUN = "DRY_RUN"


# --- Evidence ---

class Fact(BaseModel):
    id: str = Field(default_factory=_uuid)
    type: str
    value: dict[str, Any]
    timestamp: datetime = Field(default_factory=_utcnow)
    provenance: str


class EvidenceBundle(BaseModel):
    bundle_id: str = Field(default_factory=_uuid)
    case_id: str
    facts: list[Fact] = Field(default_factory=list)
    redactions: list[str] = Field(default_factory=list)
    bundle_hash: str = ""

    def compute_hash(self) -> str:
        # Bind the evidence to its case so a frozen bundle — and anything that
        # binds its hash (a signed decision's evidence_bundle_hash, a reviewer's
        # approval) — cannot be replayed onto a DIFFERENT case that happens to
        # carry byte-identical facts. The case_id is the per-case anti-replay
        # nonce: two cases with the same facts now produce different hashes.
        payload = canonical_json({
            "case_id": self.case_id,
            "facts": [f.model_dump(mode="json") for f in self.facts],
        })
        self.bundle_hash = sha256_hex(payload)
        return self.bundle_hash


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
    role: Role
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
    decision_id: str = Field(default_factory=_uuid)
    case_id: str
    policy_id: str
    policy_version: int
    verdict: Verdict
    matched_rule: str = ""
    allowed_tools: list[str] = Field(default_factory=list)
    action_plan: ActionPlan = Field(default_factory=ActionPlan)
    signature: str = ""
    # Signing algorithm for `signature`: "ed25519" (production) or "hmac"
    # (legacy / tests). Empty is read as legacy hmac so older vault records
    # still verify. Not part of the signed payload — it only selects the verifier.
    sig_algo: str = ""
    # Ed25519 public key (hex) the signature can be checked against OFFLINE.
    # Recorded for auditors; verification always uses a trusted key, never this.
    public_key: str = ""
    # Stable id of the signing key ("ed25519:<16 hex of sha256(pub)>"), so a
    # verifier picks the key from its trusted KeyRing (governor/keyring.py) and
    # rotation keeps old decisions verifiable. Not signed: a wrong label only
    # selects a key that will not verify.
    key_id: str = ""
    # SHA-256 of the exact policy text used (content hash, not just id+version).
    # Bound into the signature so one signature proves the precise policy that
    # produced the decision — not only the vault hash-chain.
    policy_sha256: str = ""
    # Hash of the frozen evidence the decision was made on — bound into the
    # signature so a decision can be tied to exactly its evidence (AI Act art 12).
    evidence_bundle_hash: str = ""
    # Freshness: a signed decision is only executable until this time. None = no
    # expiry (dry-run/tests). Bound into the signature so it cannot be extended.
    expires_at: datetime | None = None
    # Text for the agent (STEER) or the person who confirms (CONFIRM). Written by the
    # policy author, never taken from evidence or a model, so an injected prompt cannot
    # put words here. Not signed on its own: it follows from matched_rule and policy_sha256.
    guidance: str = ""
    # What the debate models said (scores, flags, role_conflict), for reviewers and
    # the audit trail. Never read by policy rules and never changes the verdict
    # (audit 2026-12-28 SEC-04). Not signed: it is commentary, not the decision.
    advisory: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_utcnow)


# --- Case ---

class Case(BaseModel):
    case_id: str = Field(default_factory=_uuid)
    tenant_id: str = "default"
    intent: str
    input: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_utcnow)


# --- Vault ---

class VaultEntry(BaseModel):
    entry_id: str = Field(default_factory=_uuid)
    event_type: VaultEventType
    case_id: str
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=_utcnow)
    prev_hash: str = ""
    entry_hash: str = ""

    def compute_hash(self) -> str:
        data = canonical_json({
            "entry_id": self.entry_id,
            "event_type": self.event_type,
            "case_id": self.case_id,
            "payload": self.payload,
            "timestamp": self.timestamp.isoformat(),
            "prev_hash": self.prev_hash,
        })
        self.entry_hash = sha256_hex(data)
        return self.entry_hash


# --- Execution ---

class StepResult(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    status: ExecutionStatus
    output: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = ""


class ExecutionResult(BaseModel):
    decision_id: str
    status: ExecutionStatus
    steps: list[StepResult] = Field(default_factory=list)
