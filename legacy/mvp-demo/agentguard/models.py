"""Core data types shared by Debate, Governor, Execution and Vault."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any


def canonical_json(obj: Any) -> str:
    """Stable JSON encoding used for hashing (sorted keys, no whitespace)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_of(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Event:
    """An incoming signal the agents reason about (e.g. a suspicious login)."""

    event_id: str
    kind: str
    subject: str  # account / user id the event is about
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Proposal:
    """An action an agent wants to take."""

    agent: str
    action: str  # e.g. "revoke_token", "block_account", "no_action"
    target: str
    params: dict[str, Any]
    rationale: str
    confidence: float  # 0..1
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Critique:
    """A reviewer agent's opinion on a proposal."""

    agent: str
    supports: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DebateResult:
    proposal: Proposal
    critiques: list[Critique]

    @property
    def support_count(self) -> int:
        # the proposer counts as one supporter
        return 1 + sum(1 for c in self.critiques if c.supports)

    @property
    def objection_count(self) -> int:
        return sum(1 for c in self.critiques if not c.supports)

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal": self.proposal.to_dict(),
            "critiques": [c.to_dict() for c in self.critiques],
            "support_count": self.support_count,
            "objection_count": self.objection_count,
        }


ALLOW = "ALLOW"
DENY = "DENY"
ESCALATE = "ESCALATE"  # needs a human approver


@dataclass(frozen=True)
class Decision:
    verdict: str  # ALLOW / DENY / ESCALATE
    rules_fired: list[str]
    reasons: list[str]
    policy_id: str
    policy_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExecutionResult:
    executed: bool
    backend: str
    detail: str
    state_after: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
