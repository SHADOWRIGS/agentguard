"""Execution layer: runs only actions the Governor approved.

Backends here are in-memory mocks of an IAM and a core-banking system. Real
connectors would implement the same `apply` method.
"""
from __future__ import annotations

from typing import Any

from .models import ALLOW, Decision, ExecutionResult, Proposal


class MockIAM:
    name = "mock-iam"

    def __init__(self) -> None:
        self.revoked_tokens: set[str] = set()
        self.revoked_subjects: set[str] = set()

    def apply(self, p: Proposal) -> ExecutionResult:
        token = p.params.get("token_id") or "*"
        already = p.target in self.revoked_subjects
        self.revoked_tokens.add(token)
        self.revoked_subjects.add(p.target)
        detail = "already revoked (idempotent)" if already else f"revoked token {token} and all sessions of {p.target}"
        return ExecutionResult(True, self.name, detail, {"subject": p.target, "sessions": "revoked"})


class MockCoreBanking:
    name = "mock-core-banking"

    def __init__(self) -> None:
        self.blocked: dict[str, str] = {}

    def apply(self, p: Proposal) -> ExecutionResult:
        already = p.target in self.blocked
        self.blocked[p.target] = p.params.get("reason_code", "UNSPECIFIED")
        detail = "already blocked (idempotent)" if already else f"blocked account {p.target}"
        return ExecutionResult(True, self.name, detail, {"account": p.target, "status": "blocked"})


class Executor:
    def __init__(self) -> None:
        self.iam = MockIAM()
        self.core = MockCoreBanking()
        self._routes: dict[str, Any] = {"revoke_token": self.iam, "block_account": self.core}

    def execute(self, p: Proposal, decision: Decision) -> ExecutionResult:
        if decision.verdict != ALLOW:
            return ExecutionResult(False, "none", f"not executed: verdict {decision.verdict}")
        backend = self._routes.get(p.action)
        if backend is None:
            return ExecutionResult(False, "none", f"no backend for action '{p.action}'")
        return backend.apply(p)
