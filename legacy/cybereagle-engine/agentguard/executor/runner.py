"""Execution runner — runs Governor-approved plans through allow-listed adapters."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from agentguard.config import settings
from agentguard.executor import dryrun
from agentguard.executor.adapters.okta import OktaAdapter
from agentguard.executor.idempotency import IdempotencyStore
from agentguard.models import (
    Decision,
    ExecutionResult,
    ExecutionStatus,
    StepResult,
    VaultEventType,
    Verdict,
    utcnow,
)

logger = logging.getLogger(__name__)

ALLOWLIST_PATH = Path(__file__).parent / "allowlist.yaml"

ADAPTERS: dict[str, Any] = {
    "okta": OktaAdapter(),
}


def _load_allowlist() -> dict[str, Any]:
    with open(ALLOWLIST_PATH) as f:
        data = yaml.safe_load(f)
    return data.get("tools", {})


class ExecutionRunner:
    def __init__(self, signer: Any = None) -> None:
        self._idempotency = IdempotencyStore()
        self._allowlist = _load_allowlist()
        self._signer = signer

    def run(self, decision: Decision, vault_store: Any) -> ExecutionResult:
        self._verify_signature(decision)

        if decision.verdict != Verdict.ALLOW:
            raise RuntimeError(f"Cannot execute decision with verdict {decision.verdict}")

        results: list[StepResult] = []
        final_status = ExecutionStatus.OK

        for step in decision.action_plan.steps:
            if step.tool not in self._allowlist:
                self._record_security_event(step.tool, decision, vault_store)
                raise SecurityError(f"Tool '{step.tool}' not in allow-list")

            if step.tool not in decision.allowed_tools:
                raise SecurityError(f"Tool '{step.tool}' not in decision's allowed_tools")

            tool_spec = self._allowlist[step.tool]
            adapter_name = tool_spec.get("adapter", "okta")
            adapter = ADAPTERS.get(adapter_name)
            if adapter is None:
                raise RuntimeError(f"No adapter registered for '{adapter_name}'")

            if settings.dry_run:
                adapter = dryrun.wrap(adapter)

            idemp_key = self._idempotency.compute_key(decision.decision_id, step.tool, step.args)

            if self._idempotency.seen(idemp_key):
                cached = self._idempotency.get(idemp_key)
                results.append(
                    StepResult(
                        step=step,
                        status=ExecutionStatus.OK,
                        output=cached or {},
                        idempotency_key=idemp_key,
                    )
                )
                continue

            try:
                if settings.dry_run:
                    output = adapter.simulate(step.tool, step.args)
                    status = ExecutionStatus.DRY_RUN
                else:
                    output = adapter.call(step.tool, step.args)
                    status = ExecutionStatus.OK
            except Exception as exc:
                logger.error("Execution failed: tool=%s error=%s", step.tool, exc)
                output = {"error": str(exc)}
                status = ExecutionStatus.FAILED

            self._idempotency.record(idemp_key, output)

            step_result = StepResult(
                step=step,
                status=status,
                output=output,
                idempotency_key=idemp_key,
            )
            results.append(step_result)

            vault_store.append(
                VaultEventType.EXECUTION_STEP,
                decision.case_id,
                {
                    "decision_id": decision.decision_id,
                    "tool": step.tool,
                    "args": step.args,
                    "status": status.value,
                    "output": output,
                    "idempotency_key": idemp_key,
                },
            )

            if status == ExecutionStatus.FAILED and step.on_fail == "STOP":
                final_status = ExecutionStatus.FAILED
                break

        return ExecutionResult(
            decision_id=decision.decision_id,
            status=final_status,
            steps=results,
            created_at=utcnow(),
        )

    def _verify_signature(self, decision: Decision) -> None:
        if not decision.signature:
            raise SecurityError("Decision has no signature")
        if self._signer is not None:
            if not self._signer.verify_decision(decision):
                raise SecurityError("Decision signature verification failed")

    @staticmethod
    def _record_security_event(tool: str, decision: Decision, vault_store: Any) -> None:
        vault_store.append(
            VaultEventType.EXECUTION_STEP,
            decision.case_id,
            {
                "decision_id": decision.decision_id,
                "security_event": f"Blocked tool '{tool}' not in allow-list",
            },
        )


class SecurityError(Exception):
    pass
