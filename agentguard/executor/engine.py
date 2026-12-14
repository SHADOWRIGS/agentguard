"""Execution engine — runs Governor-approved plans through sandboxed adapters."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import yaml

from agentguard.executor.adapters.base import BaseAdapter
from agentguard.executor.adapters.iam_block import IAMBlockAccountAdapter
from agentguard.executor.adapters.iam_revoke import IAMRevokeTokenAdapter
from agentguard.executor.idempotency import IdempotencyStore
from agentguard.models import (
    Decision,
    ExecutionResult,
    ExecutionStatus,
    StepResult,
    Verdict,
    canonical_json,
    sha256_hex,
)

logger = logging.getLogger(__name__)

ADAPTER_REGISTRY: dict[str, type[BaseAdapter]] = {
    "iam_revoke": IAMRevokeTokenAdapter,
    "iam_block": IAMBlockAccountAdapter,
}


class ExecutionEngine:
    def __init__(
        self,
        allowlist_path: str | None = None,
        dry_run: bool = True,
        signing_key: bytes = b"agentguard-dev-key",
    ) -> None:
        self.dry_run = dry_run
        self.signing_key = signing_key
        self.idempotency = IdempotencyStore()
        self._allowlist: dict[str, dict[str, Any]] = {}
        self._adapters: dict[str, BaseAdapter] = {}

        if allowlist_path is None:
            allowlist_path = str(Path(__file__).parent / "allowlist.yaml")
        self._load_allowlist(allowlist_path)

    def _load_allowlist(self, path: str) -> None:
        with open(path) as f:
            data = yaml.safe_load(f)
        for tool in data.get("tools", []):
            name = tool["name"]
            self._allowlist[name] = tool
            adapter_key = tool.get("adapter", "")
            if adapter_key in ADAPTER_REGISTRY:
                self._adapters[name] = ADAPTER_REGISTRY[adapter_key]()

    async def run(self, decision: Decision) -> ExecutionResult:
        if decision.verdict != Verdict.ALLOW:
            return ExecutionResult(
                decision_id=decision.decision_id,
                status=ExecutionStatus.DENIED if hasattr(ExecutionStatus, "DENIED") else ExecutionStatus.FAILED,
                steps=[],
            )

        from agentguard.governor.sign import verify_signature

        if decision.signature and not verify_signature(decision, self.signing_key):
            logger.error("Signature verification failed for decision %s", decision.decision_id)
            return ExecutionResult(
                decision_id=decision.decision_id,
                status=ExecutionStatus.FAILED,
                steps=[StepResult(
                    tool="__signature_check__",
                    status=ExecutionStatus.FAILED,
                    output={"error": "signature_mismatch"},
                )],
            )

        step_results: list[StepResult] = []
        overall = ExecutionStatus.DRY_RUN if self.dry_run else ExecutionStatus.OK

        for step in decision.action_plan.steps:
            if step.tool not in self._allowlist:
                logger.warning("Tool %s not in allowlist — security event", step.tool)
                step_results.append(StepResult(
                    tool=step.tool,
                    args=step.args,
                    status=ExecutionStatus.FAILED,
                    output={"error": "tool_not_in_allowlist"},
                ))
                overall = ExecutionStatus.FAILED
                if step.on_fail == "STOP":
                    break
                continue

            if step.tool not in decision.allowed_tools:
                step_results.append(StepResult(
                    tool=step.tool,
                    args=step.args,
                    status=ExecutionStatus.FAILED,
                    output={"error": "tool_not_in_decision_allowed_tools"},
                ))
                overall = ExecutionStatus.FAILED
                if step.on_fail == "STOP":
                    break
                continue

            idem_key = sha256_hex(canonical_json({
                "decision_id": decision.decision_id,
                "tool": step.tool,
                "args": step.args,
            }))

            if self.idempotency.seen(idem_key):
                cached = self.idempotency.get(idem_key)
                if cached:
                    step_results.append(cached)
                continue

            adapter = self._adapters.get(step.tool)
            if adapter is None:
                step_results.append(StepResult(
                    tool=step.tool,
                    args=step.args,
                    status=ExecutionStatus.FAILED,
                    output={"error": "no_adapter_registered"},
                ))
                overall = ExecutionStatus.FAILED
                if step.on_fail == "STOP":
                    break
                continue

            try:
                if self.dry_run:
                    output = await asyncio.wait_for(
                        adapter.simulate(step.args),
                        timeout=step.timeout,
                    )
                    status = ExecutionStatus.DRY_RUN
                else:
                    output = await asyncio.wait_for(
                        adapter.call(step.args),
                        timeout=step.timeout,
                    )
                    status = ExecutionStatus.OK
            except TimeoutError:
                output = {"error": "timeout"}
                status = ExecutionStatus.FAILED
            except Exception as exc:
                output = {"error": str(exc)}
                status = ExecutionStatus.FAILED

            result = StepResult(
                tool=step.tool,
                args=step.args,
                status=status,
                output=output,
                idempotency_key=idem_key,
            )
            self.idempotency.record(idem_key, result)
            step_results.append(result)

            if status == ExecutionStatus.FAILED:
                overall = ExecutionStatus.FAILED
                if step.on_fail == "STOP":
                    break

        if overall not in (ExecutionStatus.FAILED,):
            has_failed = any(s.status == ExecutionStatus.FAILED for s in step_results)
            has_ok = any(s.status in (ExecutionStatus.OK, ExecutionStatus.DRY_RUN) for s in step_results)
            if has_failed and has_ok:
                overall = ExecutionStatus.PARTIAL

        return ExecutionResult(
            decision_id=decision.decision_id,
            status=overall,
            steps=step_results,
        )
