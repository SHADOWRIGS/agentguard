"""Execution engine — runs Governor-approved plans through sandboxed adapters."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import yaml

from marshall_x.executor.adapters.base import BaseAdapter
from marshall_x.executor.adapters.iam_block import IAMBlockAccountAdapter
from marshall_x.executor.adapters.iam_revoke import IAMRevokeTokenAdapter
from marshall_x.executor.adapters.payments import (
    AdyenRefundAdapter,
    ErpPurchaseOrderAdapter,
    StripeRefundAdapter,
)
from marshall_x.executor.idempotency import IdempotencyStore
from marshall_x.models import (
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
    "stripe_refund": StripeRefundAdapter,
    "adyen_refund": AdyenRefundAdapter,
    "erp_create_po": ErpPurchaseOrderAdapter,
}


class ExecutionEngine:
    def __init__(
        self,
        allowlist_path: str | None = None,
        dry_run: bool = True,
        signing_key: object = b"marshall-x-dev-key",
        idempotency_path: str | None = None,
    ) -> None:
        self.dry_run = dry_run
        self.signing_key = signing_key
        self.idempotency = IdempotencyStore(idempotency_path)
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

        from marshall_x.governor.sign import verify_signature

        # Fail-closed: every decision reaching the executor must carry a VALID
        # Governor signature. A missing (empty) signature is rejected exactly
        # like a forged one — an unsigned decision must never execute. (The old
        # `decision.signature and ...` guard skipped verification when the
        # signature was empty, letting an unsigned ALLOW through.)
        if not verify_signature(decision, self.signing_key):
            reason = "signature_missing" if not decision.signature else "signature_mismatch"
            logger.error(
                "Signature verification failed (%s) for decision %s",
                reason,
                decision.decision_id,
            )
            return ExecutionResult(
                decision_id=decision.decision_id,
                status=ExecutionStatus.FAILED,
                steps=[StepResult(
                    tool="__signature_check__",
                    status=ExecutionStatus.FAILED,
                    output={"error": reason},
                )],
            )

        # Freshness: a signed decision past its expiry must not execute (replay /
        # stale-decision protection). expires_at is bound into the signature.
        if decision.expires_at is not None:
            from datetime import UTC, datetime
            now = datetime.now(UTC)
            exp = decision.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            if now > exp:
                logger.error("Decision %s expired at %s", decision.decision_id, exp.isoformat())
                return ExecutionResult(
                    decision_id=decision.decision_id,
                    status=ExecutionStatus.FAILED,
                    steps=[StepResult(
                        tool="__expiry_check__",
                        status=ExecutionStatus.FAILED,
                        output={"error": "decision_expired"},
                    )],
                )

        step_results: list[StepResult] = []
        overall = ExecutionStatus.DRY_RUN if self.dry_run else ExecutionStatus.OK

        allowed_tools = {t.strip().lower() for t in decision.allowed_tools}
        for step in decision.action_plan.steps:
            # Canonicalize the tool name BEFORE any allowlist check. A forged or
            # malformed decision could otherwise smuggle "iam_block " (trailing
            # space) or "IAM_BLOCK" (case) past a raw string match. Normalize
            # once and use the normalized name for every check and lookup.
            tool = step.tool.strip().lower()
            if tool not in self._allowlist:
                logger.warning("Tool %s not in allowlist — security event", tool)
                step_results.append(StepResult(
                    tool=tool,
                    args=step.args,
                    status=ExecutionStatus.FAILED,
                    output={"error": "tool_not_in_allowlist"},
                ))
                overall = ExecutionStatus.FAILED
                if step.on_fail == "STOP":
                    break
                continue

            if tool not in allowed_tools:
                step_results.append(StepResult(
                    tool=tool,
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
                "tool": tool,
                "args": step.args,
            }))

            cached = self.idempotency.get(idem_key)
            if cached is not None:
                step_results.append(cached)
                continue

            adapter = self._adapters.get(tool)
            if adapter is None:
                step_results.append(StepResult(
                    tool=tool,
                    args=step.args,
                    status=ExecutionStatus.FAILED,
                    output={"error": "no_adapter_registered"},
                ))
                overall = ExecutionStatus.FAILED
                if step.on_fail == "STOP":
                    break
                continue

            # Atomically reserve the key BEFORE the awaited side effect. A second
            # concurrent execution with the same key loses the claim and skips,
            # so the action runs at most once (no check-then-insert TOCTOU).
            if not self.idempotency.claim(idem_key):
                continue

            try:
                if self.dry_run:
                    output = await asyncio.wait_for(
                        adapter.simulate(step.args),
                        timeout=step.timeout,
                    )
                    status = ExecutionStatus.DRY_RUN
                else:
                    # The engine's idempotency key travels to the provider's
                    # own idempotency header (payment adapters), so a retry
                    # can never act twice on the provider side either.
                    output = await asyncio.wait_for(
                        adapter.call({**step.args, "_idempotency_key": idem_key}),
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
                tool=tool,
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
