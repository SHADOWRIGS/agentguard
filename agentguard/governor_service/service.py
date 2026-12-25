"""What the Governor service does, independent of HTTP.

Trust boundary: whatever arrives from the agent side is a *request*. It names
an intent and arguments and may carry claims and debate outputs. None of it can
widen what policy allows:

* rules see only facts pushed by connectors about the subject of the action;
* the agent's claims are written to the vault for the auditor and go no further;
* debate outputs from outside are judged next to the Governor's own
  deterministic debate, and the stricter verdict stands.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from agentguard.debate.orchestrator import DebateOrchestrator
from agentguard.executor.engine import ExecutionEngine
from agentguard.gateway import approvals
from agentguard.governor.dsl import Policy
from agentguard.governor.engine import GovernorEngine, strictest
from agentguard.governor.sign import sign_decision
from agentguard.governor_service.config import GovernorSettings
from agentguard.governor_service.evidence_store import EvidenceStore
from agentguard.models import (
    Case,
    DebateOutput,
    Decision,
    EvidenceBundle,
    Fact,
    VaultEntry,
    VaultEventType,
)
from agentguard.vault.store import VaultStore


class CaseNotFound(LookupError):
    pass


class Conflict(RuntimeError):
    """The request does not fit the state of the case, or its arguments are not allowed."""


def _first(entries: list[VaultEntry], event_type: VaultEventType) -> VaultEntry | None:
    return next((e for e in entries if e.event_type == event_type), None)


class GovernorService:
    def __init__(self, settings: GovernorSettings) -> None:
        self.settings = settings
        self.vault = VaultStore(settings.vault_path)
        self.evidence = EvidenceStore(settings.evidence_path, settings.evidence_ttl_seconds)
        self.engine = GovernorEngine(policies_dir=settings.policies_dir)
        self.executor = ExecutionEngine(
            dry_run=settings.dry_run, signing_key=settings.signing_key
        )
        self._own_debate = DebateOrchestrator(use_llm=False)
        # Check-then-act on a case (decide, approve) must not interleave.
        self._lock = asyncio.Lock()

    # --- agent side ---

    def open_case(
        self,
        agent: str,
        intent: str,
        args: dict[str, Any],
        claims: dict[str, Any],
        tenant_id: str = "default",
    ) -> tuple[Case, EvidenceBundle]:
        policy = self.engine.find_policy(intent)
        if policy is not None:
            self._check_args(policy, args)

        case = Case(intent=intent, args=args, input=claims, tenant_id=tenant_id)
        self.vault.append(
            VaultEventType.CASE_OPENED,
            case.case_id,
            {**case.model_dump(mode="json"), "requested_by": agent},
        )

        facts: list[Fact] = []
        if policy is not None and policy.subject_arg:
            facts = self.evidence.facts_about(args[policy.subject_arg])
        bundle = EvidenceBundle(case_id=case.case_id, facts=facts)
        bundle.compute_hash()
        self.vault.append(VaultEventType.EVIDENCE_FIXED, case.case_id, {
            "bundle_id": bundle.bundle_id,
            "bundle_hash": bundle.bundle_hash,
            "facts": [f.model_dump(mode="json") for f in facts],
            "fact_count": len(facts),
        })
        return case, bundle

    @staticmethod
    def _check_args(policy: Policy, args: dict[str, Any]) -> None:
        unexpected = sorted(set(args) - set(policy.args))
        if unexpected:
            raise Conflict(f"arguments not allowed by {policy.policy_id}: {unexpected}")
        if policy.subject_arg:
            subject = args.get(policy.subject_arg)
            if not isinstance(subject, str) or not subject:
                raise Conflict(f"argument {policy.subject_arg!r} must be a non-empty string")

    async def decide(
        self, agent: str, case_id: str, proposed: list[DebateOutput]
    ) -> dict[str, Any]:
        async with self._lock:
            entries = self.entries(case_id, agent)
            if _first(entries, VaultEventType.DECISION):
                raise Conflict("case already decided")
            opened = _first(entries, VaultEventType.CASE_OPENED).payload
            frozen_at = _first(entries, VaultEventType.EVIDENCE_FIXED).timestamp
            if datetime.now(UTC) - frozen_at > timedelta(
                seconds=self.settings.evidence_ttl_seconds
            ):
                raise Conflict("evidence has expired, open a new case")
            bundle = self._frozen_bundle(case_id, entries)
            if any(o.evidence_bundle_hash != bundle.bundle_hash for o in proposed):
                raise Conflict("debate output refers to a different evidence bundle")

            own = await self._own_debate.run(case_id, bundle)
            for source, outputs in (("governor", own), ("proposed", proposed)):
                for output in outputs:
                    self.vault.append(
                        VaultEventType.DEBATE_OUTPUT,
                        case_id,
                        {**output.model_dump(mode="json"), "source": source},
                    )

            policy = self.engine.find_policy(opened["intent"])
            decision = self._judge(bundle, own, proposed, policy, opened["args"])
            sign_decision(decision, self.settings.signing_key)
            # Written before the action: no action without a record of it.
            self.vault.append(VaultEventType.DECISION, case_id, {
                "decision_id": decision.decision_id,
                "verdict": decision.verdict.value,
                "matched_rule": decision.matched_rule,
                "policy_id": decision.policy_id,
                "policy_version": decision.policy_version,
                "allowed_tools": decision.allowed_tools,
                "action_plan": decision.action_plan.model_dump(mode="json"),
                "signature": decision.signature,
            })

            result = await self.executor.run(decision)
            self.vault.append(
                VaultEventType.EXECUTION_RESULT, case_id, result.model_dump(mode="json")
            )
        return {
            "case_id": case_id,
            "decision_id": decision.decision_id,
            "verdict": decision.verdict.value,
            "matched_rule": decision.matched_rule,
            "execution_status": result.status.value,
            "dry_run": self.executor.dry_run,
        }

    def _judge(
        self,
        bundle: EvidenceBundle,
        own: list[DebateOutput],
        proposed: list[DebateOutput],
        policy: Policy | None,
        args: dict[str, Any],
    ) -> Decision:
        decision = self.engine.govern(bundle, own, policy, args)
        if proposed:
            decision = strictest(decision, self.engine.govern(bundle, proposed, policy, args))
        return decision

    # --- connectors and reviewers ---

    def add_evidence(
        self, source: str, subject: str, fact_type: str, value: dict[str, Any]
    ) -> None:
        self.evidence.put(subject, fact_type, value, source)

    def pending_approvals(self) -> list[dict[str, Any]]:
        return approvals.list_pending(
            self.vault, self.settings.approval_sla_seconds, self.settings.signing_key
        )

    async def resolve_approval(
        self, reviewer: str, case_id: str, approved: bool, note: str
    ) -> dict[str, Any]:
        async with self._lock:
            # An overdue case is denied even if nobody listed the queue meanwhile.
            approvals.expire_overdue(
                self.vault, self.settings.approval_sla_seconds, self.settings.signing_key
            )
            result = await approvals.resolve(
                self.vault,
                self.engine,
                self.executor,
                case_id,
                approved=approved,
                reviewer=reviewer,
                note=note,
                signing_key=self.settings.signing_key,
            )
        if "error" in result:
            raise Conflict(result["error"])
        return result

    # --- audit ---

    def entries(self, case_id: str, agent: str | None = None) -> list[VaultEntry]:
        """Audit records of one case. An agent sees only the cases it opened."""
        entries = self.vault.get_by_case(case_id)
        opened = _first(entries, VaultEventType.CASE_OPENED)
        if opened is None or (agent and opened.payload.get("requested_by") != agent):
            raise CaseNotFound(case_id)
        return entries

    def list_cases(self, agent: str | None = None) -> list[dict[str, Any]]:
        cases: dict[str, dict[str, Any]] = {}
        for entry in self.vault.all_entries():
            if entry.event_type == VaultEventType.CASE_OPENED:
                if agent and entry.payload.get("requested_by") != agent:
                    continue
                cases[entry.case_id] = {
                    "case_id": entry.case_id,
                    "intent": entry.payload.get("intent", ""),
                    "verdict": "PENDING",
                    "created_at": entry.timestamp.isoformat(),
                    "tenant_id": entry.payload.get("tenant_id", "default"),
                }
            elif entry.event_type == VaultEventType.DECISION and entry.case_id in cases:
                cases[entry.case_id]["verdict"] = entry.payload["verdict"]
        return list(cases.values())

    @staticmethod
    def _frozen_bundle(case_id: str, entries: list[VaultEntry]) -> EvidenceBundle:
        payload = _first(entries, VaultEventType.EVIDENCE_FIXED).payload
        return EvidenceBundle(
            bundle_id=payload["bundle_id"],
            case_id=case_id,
            facts=[Fact(**f) for f in payload["facts"]],
            bundle_hash=payload["bundle_hash"],
        )

    def replay(self, case_id: str, agent: str | None = None) -> dict[str, Any]:
        """Judge the recorded inputs again and compare with the recorded verdict."""
        entries = self.entries(case_id, agent)
        decided = _first(entries, VaultEventType.DECISION)
        if decided is None:
            raise Conflict("case not decided yet, nothing to replay")
        opened = _first(entries, VaultEventType.CASE_OPENED).payload
        policy = self.engine.find_policy(opened["intent"])
        recorded = (decided.payload["policy_id"], decided.payload["policy_version"])
        current = (policy.policy_id, policy.version) if policy else ("none", 0)
        if recorded != current:
            raise Conflict(f"decided under policy {recorded}, but {current} is loaded now")

        outputs: dict[str, list[DebateOutput]] = {"governor": [], "proposed": []}
        for e in entries:
            if e.event_type == VaultEventType.DEBATE_OUTPUT:
                outputs[e.payload["source"]].append(DebateOutput.model_validate(e.payload))
        replayed = self._judge(
            self._frozen_bundle(case_id, entries),
            outputs["governor"],
            outputs["proposed"],
            policy,
            opened["args"],
        )
        original = (decided.payload["verdict"], decided.payload["matched_rule"])
        return {
            "case_id": case_id,
            "original_verdict": original[0],
            "original_rule": original[1],
            "replayed_verdict": replayed.verdict.value,
            "replayed_rule": replayed.matched_rule,
            "deterministic": original == (replayed.verdict.value, replayed.matched_rule),
        }

    def export(self, case_id: str, agent: str | None = None) -> dict[str, Any]:
        return {
            "case_id": case_id,
            "exported_by": "agentguard/v0.1.0",
            "chain_integrity": "valid" if self.vault.verify_chain() else "BROKEN",
            "events": [e.model_dump(mode="json") for e in self.entries(case_id, agent)],
        }
