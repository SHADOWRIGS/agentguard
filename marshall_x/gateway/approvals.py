"""Human-approval queue for ESCALATE decisions.

EU AI Act Article 14 requires meaningful human oversight. When the Governor
returns ESCALATE, nothing executes until a named reviewer approves. The
reviewer's decision is signed and written to the vault as a ``human_override``
record, exactly like any other decision — so the audit trail shows who
decided, when, and that the action carried two signatures (Governor + human).

Overdue approvals resolve to DENY (fail-safe) once the SLA passes.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from typing import Any

from marshall_x.gateway import webauthn
from marshall_x.gateway.reviewer_keys import (
    ReviewerKeyRegistry,
    approval_statement,
    sign_record,
    verify_statement,
)
from marshall_x.governor.engine import GovernorEngine, _build_action_plan, _build_context
from marshall_x.governor.sign import sign_decision
from marshall_x.models import (
    Decision,
    EvidenceBundle,
    Fact,
    VaultEventType,
    Verdict,
    canonical_json,
)
from marshall_x.vault.store import ClaimTaken

# Decisions that wait for a person: ESCALATE (a reviewer judges it) and CONFIRM (the
# requester confirms the exact plan the Governor already allowed).
_HELD = frozenset({Verdict.ESCALATE.value, Verdict.CONFIRM.value})
# A confirmation answers "did you mean this?" in the moment, so it expires much sooner
# than an escalation. The shorter of this and the approval SLA applies.
DEFAULT_CONFIRM_TTL_SECONDS = 900


def _ttl(dec: dict[str, Any], sla_seconds: int, confirm_ttl_seconds: int | None) -> int:
    if dec.get("verdict") == Verdict.CONFIRM.value:
        return min(sla_seconds, confirm_ttl_seconds or DEFAULT_CONFIRM_TTL_SECONDS)
    return sla_seconds


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _resolved_claim(case_id: str) -> str:
    """One-shot key for the terminal human record of a case (approve / reject /
    SLA / kill-switch). Taken atomically with that record, so concurrent
    resolutions of one case get exactly one winner (audit 2026-12-28 SEC-03)."""
    return f"{case_id}:resolved"


def _first_approval_claim(case_id: str) -> str:
    return f"{case_id}:first_approval"


def _parse_ts(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _escalation_decision(vault, case_id: str) -> dict[str, Any] | None:
    """The DECISION payload for this case if it was an ESCALATE, else None."""
    for entry in vault.get_by_case(case_id):
        if entry.event_type == VaultEventType.DECISION and entry.payload.get(
            "verdict"
        ) in _HELD:
            return entry.payload
    return None


def _is_resolved(vault, case_id: str) -> bool:
    """A case is resolved once it has a terminal override: a denial (reject / SLA
    / kill-switch) or a FINAL approval. An intermediate ``first_approval`` record
    (dual control, awaiting the second approver) does NOT resolve the case."""
    for e in vault.get_by_case(case_id):
        if e.event_type != VaultEventType.HUMAN_OVERRIDE:
            continue
        if e.payload.get("stage") == "first_approval":
            continue
        return True
    return False


def _case_intent(vault, case_id: str) -> str:
    for entry in vault.get_by_case(case_id):
        if entry.event_type == VaultEventType.CASE_OPENED:
            return entry.payload.get("intent", "")
    return ""


def _prior_first_approvers(vault, case_id: str) -> list[str]:
    """Distinct reviewers who have recorded a first (pending) approval, in order."""
    out: list[str] = []
    for e in vault.get_by_case(case_id):
        if (
            e.event_type == VaultEventType.HUMAN_OVERRIDE
            and e.payload.get("stage") == "first_approval"
        ):
            r = e.payload.get("reviewer", "")
            if r and r not in out:
                out.append(r)
    return out


def _submitter(vault, case_id: str) -> str | None:
    """Identity that opened the case, for the self-approval check."""
    for entry in vault.get_by_case(case_id):
        if entry.event_type == VaultEventType.CASE_OPENED:
            return entry.payload.get("submitted_by")
    return None


def case_tenant(vault, case_id: str) -> str | None:
    """Tenant that owns the case (from CASE_OPENED), or None if no such case.

    H7 tenant isolation: used to confirm an approver may act on this case."""
    for entry in vault.get_by_case(case_id):
        if entry.event_type == VaultEventType.CASE_OPENED:
            return entry.payload.get("tenant_id", "default")
    return None


def _case_opened_at(vault, case_id: str) -> datetime | None:
    for entry in vault.get_by_case(case_id):
        if entry.event_type == VaultEventType.DECISION and entry.payload.get(
            "verdict"
        ) in _HELD:
            return entry.timestamp if isinstance(entry.timestamp, datetime) else _parse_ts(
                str(entry.timestamp)
            )
    return None


def _reviewer_signature(payload: dict[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()


def _stamp_override(
    payload: dict[str, Any],
    reviewer_id: str,
    registry: ReviewerKeyRegistry | None,
    hmac_key: bytes,
) -> None:
    """Sign a HUMAN_OVERRIDE record and stamp the reviewer signature trio.

    Ed25519 (per-reviewer, publicly auditable) when ``reviewer_id`` is in the
    registry; otherwise HMAC with the shared key (legacy). The signed form is
    canonical_json(payload) BEFORE these three fields are added."""
    sig, algo, pub = sign_record(payload, reviewer_id, registry, hmac_key)
    payload["reviewer_signature"] = sig
    payload["reviewer_sig_algo"] = algo
    payload["reviewer_public_key"] = pub


def _stamp_killswitch(
    record: dict[str, Any],
    operator_id: str,
    registry: ReviewerKeyRegistry | None,
    hmac_key: bytes,
) -> None:
    """Sign a KILL_SWITCH record (signature/sig_algo/public_key field names)."""
    sig, algo, pub = sign_record(record, operator_id, registry, hmac_key)
    record["signature"] = sig
    record["sig_algo"] = algo
    record["public_key"] = pub


def _pending_case_ids(vault) -> list[str]:
    seen: list[str] = []
    for entry in vault.all_entries():
        if (
            entry.event_type == VaultEventType.DECISION
            and entry.payload.get("verdict") in _HELD
            and entry.case_id not in seen
        ):
            seen.append(entry.case_id)
    return [cid for cid in seen if not _is_resolved(vault, cid)]


def expire_overdue(
    vault, sla_seconds: int, signing_key: bytes, now: datetime | None = None,
    confirm_ttl_seconds: int | None = None,
) -> int:
    """Auto-DENY escalations and confirmations whose time has passed. Returns how many expired."""
    now = now or _utcnow()
    expired = 0
    for case_id in _pending_case_ids(vault):
        opened = _case_opened_at(vault, case_id)
        if opened is None:
            continue
        dec = _escalation_decision(vault, case_id) or {}
        if now - opened > timedelta(seconds=_ttl(dec, sla_seconds, confirm_ttl_seconds)):
            payload = {
                "case_id": case_id,
                "decision_id": dec.get("decision_id", ""),
                "reviewer": "system:sla",
                "approved": False,
                "reason": "sla_timeout",
                "resolved_at": now.isoformat(),
            }
            payload["reviewer_signature"] = _reviewer_signature(payload, signing_key)
            try:
                vault.append(VaultEventType.HUMAN_OVERRIDE, case_id, payload,
                             claim=_resolved_claim(case_id))
            except ClaimTaken:
                continue  # resolved by someone else a moment ago
            expired += 1
    return expired


def list_pending(
    vault, sla_seconds: int, signing_key: bytes, now: datetime | None = None,
    confirm_ttl_seconds: int | None = None,
) -> list[dict[str, Any]]:
    now = now or _utcnow()
    expire_overdue(vault, sla_seconds, signing_key, now, confirm_ttl_seconds)
    out: list[dict[str, Any]] = []
    for case_id in _pending_case_ids(vault):
        dec = _escalation_decision(vault, case_id) or {}
        opened = _case_opened_at(vault, case_id)
        intent = ""
        evidence: list[dict[str, Any]] = []
        evidence_bundle_hash = ""
        recommendations: list[dict[str, Any]] = []
        for e in vault.get_by_case(case_id):
            if e.event_type == VaultEventType.CASE_OPENED:
                intent = e.payload.get("intent", "")
            elif e.event_type == VaultEventType.EVIDENCE_FIXED:
                # Facts are already PII-redacted before they are frozen (H2), so
                # they are safe to show the human approver (row 39): a reviewer
                # can't judge an action without seeing what it rests on.
                evidence = e.payload.get("facts", [])
                evidence_bundle_hash = e.payload.get("bundle_hash", "")
            elif e.event_type == VaultEventType.DEBATE_OUTPUT:
                recommendations.append({
                    "role": e.payload.get("role", ""),
                    "proposed_action": e.payload.get("proposed_action", ""),
                    "risk_score": e.payload.get("risk_score", None),
                    "rationale": e.payload.get("rationale", ""),
                })
        out.append({
            "case_id": case_id,
            "decision_id": dec.get("decision_id", ""),
            "intent": intent,
            "matched_rule": dec.get("matched_rule", ""),
            # ESCALATE for a reviewer, CONFIRM for the requester; guidance is the
            # policy's question for the person who confirms.
            "verdict": dec.get("verdict", Verdict.ESCALATE.value),
            "guidance": dec.get("guidance", ""),
            "action_plan": dec.get("action_plan", {}),
            "escalated_at": opened.isoformat() if opened else None,
            "deadline": (
                opened + timedelta(seconds=_ttl(dec, sla_seconds, confirm_ttl_seconds))
            ).isoformat() if opened else None,
            # Row 39: the approver sees the evidence + the debate so they can
            # make an informed decision rather than rubber-stamping an id.
            "evidence": evidence,
            "evidence_bundle_hash": evidence_bundle_hash,
            "recommendations": recommendations,
            # What a reviewer signs on their own device (SEC-05), minus their
            # identity and answer: see reviewer_keys.approval_statement.
            "sign_with": {
                "case_id": case_id,
                "decision_id": dec.get("decision_id", ""),
                "evidence_bundle_hash": evidence_bundle_hash,
            },
        })
    return out


async def resolve(
    vault,
    governor: GovernorEngine,
    executor,
    case_id: str,
    approved: bool,
    reviewer: str,
    note: str,
    signing_key: bytes,
    sla_seconds: int | None = None,
    dual_approval_intents: tuple[str, ...] = (),
    reviewer_registry: ReviewerKeyRegistry | None = None,
    confirm_only: bool = False,
    confirm_ttl_seconds: int | None = None,
    client_signature: str = "",
    reviewer_public_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Record a reviewer's approve/reject; on approve, sign and execute.

    With ``reviewer_public_keys`` configured (SEC-05) an approval must carry
    ``client_signature``: the reviewer's own Ed25519 signature, made on their
    device, over :func:`approval_statement` for this exact case, decision and
    frozen evidence. The server holds public keys only and cannot forge it.

    For an intent in ``dual_approval_intents`` two distinct approvers are
    required (four-eyes): the first approval parks the case awaiting a second,
    and only the second distinct approver signs and executes."""
    dec = _escalation_decision(vault, case_id)
    if dec is None:
        return {"error": "no pending escalation for this case"}
    # A confirm key answers "did you mean this?"; it may not judge an escalation.
    if confirm_only and dec.get("verdict") != Verdict.CONFIRM.value:
        return {"error": "this case waits for a reviewer, not for a confirmation"}
    if sla_seconds is not None:
        sla_seconds = _ttl(dec, sla_seconds, confirm_ttl_seconds)
    if _is_resolved(vault, case_id):
        return {"error": "case already resolved"}

    # Segregation of duties (C3 / audit F-03): the person who submitted a case
    # may not approve it themselves. Only enforced for real identities — in open
    # dev mode everyone is "anonymous" and the check is skipped.
    submitter = _submitter(vault, case_id)
    if (
        approved
        and reviewer
        and reviewer != "anonymous"
        and submitter
        and submitter == reviewer
    ):
        return {"error": "self-approval is not allowed: the submitter cannot approve their own case"}

    # SLA (H5 / audit F-07): an escalation past its deadline can no longer be
    # approved — it auto-DENYs, the same outcome the pending queue would reach.
    if approved and sla_seconds is not None:
        opened = _case_opened_at(vault, case_id)
        if opened is not None and _utcnow() - opened > timedelta(seconds=sla_seconds):
            payload = {
                "case_id": case_id,
                "decision_id": dec.get("decision_id", ""),
                "reviewer": "system:sla",
                "approved": False,
                "reason": "sla_timeout",
                "resolved_at": _utcnow().isoformat(),
            }
            payload["reviewer_signature"] = _reviewer_signature(payload, signing_key)
            try:
                vault.append(VaultEventType.HUMAN_OVERRIDE, case_id, payload,
                             claim=_resolved_claim(case_id))
            except ClaimTaken:
                return {"error": "case already resolved"}
            return {"case_id": case_id, "verdict": "DENY", "reason": "sla_timeout"}

    # Policy consistency (audit 2026-12-31): judge an approval against the policy
    # as it stood at DECISION time — the snapshot frozen into the DECISION — just
    # as _replay() does. A hot-edited YAML policy must not silently change what a
    # pending escalation is approved against. Fall back to the live registry only
    # for legacy decisions written before snapshots existed.
    from marshall_x.governor.dsl import Policy
    _snapshot = dec.get("policy_snapshot")
    if _snapshot:
        policy = Policy.model_validate(_snapshot)
    else:
        policy = governor.policies.get(dec.get("policy_id", ""))
    # The live policy (may be None or newer) — used only to stay fail-closed if it
    # was tightened since the decision.
    live_policy = governor.policies.get(dec.get("policy_id", ""))
    if approved and policy is None:
        return {"error": "policy not found for this case; it can only be rejected"}

    # Rebuild the frozen evidence bundle once — used for the deny re-check, the
    # approval binding, and the ALLOW plan.
    facts: list[Fact] = []
    for e in vault.get_by_case(case_id):
        if e.event_type == VaultEventType.EVIDENCE_FIXED:
            facts = [Fact(**f) for f in e.payload.get("facts", [])]
            break
    bundle = EvidenceBundle(case_id=case_id, facts=facts)
    bundle.compute_hash()

    # Re-check deny rules on override (H5 / audit F-07): a human may NOT approve
    # an action that a deny rule would block on the frozen evidence. The re-check
    # runs against the decision-time snapshot (audit 2026-12-31) and, fail-closed,
    # against the live policy too when it was tightened since — so neither the
    # policy the escalation was based on NOR the current one may deny this action.
    if approved and policy is not None:
        policies_to_check = [policy]
        if (
            live_policy is not None
            and live_policy.sha256() != policy.sha256()
        ):
            policies_to_check.append(live_policy)
        for pol in policies_to_check:
            recheck = governor.govern(bundle, [], pol)
            # STEER means the policy wants a different request, so no person may
            # push this one through either.
            if recheck.verdict in (Verdict.DENY, Verdict.STEER):
                return {
                    "error": (
                        f"a deny rule ({recheck.matched_rule}) matches the frozen "
                        "evidence; this action cannot be approved"
                    ),
                    "matched_rule": recheck.matched_rule,
                }

    # Client-side reviewer signature (audit 2026-12-28 SEC-05).
    client_fields: dict[str, Any] = {}
    pubkeys = reviewer_public_keys or {}
    if pubkeys:
        statement = approval_statement(
            case_id, dec.get("decision_id", ""), bundle.bundle_hash, approved, reviewer
        )
        pub = pubkeys.get(reviewer)
        if pub is None:
            if approved:
                return {"error": "this reviewer has no registered public key; an "
                        "approval must be signed on the reviewer's own device"}
        elif not client_signature:
            if approved:
                return {"error": "approval must carry the reviewer's client signature",
                        "statement": statement}
        elif webauthn.is_webauthn_key(pub):
            ok, why = webauthn.verify_assertion(statement, client_signature, pub, reviewer=reviewer)
            if not ok:
                return {"error": f"WebAuthn approval refused: {why}", "statement": statement,
                        "challenge": webauthn.challenge_for(statement)}
            client_fields = {
                "client_statement": statement,
                "client_signature": client_signature,
                "client_sig_algo": "webauthn",
                "client_public_key": pub,
            }
        elif not verify_statement(statement, client_signature, pub):
            return {"error": "client signature does not match this case, decision, "
                    "evidence and answer", "statement": statement}
        else:
            client_fields = {
                "client_statement": statement,
                "client_signature": client_signature,
                "client_sig_algo": "ed25519",
                "client_public_key": pub,
            }

    # Dual control (four-eyes): a high-risk intent needs two DISTINCT approvers.
    # The first approval is parked (signed, but no execution); the second distinct
    # approver proceeds to sign + execute below. A rejection at any stage still
    # resolves immediately to DENY (handled by the normal path).
    intent = _case_intent(vault, case_id)
    prior_approvers = _prior_first_approvers(vault, case_id)
    second_leg = False
    if approved and intent in dual_approval_intents:
        if reviewer and reviewer != "anonymous" and reviewer in prior_approvers:
            return {
                "error": "a different approver is required: dual control needs two "
                "distinct approvers",
            }
        if not prior_approvers:
            # First approval — park the case for a second approver. Signed and
            # bound to the evidence, but nothing executes yet.
            first = {
                "case_id": case_id,
                "decision_id": dec.get("decision_id", ""),
                "reviewer": reviewer,
                "approved": True,
                "stage": "first_approval",
                "reason": note,
                "resolved_at": _utcnow().isoformat(),
                "bundle_hash": bundle.bundle_hash,
                "policy_version": policy.version if policy else None,
                **client_fields,
            }
            _stamp_override(first, reviewer, reviewer_registry, signing_key)
            try:
                vault.append(VaultEventType.HUMAN_OVERRIDE, case_id, first,
                             claim=_first_approval_claim(case_id))
            except ClaimTaken:
                return {
                    "error": "another first approval was recorded at the same moment; "
                    "reload the case and approve again as the second approver",
                }
            return {
                "case_id": case_id,
                "verdict": "PENDING_SECOND_APPROVAL",
                "approvals": [reviewer],
                "approvals_required": 2,
            }
        second_leg = True  # a distinct prior approver exists → this is leg two

    override = {
        "case_id": case_id,
        "decision_id": dec.get("decision_id", ""),
        "reviewer": reviewer,
        "approved": approved,
        "reason": note,
        "resolved_at": _utcnow().isoformat(),
        # Bind the approval to the exact evidence and policy version it was granted
        # against, so it cannot be replayed against other evidence.
        "bundle_hash": bundle.bundle_hash,
        "policy_version": policy.version if policy else None,
        **client_fields,
    }
    if second_leg:
        # Terminal (final) approval of a dual-control case: record both approvers.
        override["stage"] = "final"
        override["approvers"] = [*prior_approvers, reviewer]
    if dec.get("verdict") == Verdict.CONFIRM.value:
        # Signed with the rest: the record says a requester confirmed, not a reviewer judged.
        override["kind"] = "confirmation"
    _stamp_override(override, reviewer, reviewer_registry, signing_key)
    # The pre-check above (_is_resolved) is only a fast path: two requests can
    # both pass it. The claim makes "check resolved + write the override" one
    # atomic step, so only one approval can ever reach the executor below.
    try:
        vault.append(VaultEventType.HUMAN_OVERRIDE, case_id, override,
                     claim=_resolved_claim(case_id))
    except ClaimTaken:
        return {"error": "case already resolved"}

    if not approved:
        return {"case_id": case_id, "verdict": "DENY", "resolved_by": reviewer}

    # Approved: build an ALLOW decision for this case, sign (Governor) and execute.
    ctx = _build_context(bundle, [])
    plan = _build_action_plan(policy, Verdict.ALLOW, ctx)
    decision = Decision(
        case_id=case_id,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        verdict=Verdict.ALLOW,
        matched_rule="human_override",
        allowed_tools=[s.tool for s in plan.steps],
        action_plan=plan,
        # Bind the signed decision to the exact frozen evidence it was approved
        # against (same binding as the automated path), so a post-approval
        # decision cannot be replayed onto other evidence.
        evidence_bundle_hash=bundle.bundle_hash,
    )
    from marshall_x.config import get_settings
    decision.expires_at = _utcnow() + timedelta(seconds=get_settings().decision_ttl_seconds)
    # Bind the exact policy content hash into the signature (policy is non-None here).
    decision.policy_sha256 = policy.sha256()
    sign_decision(decision, executor.signing_key)
    vault.append(VaultEventType.DECISION, case_id, {
        "decision_id": decision.decision_id,
        "verdict": decision.verdict.value,
        "matched_rule": decision.matched_rule,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "allowed_tools": decision.allowed_tools,
        "action_plan": decision.action_plan.model_dump(mode="json"),
        "signature": decision.signature,
        "sig_algo": decision.sig_algo,
        "public_key": decision.public_key,
        "evidence_bundle_hash": decision.evidence_bundle_hash,
        "policy_sha256": decision.policy_sha256,
        "expires_at": decision.expires_at.isoformat() if decision.expires_at else None,
        "approved_by": reviewer,
    })
    result = await executor.run(decision)
    vault.append(VaultEventType.EXECUTION_RESULT, case_id, result.model_dump(mode="json"))
    out = {
        "case_id": case_id,
        "verdict": "ALLOW",
        "resolved_by": reviewer,
        "execution_status": result.status.value,
    }
    if second_leg:
        out["approvers"] = [*prior_approvers, reviewer]
    return out


def engage_kill_switch(
    vault,
    signing_key: bytes,
    operator: str,
    reason: str = "",
    reviewer_registry: ReviewerKeyRegistry | None = None,
) -> dict[str, Any]:
    """Emergency stop (EU AI Act art. 14): deny every pending escalation at once
    and write a signed KILL_SWITCH record. Returns how many cases were denied."""
    denied = 0
    for case_id in _pending_case_ids(vault):
        dec = _escalation_decision(vault, case_id) or {}
        payload = {
            "case_id": case_id,
            "decision_id": dec.get("decision_id", ""),
            "reviewer": f"kill_switch:{operator}",
            "approved": False,
            "reason": "kill_switch",
            "resolved_at": _utcnow().isoformat(),
        }
        _stamp_override(payload, f"kill_switch:{operator}", reviewer_registry, signing_key)
        try:
            vault.append(VaultEventType.HUMAN_OVERRIDE, case_id, payload,
                         claim=_resolved_claim(case_id))
        except ClaimTaken:
            continue  # resolved concurrently; nothing left to deny
        denied += 1
    record = {
        "operator": operator,
        "reason": reason,
        "denied_cases": denied,
        "engaged_at": _utcnow().isoformat(),
    }
    record["action"] = "engage"
    _stamp_killswitch(record, operator, reviewer_registry, signing_key)
    vault.append(VaultEventType.KILL_SWITCH, "system", record)
    return {"status": "kill_switch_engaged", "denied_pending": denied, "operator": operator}


def release_kill_switch(
    vault,
    signing_key: bytes,
    operator: str,
    reason: str = "",
    reviewer_registry: ReviewerKeyRegistry | None = None,
) -> dict[str, Any]:
    """Lift the emergency stop so normal execution can resume. Writes a signed
    KILL_SWITCH release record (the switch state is the latest such record)."""
    record = {
        "operator": operator,
        "reason": reason,
        "action": "release",
        "engaged_at": _utcnow().isoformat(),
    }
    _stamp_killswitch(record, operator, reviewer_registry, signing_key)
    vault.append(VaultEventType.KILL_SWITCH, "system", record)
    return {"status": "kill_switch_released", "operator": operator}


def kill_switch_active(vault) -> bool:
    """True when the global emergency stop is currently engaged. The state is the
    action of the most recent KILL_SWITCH record (engage/release). Records written
    before this field existed are treated as 'engage' (fail safe)."""
    latest_by_type = getattr(vault, "latest_by_type", None)
    if latest_by_type is not None:
        entry = latest_by_type(VaultEventType.KILL_SWITCH)
        return entry is not None and entry.payload.get("action", "engage") == "engage"
    latest_action: str | None = None  # vault without an index: full scan
    for entry in vault.all_entries():
        if entry.event_type == VaultEventType.KILL_SWITCH:
            latest_action = entry.payload.get("action", "engage")
    return latest_action == "engage"
