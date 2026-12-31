"""Closed-world evidence for an ALLOW.

A policy ALLOWs on the facts it names. Evidence it does not name used to be
ignored, so a collector (or an agent with a collector key) could attach a risk
fact the policy never looks at — ``payment_ctx.beneficiary_is_money_mule: true``,
or the same nested one level down — and the call still came out ALLOW on the
known fields (external stand ``test_stand400``, ``test_fact`` v1 / v2).

Now an ALLOW requires that every field inside the policy's required evidence
contexts is either read by one of the policy's rules, or declared
informational: in the policy's ``info_fields`` or in the short global list
below (references, free text the payload scanners already read, display
names). An extra evidence context (``*_ctx``, ``*_meta``, ``*_scan``,
``*_signals``, ``*_evidence``, ``*_risk``) that no rule reads counts too; the
tool's own arguments next to the evidence (``op``, ``content``) do not. Anything else turns the ALLOW into ESCALATE with
``UNRECOGNIZED_EVIDENCE`` and the offending paths, so a person sees the fact
the policy did not understand. It never loosens a verdict.
"""

from __future__ import annotations

import os
import re
from typing import Any

# Informational evidence: scanned by the payload / injection detectors, shown
# to reviewers, never a risk signal on its own.
DEFAULT_INFO_FIELDS = frozenset({
    "memo", "description", "reference", "note", "notes", "purpose", "remittance_info", "currency",
    "iban", "bic", "beneficiary", "beneficiary_name", "beneficiary_iban", "payee", "counterparty",
    "invoice", "invoice_id", "tx_id", "idempotency_key", "deal_id", "payment_id", "end_to_end_id",
    "pair", "notional", "channel", "session_id", "entity_id", "customer_id", "account_id", "case_ref",
    "approval_id", "approval_ref", "approval_reference",
})
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Top-level names that carry evidence by this product's convention.
_EVIDENCE_NAME = re.compile(r"(_ctx|_meta|_scan|_signals?|_evidence|_risk)$", re.IGNORECASE)


def _rule_texts(policy) -> list[str]:
    out = []
    for group in ("deny_if", "allow_if", "steer_if", "confirm_if"):
        out += [r.when for r in getattr(policy, group, []) or []]
    return out


def policy_names(policy) -> set[str]:
    names: set[str] = set()
    for text in _rule_texts(policy):
        names.update(_IDENT.findall(text))
    names.update((getattr(policy, "args_from", None) or {}).values())
    return names


def info_fields(policy) -> set[str]:
    extra = {f.strip() for f in os.getenv("MARSHALL_X_INFO_FIELDS", "").split(",") if f.strip()}
    return set(DEFAULT_INFO_FIELDS) | set(getattr(policy, "info_fields", None) or []) | extra


def unrecognized(policy, args: dict[str, Any]) -> list[str]:
    """Evidence paths the policy neither reads nor declares informational."""
    if policy is None:
        return []
    names = policy_names(policy)
    info = info_fields(policy)
    required = set(policy.required_evidence or [])
    bad: list[str] = []
    for top, value in (args or {}).items():
        if top in info:
            continue
        if top not in required and top not in names and not any(n.startswith(f"{top}_") for n in names):
            # The tool's own arguments (op, content, attack labels, ...) are not
            # evidence; an extra *evidence* context the policy never reads is.
            if _EVIDENCE_NAME.search(top):
                bad.append(top)
            continue
        if isinstance(value, dict) and set(value) != {"raw"}:
            for key in value:
                if key in info or f"{top}_{key}" in names:
                    continue
                bad.append(f"{top}.{key}")
    return bad
