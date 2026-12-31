"""Policy DSL: load YAML policies into typed structures."""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class PolicyRule(BaseModel):
    id: str
    when: str
    description: str = ""
    # Only for steer_if / confirm_if: what the agent or the confirming person is told.
    guidance: str = ""


class Policy(BaseModel):
    policy_id: str = Field(alias="policy")
    version: int = 1
    scope: str = ""
    # Extra intents this policy governs besides ``<anything>.<tool>``.
    intents: list[str] = Field(default_factory=list)
    # Tool argument -> context name, so the signed plan names its exact target.
    args_from: dict[str, str] = Field(default_factory=dict)
    required_evidence: list[str] = Field(default_factory=list)
    # Evidence fields that are informational only (free text, references): an
    # ALLOW needs every evidence field to be read by a rule or listed here
    # (see marshall_x/governor/evidence_schema.py).
    info_fields: list[str] = Field(default_factory=list)
    deny_if: list[PolicyRule] = Field(default_factory=list)
    allow_if: list[PolicyRule] = Field(default_factory=list)
    # Intervention modes. steer_if is checked after deny_if and before allow_if: a
    # match returns STEER with the rule's guidance instead of a flat DENY. confirm_if is
    # checked only once an allow rule matched: a match holds the allowed plan for the
    # requester's confirmation (CONFIRM) instead of executing it at once.
    steer_if: list[PolicyRule] = Field(default_factory=list)
    confirm_if: list[PolicyRule] = Field(default_factory=list)
    escalate_to: str = ""
    # Verdict when no deny/allow rule matches. "escalate" (default) sends the
    # case to a human; "deny" fails fully closed. Honoured by the Governor's
    # fallthrough. Legacy snapshots without this field load as "escalate".
    default: str = "escalate"
    # How the verdict is applied (Geordie-style intervention modes, never looser
    # than the rules in live mode): "enforce" applies the verdict as is; "confirm"
    # sends every ALLOW to a person first; "guide" keeps the verdict and attaches
    # `guide_to`, the approved way to get the job done; "monitor" is for trial
    # runs only and is applied as "enforce" when actions really execute.
    mode: Literal["enforce", "confirm", "guide", "monitor"] = "enforce"
    guide_to: str = ""

    model_config = {"populate_by_name": True}

    def snapshot(self) -> dict:
        """The exact rules used, serialized so a decision can be replayed against
        the policy as it stood at decision time (not a later edited version)."""
        snap = self.model_dump(mode="json", by_alias=True)
        # Newer optional fields are left out at their defaults, so a policy written
        # before them keeps the same content hash and old signatures keep matching
        # (replay and the offline verifier recompute it from stored snapshots).
        if snap.get("mode") == "enforce":
            snap.pop("mode")
        if not snap.get("guide_to"):
            snap.pop("guide_to", None)
        for key in ("steer_if", "confirm_if", "info_fields"):
            if not snap.get(key):
                snap.pop(key, None)
        for key in ("deny_if", "allow_if", "steer_if", "confirm_if"):
            for rule in snap.get(key, []):
                if not rule.get("guidance"):
                    rule.pop("guidance", None)
        return snap

    def sha256(self) -> str:
        """Stable content hash of this policy (AI Act art 12 audit trail)."""
        canonical = json.dumps(self.snapshot(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _strict_mode() -> bool:
    return os.environ.get("MARSHALL_X_POLICY_STRICT", "false").lower() in ("true", "1", "yes")


def load_policy(yaml_path: str | Path, *, strict: bool | None = None) -> Policy:
    path = Path(yaml_path)
    with path.open() as f:
        data = yaml.safe_load(f)
    policy = Policy(**data)
    _validate_policy(policy, path, strict=_strict_mode() if strict is None else strict)
    return policy


def _validate_policy(policy: Policy, path: str | Path, *, strict: bool) -> None:
    """Run the policy analyzer at load time. Blocking issues (unparseable rule,
    duplicate id, bad default) always refuse the load; in strict mode a warning
    (shadowed rule, non-deny default) is also fatal. Otherwise warnings are
    logged so a misconfigured policy is never silently trusted."""
    # Imported lazily to avoid a circular import (analyzer imports Policy).
    from marshall_x.governor.analyzer import PolicyError, analyze_policy, errors, warnings

    issues = analyze_policy(policy, require_default_deny=strict)
    errs = errors(issues)
    warns = warnings(issues)
    for w in warns:
        logger.warning("policy %s [%s]: %s", path, w.code, w.message)
    fatal = errs + (warns if strict else [])
    if fatal:
        detail = "; ".join(f"[{i.code}] {i.message}" for i in fatal)
        raise PolicyError(f"policy {path} rejected: {detail}")


def load_policies_dir(dir_path: str | Path, *, strict: bool | None = None) -> dict[str, Policy]:
    directory = Path(dir_path)
    policies: dict[str, Policy] = {}
    for path in sorted(directory.glob("*.yaml")):
        policy = load_policy(path, strict=strict)
        policies[policy.policy_id] = policy
    return policies
