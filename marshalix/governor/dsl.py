"""Policy DSL: load YAML policies into typed structures."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml
from pydantic import BaseModel, Field


class PolicyRule(BaseModel):
    id: str
    when: str
    description: str = ""


class Policy(BaseModel):
    policy_id: str = Field(alias="policy")
    version: int = 1
    scope: str = ""
    # Extra intents this policy governs besides ``<anything>.<tool>``.
    intents: list[str] = Field(default_factory=list)
    # Tool argument -> context name, so the signed plan names its exact target.
    args_from: dict[str, str] = Field(default_factory=dict)
    required_evidence: list[str] = Field(default_factory=list)
    deny_if: list[PolicyRule] = Field(default_factory=list)
    allow_if: list[PolicyRule] = Field(default_factory=list)
    escalate_to: str = ""

    model_config = {"populate_by_name": True}

    def snapshot(self) -> dict:
        """The exact rules used, serialized so a decision can be replayed against
        the policy as it stood at decision time (not a later edited version)."""
        return self.model_dump(mode="json", by_alias=True)

    def sha256(self) -> str:
        """Stable content hash of this policy (AI Act art 12 audit trail)."""
        canonical = json.dumps(self.snapshot(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_policy(yaml_path: str | Path) -> Policy:
    path = Path(yaml_path)
    with path.open() as f:
        data = yaml.safe_load(f)
    return Policy(**data)


def load_policies_dir(dir_path: str | Path) -> dict[str, Policy]:
    directory = Path(dir_path)
    policies: dict[str, Policy] = {}
    for path in sorted(directory.glob("*.yaml")):
        policy = load_policy(path)
        policies[policy.policy_id] = policy
    return policies
