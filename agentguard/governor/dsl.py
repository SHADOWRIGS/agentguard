"""Policy DSL: load YAML policies into typed structures."""

from __future__ import annotations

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
    # Arguments the tool may be called with; anything else is refused.
    args: list[str] = Field(default_factory=list)
    # The argument naming what the action acts on. The Governor service only
    # accepts evidence recorded about exactly this value.
    subject_arg: str = ""
    required_evidence: list[str] = Field(default_factory=list)
    deny_if: list[PolicyRule] = Field(default_factory=list)
    allow_if: list[PolicyRule] = Field(default_factory=list)
    escalate_to: str = ""

    model_config = {"populate_by_name": True}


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
