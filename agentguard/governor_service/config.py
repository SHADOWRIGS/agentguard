"""Governor service settings. Anything missing or unsafe stops the start."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

_KNOWN_SIGNING_KEYS = {"agentguard-dev-key", "change-me-in-production"}
_MIN_SECRET_LENGTH = 16


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class GovernorSettings:
    signing_key: bytes
    # Three separate roles, each a {key: name} map. No key may hold two roles:
    # an agent must not be able to supply its own evidence or approve itself.
    agent_keys: dict[str, str]
    evidence_keys: dict[str, str]
    reviewer_keys: dict[str, str]
    policies_dir: str = "policies"
    vault_path: str = ":memory:"
    evidence_path: str = ":memory:"
    dry_run: bool = True
    evidence_ttl_seconds: int = 900
    approval_sla_seconds: int = 86400


def _parse_keys(var: str, raw: str) -> dict[str, str]:
    """Parse ``name:key,name:key``."""
    keys: dict[str, str] = {}
    for item in filter(None, (part.strip() for part in raw.split(","))):
        name, sep, key = item.partition(":")
        if not sep or not name or len(key) < _MIN_SECRET_LENGTH:
            raise ConfigError(
                f"{var}: expected name:key pairs, keys of {_MIN_SECRET_LENGTH}+ characters"
            )
        if key in keys:
            raise ConfigError(f"{var}: the same key is listed twice")
        keys[key] = name
    if not keys:
        raise ConfigError(f"{var} is not set")
    return keys


def load_governor_settings(env: Mapping[str, str] | None = None) -> GovernorSettings:
    env = os.environ if env is None else env

    signing_key = env.get("AGENTGUARD_SIGNING_KEY", "")
    if signing_key in _KNOWN_SIGNING_KEYS or len(signing_key) < _MIN_SECRET_LENGTH:
        raise ConfigError(
            f"AGENTGUARD_SIGNING_KEY must be a private value of {_MIN_SECRET_LENGTH}+ characters"
        )

    roles = {
        var: _parse_keys(var, env.get(var, ""))
        for var in (
            "AGENTGUARD_GOVERNOR_AGENT_KEYS",
            "AGENTGUARD_GOVERNOR_EVIDENCE_KEYS",
            "AGENTGUARD_GOVERNOR_REVIEWER_KEYS",
        )
    }
    every_key = [k for keys in roles.values() for k in keys] + [signing_key]
    if len(every_key) != len(set(every_key)):
        raise ConfigError("agent, evidence, reviewer and signing keys must all be different")

    vault_path = env.get("AGENTGUARD_VAULT_PATH", "")
    if not vault_path or vault_path == ":memory:":
        raise ConfigError("AGENTGUARD_VAULT_PATH must be a file: the audit trail has to persist")

    dry_run = env.get("AGENTGUARD_DRY_RUN", "true").lower()
    if dry_run not in ("true", "1", "yes", "false", "0", "no"):
        raise ConfigError("AGENTGUARD_DRY_RUN must be true or false")

    return GovernorSettings(
        signing_key=signing_key.encode(),
        agent_keys=roles["AGENTGUARD_GOVERNOR_AGENT_KEYS"],
        evidence_keys=roles["AGENTGUARD_GOVERNOR_EVIDENCE_KEYS"],
        reviewer_keys=roles["AGENTGUARD_GOVERNOR_REVIEWER_KEYS"],
        policies_dir=env.get("AGENTGUARD_POLICIES_DIR", "policies"),
        vault_path=vault_path,
        evidence_path=env.get("AGENTGUARD_EVIDENCE_PATH", "") or f"{vault_path}.evidence",
        dry_run=dry_run in ("true", "1", "yes"),
        evidence_ttl_seconds=int(env.get("AGENTGUARD_EVIDENCE_TTL_SECONDS", "900")),
        approval_sla_seconds=int(env.get("AGENTGUARD_APPROVAL_SLA_SECONDS", "86400")),
    )
