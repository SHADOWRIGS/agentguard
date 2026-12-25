"""PolicyStore — load, index, and retrieve versioned YAML policies."""

from __future__ import annotations

from pathlib import Path

from .dsl import Policy, PolicyCompiler


class PolicyNotFoundError(Exception):
    pass


class PolicyStore:
    """In-memory store of compiled policies, indexed by (id, version) and scope."""

    def __init__(self, policies_dir: str | Path | None = None) -> None:
        self._compiler = PolicyCompiler()
        self._by_key: dict[tuple[str, int], Policy] = {}
        self._by_scope: dict[str, Policy] = {}
        if policies_dir is not None:
            self.load_directory(policies_dir)

    def load_directory(self, path: str | Path) -> int:
        """Load all .yaml/.yml policy files from a directory. Returns count loaded."""
        directory = Path(path)
        count = 0
        if not directory.is_dir():
            return 0
        for fpath in sorted(directory.iterdir()):
            if fpath.suffix in (".yaml", ".yml"):
                policy = self._compiler.compile(fpath)
                self._index(policy)
                count += 1
        return count

    def add(self, policy: Policy) -> None:
        self._index(policy)

    def _index(self, policy: Policy) -> None:
        key = (policy.id, policy.version)
        self._by_key[key] = policy
        if policy.status == "ACTIVE":
            existing = self._by_scope.get(policy.scope)
            if existing is None or policy.version > existing.version:
                self._by_scope[policy.scope] = policy

    def active_for(self, intent: str) -> Policy:
        """Find the active policy whose scope matches the intent.

        Matching order:
        1. Direct scope match (e.g. intent "payment.authorize" == scope "payment.authorize")
        2. action.{intent} match (e.g. intent "iam.revoke_token" == scope "action.revoke_token")
        3. Last-segment match (e.g. "iam.revoke_token" matches "revoke_token")
        """
        if intent in self._by_scope:
            return self._by_scope[intent]

        scope_key = f"action.{intent}" if not intent.startswith("action.") else intent
        if scope_key in self._by_scope:
            return self._by_scope[scope_key]

        intent_action = intent.rsplit(".", 1)[-1]
        for scope, policy in self._by_scope.items():
            if scope.endswith(intent_action):
                return policy

        raise PolicyNotFoundError(f"No active policy for intent: {intent}")

    def get_policy(self, policy_id: str, version: int | None = None) -> Policy:
        """Get a specific policy by id and optional version (latest if None)."""
        if version is not None:
            key = (policy_id, version)
            if key in self._by_key:
                return self._by_key[key]
            raise PolicyNotFoundError(f"Policy {policy_id} v{version} not found")

        # Find latest version
        candidates = [(v, p) for (pid, v), p in self._by_key.items() if pid == policy_id]
        if not candidates:
            raise PolicyNotFoundError(f"Policy {policy_id} not found")
        candidates.sort(key=lambda x: x[0], reverse=True)
        return candidates[0][1]

    def all_policies(self) -> list[Policy]:
        return list(self._by_key.values())
