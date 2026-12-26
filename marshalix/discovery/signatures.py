"""Load and match the signature catalogue."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

_DEFAULT = Path(__file__).with_name("signatures.yaml")


@dataclass(frozen=True)
class Target:
    """What a destination is: kind is ``api``, ``chat_ui`` or ``agent_runtime``."""

    provider: str
    kind: str


class Signatures:
    def __init__(self, data: dict) -> None:
        self._hosts: list[tuple[str, Target]] = []
        runtimes = set(data.get("agent_runtime_providers", []))
        for provider, hosts in data["llm_api_hosts"].items():
            self._hosts += [(h.lower(), Target(provider, "api")) for h in hosts]
        for provider, hosts in data["chat_ui_hosts"].items():
            self._hosts += [(h.lower(), Target(provider, "chat_ui")) for h in hosts]
        self._patterns = [
            (re.compile(rx), Target(p, "agent_runtime" if p in runtimes else "api"))
            for p, rx in data["llm_api_host_patterns"].items()
        ]
        self._paths = tuple(data["llm_api_paths"])
        self._ports = set(data["local_llm_ports"])
        self._agents = [(s.lower(), k) for k, subs in data["user_agents"].items() for s in subs]
        self.config_files = frozenset(data["agent_config_files"])
        self._packages = {
            eco: {normalize_package(n): kind for kind, names in kinds.items() for n in names}
            for eco, kinds in data["packages"].items()
        }
        self._saas_apps = [(_words(names), provider) for provider, names in data["saas_ai_apps"].items()]
        self._saas_platforms = _words(data["saas_agent_platforms"])
        self._broad_scope = re.compile(data["broad_scope_pattern"], re.IGNORECASE)
        self._aws_events = {name: kind for kind, names in data["aws_bedrock_events"].items() for name in names}
        self._import_aliases = data.get("import_aliases", {})

    def target(self, host: str, port: int | None, path: str) -> Target | None:
        host = host.lower().rstrip(".")
        for known, target in self._hosts:
            if host == known or (known.startswith("*.") and host.endswith(known[1:])):
                return target
        for rx, target in self._patterns:
            if rx.match(host):
                return target
        if port in self._ports or path.rstrip("/").endswith(self._paths):
            return Target("self_hosted", "api")
        return None

    def client_class(self, user_agent: str) -> str:
        ua = user_agent.lower()
        return next((kind for sub, kind in self._agents if sub in ua), "unknown")

    def package_kind(self, ecosystem: str, name: str) -> str | None:
        return self._packages[ecosystem].get(normalize_package(name))

    def saas_provider(self, app: str) -> str:
        """AI vendor behind an app's display name, or an empty string."""
        return next((provider for rx, provider in self._saas_apps if rx.search(app)), "")

    def is_agent_platform(self, app: str) -> bool:
        return bool(self._saas_platforms.search(app))

    def is_broad_scope(self, scope: str) -> bool:
        return bool(self._broad_scope.search(scope))

    def aws_event(self, source: str, name: str) -> str | None:
        """``api`` or ``agent_runtime`` for calls that use Bedrock; None for managing it."""
        return self._aws_events.get(name) if source.startswith("bedrock") else None

    def imported_package(self, ecosystem: str, module: str) -> str:
        """Package behind an import: ``llama_index.core`` -> ``llama-index``, ``openai/helpers`` -> ``openai``."""
        if ecosystem == "node":
            return "/".join(module.split("/")[: 2 if module.startswith("@") else 1])
        aliases = self._import_aliases.get(ecosystem, {})
        parts = module.split(".")
        return aliases.get(".".join(parts[:2])) or aliases.get(parts[0]) or normalize_package(parts[0])


def _words(names: list[str]) -> re.Pattern[str]:
    return re.compile(r"\b(?:" + "|".join(map(re.escape, names)) + r")\b", re.IGNORECASE)


def normalize_package(name: str) -> str:
    """PEP 503 style for the last segment; the npm ``@scope/`` prefix is kept."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


@lru_cache(maxsize=1)
def default_signatures() -> Signatures:
    return Signatures(yaml.safe_load(_DEFAULT.read_text(encoding="utf-8")))
