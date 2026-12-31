"""Load and match the signature catalogue.

The catalogue is plain data (``signatures.yaml``). A bank adds its own entries in a
second file passed with ``--signatures``: lists are extended, never replaced, so an
extra file can only widen what is found. A malformed file is an error, not a warning,
because a half-loaded catalogue would quietly find less.
"""

from __future__ import annotations

import copy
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
        endpoint = data.get("endpoint", {})
        self.interpreters = frozenset(n.lower() for n in endpoint.get("interpreters", []))
        self.browsers = frozenset(n.lower() for n in endpoint.get("browsers", []))
        self.shared_accounts = frozenset(n.casefold() for n in endpoint.get("shared_accounts", []))

    def is_interpreter(self, program: str) -> bool:
        """``python3.12`` and ``pythonw`` count as their family, so versions need no entry."""
        program = program.lower()
        return program in self.interpreters or re.sub(r"[\d.]+$", "", program) in self.interpreters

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


def _merge(base: dict, extra: dict, where: str) -> None:
    for key, value in extra.items():
        here = f"{where}.{key}" if where else key
        if key not in base:
            if where in _OPEN_MAPS:
                base[key] = copy.deepcopy(value)  # a new provider, ecosystem kind or alias
                continue
            raise ValueError(f"unknown signature section: {here}")
        current = base[key]
        if isinstance(current, dict):
            if not isinstance(value, dict):
                raise ValueError(f"{here}: expected a mapping")  # noqa: TRY004 - the CLI reports ValueError
            _merge(current, value, here)
        elif isinstance(current, list):
            if not isinstance(value, list):
                raise ValueError(f"{here}: expected a list")  # noqa: TRY004
            current += [v for v in value if v not in current]
        elif here in _REPLACEABLE:
            base[key] = value
        else:
            raise ValueError(f"{here}: cannot be changed by an extra file")


# Mappings whose keys are names (providers, ecosystems), so an extra file may add new ones.
_OPEN_MAPS = frozenset({
    "llm_api_hosts", "llm_api_host_patterns", "chat_ui_hosts", "user_agents", "saas_ai_apps",
    "packages", "packages.python", "packages.node", "import_aliases", "import_aliases.python",
    "aws_bedrock_events",
})
_REPLACEABLE = frozenset({"broad_scope_pattern"})


def load_signatures(*extra: Path) -> Signatures:
    """Defaults plus each extra file in order. Raises ``ValueError`` on anything malformed."""
    data = yaml.safe_load(_DEFAULT.read_text(encoding="utf-8"))
    for path in extra:
        try:
            more = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ValueError(f"{path}: not valid YAML") from exc
        if more is None:
            continue
        if not isinstance(more, dict):
            raise ValueError(f"{path}: expected a mapping of sections")  # noqa: TRY004
        try:
            _merge(data, more, "")
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from None
    try:
        return Signatures(data)
    except re.error as exc:
        raise ValueError(f"bad pattern in signatures: {exc}") from exc
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"signatures are malformed: {exc!r}") from exc


@lru_cache(maxsize=1)
def default_signatures() -> Signatures:
    return load_signatures()
