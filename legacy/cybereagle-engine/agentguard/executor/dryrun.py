"""Dry-run decorator — forces every adapter call through simulate()."""

from __future__ import annotations

import logging
from typing import Any, Protocol

logger = logging.getLogger(__name__)


class Adapter(Protocol):
    def call(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]: ...
    def simulate(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]: ...


class DryRunAdapter:
    """Wraps any adapter so that call() always delegates to simulate()."""

    def __init__(self, inner: Adapter) -> None:
        self._inner = inner

    def call(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        logger.info("dry_run: redirecting call to simulate for %s", tool_name)
        return self.simulate(tool_name, args)

    def simulate(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        return self._inner.simulate(tool_name, args)


def wrap(adapter: Adapter) -> DryRunAdapter:
    return DryRunAdapter(adapter)
