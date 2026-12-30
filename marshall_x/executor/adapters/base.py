"""Base adapter interface for execution tools."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseAdapter(ABC):
    tool_name: str = ""
    scope: str = ""
    max_blast_radius: str = ""

    @abstractmethod
    async def call(self, args: dict[str, Any]) -> dict[str, Any]: ...

    @abstractmethod
    async def simulate(self, args: dict[str, Any]) -> dict[str, Any]: ...
