"""Base interface for evidence collectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from agentguard.models import Case, Fact


class Collector(ABC):
    """All collectors implement this interface so BundleBuilder can iterate them."""

    @abstractmethod
    def collect(self, case: Case) -> list[Fact]: ...
