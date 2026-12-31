"""Deterministic pre-execution guards that run after the Governor and before
signing. Each guard can only TIGHTEN a verdict (ALLOW -> ESCALATE/DENY), never
loosen one, and records what it saw so the decision stays explainable and
replayable.

Closes gaps found against the 11-competitor map (26.12.2026):
  * velocity / session budgets  — AWS AgentCore temporal policies, NeuralTrust
    multi-turn state, Zenity execution history, Splyntra spend controls
  * tool manifest pinning       — Noma / Zenity / Microsoft AGT MCP gateway,
    Lakera tool risk (tool poisoning, "rug pull")
  * delegation scope            — Microsoft Agent Mesh, OpenBox cross-org trust,
    Splyntra identity federation (confused deputy across agents)
"""

from marshall_x.guards.engine import GuardResult, apply_guards
from marshall_x.guards.velocity import VelocityGuard, parse_velocity_rules

__all__ = ["GuardResult", "VelocityGuard", "apply_guards", "parse_velocity_rules"]
