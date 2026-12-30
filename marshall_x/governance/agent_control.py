"""Per-agent control: owner, enforcement mode, kill-switch, JIT rights, risk score.

Every change is an ``agent_control`` record in the hash-chained vault, so the
state survives restarts and every change has an author and a time. The state is
rebuilt by folding those records in order; nothing else stores it.

Enforcement modes (what the gateway does with a verdict for one agent). They
follow the policy-level modes in :mod:`marshall_x.governor.modes`: no mode turns
a DENY or an ESCALATE into an ALLOW.

* ``observe`` — record only (server-side shadow). The verdict is computed and
  signed, but the answer says ``enforced: false`` and no capability token is
  issued: nothing runs *through* Marshall X, the agent's own runtime decides.
  This is the trial mode an operator picks before switching an agent to block.
* ``guide``   — the verdict stands; a DENY carries the reason and what to
  change, so the agent can retry the approved way.
* ``confirm`` — every ALLOW becomes ESCALATE: a person confirms each action.
* ``block``   — the verdict stands (default).

Hard guards that run *before* the Governor (oversized input, injection,
secrets in the arguments, rate and budget limits, a killed agent, a missing JIT
grant) are not softened by any mode: they stay DENY.

JIT rights: an agent may be marked as needing a grant for intents that match
a prefix. A grant names one intent (or ``prefix.*``), carries a TTL of at most
24 hours and is issued by an approver. Without a live grant the call is DENY
``JIT_GRANT_REQUIRED``.

Risk score (0–100, higher is riskier) is computed from the agent's own
decisions in the vault and its configuration, with every factor listed, so the
console shows why the number is what it is.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

MODES = ("observe", "guide", "confirm", "block")
MAX_JIT_TTL = 24 * 3600
EVENT = "agent_control"
SENSITIVE_PREFIXES = ("payment", "fin", "lending", "bank", "iam", "db", "secrets", "scm.deploy", "mcp")


class AgentControlError(ValueError):
    pass


@dataclass
class Grant:
    grant_id: str
    intent: str
    expires_at: float
    granted_by: str
    reason: str
    revoked: bool = False

    def covers(self, intent: str, now: float) -> bool:
        if self.revoked or now >= self.expires_at:
            return False
        if self.intent.endswith(".*"):
            return intent.startswith(self.intent[:-1])
        return intent == self.intent


@dataclass
class AgentState:
    agent_id: str
    owner: str = ""
    mode: str = "block"
    killed: bool = False
    kill_reason: str = ""
    jit_prefixes: list[str] = field(default_factory=list)
    grants: list[Grant] = field(default_factory=list)

    def needs_grant(self, intent: str) -> bool:
        return any(intent == p or intent.startswith(p.rstrip(".") + ".") for p in self.jit_prefixes)

    def active_grant(self, intent: str, now: float | None = None) -> Grant | None:
        now = time.time() if now is None else now
        return next((g for g in self.grants if g.covers(intent, now)), None)

    def public(self, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        return {
            "agent_id": self.agent_id, "owner": self.owner, "mode": self.mode,
            "killed": self.killed, "kill_reason": self.kill_reason,
            "jit_prefixes": list(self.jit_prefixes),
            "active_grants": [
                {"grant_id": g.grant_id, "intent": g.intent, "expires_at": g.expires_at,
                 "granted_by": g.granted_by, "reason": g.reason}
                for g in self.grants if not g.revoked and g.expires_at > now
            ],
        }


def _key(tenant: str, agent: str) -> str:
    return f"{tenant}/{agent}"


class AgentControl:
    """State folded from the vault's ``agent_control`` records."""

    def __init__(self, vault, clock=time.time) -> None:
        self.vault = vault
        self.clock = clock

    # -- state ---------------------------------------------------------------
    def _records(self):
        for e in self.vault.all_entries():
            if str(getattr(e.event_type, "value", e.event_type)) == EVENT:
                yield e.payload

    def state(self, tenant: str, agent: str) -> AgentState:
        """One indexed lookup per call: control records use the case id
        ``agent:<tenant>/<agent>``, so the hot path never scans the vault."""
        st = AgentState(agent_id=agent)
        k = _key(tenant, agent)
        by_case = getattr(self.vault, "get_by_case", None)
        entries = by_case(f"agent:{k}") if by_case else self.vault.all_entries()
        for e in entries:
            if str(getattr(e.event_type, "value", e.event_type)) == EVENT and e.payload.get("subject") == k:
                self._apply(st, e.payload)
        return st

    def all_states(self, tenant: str) -> list[AgentState]:
        out: dict[str, AgentState] = {}
        for p in self._records():
            subj = str(p.get("subject", ""))
            t, _, agent = subj.partition("/")
            if t != tenant or not agent:
                continue
            self._apply(out.setdefault(agent, AgentState(agent_id=agent)), p)
        return sorted(out.values(), key=lambda s: s.agent_id)

    @staticmethod
    def _apply(st: AgentState, p: dict[str, Any]) -> None:
        op = p.get("op")
        if op == "owner":
            st.owner = str(p.get("owner", ""))
        elif op == "mode" and p.get("mode") in MODES:
            st.mode = p["mode"]
        elif op == "kill":
            st.killed, st.kill_reason = True, str(p.get("reason", ""))
        elif op == "revive":
            st.killed, st.kill_reason = False, ""
        elif op == "jit_prefixes":
            st.jit_prefixes = [str(x) for x in p.get("prefixes", [])]
        elif op == "grant":
            st.grants.append(Grant(p["grant_id"], p["intent"], float(p["expires_at"]),
                                   str(p.get("by", "")), str(p.get("reason", ""))))
        elif op == "revoke_grant":
            for g in st.grants:
                if g.grant_id == p.get("grant_id"):
                    g.revoked = True

    # -- changes -------------------------------------------------------------
    def _write(self, tenant: str, agent: str, op: str, by: str, **fields: Any) -> dict[str, Any]:
        if not agent or len(agent) > 200 or "/" in agent:
            raise AgentControlError("agent_id is malformed")
        rec = {"subject": _key(tenant, agent), "op": op, "by": by, "at": self.clock(), **fields}
        from marshall_x.models import VaultEventType

        self.vault.append(VaultEventType.AGENT_CONTROL, f"agent:{_key(tenant, agent)}", rec)
        return rec

    def set_owner(self, tenant, agent, owner: str, by: str):
        if not owner or len(owner) > 200:
            raise AgentControlError("owner is required")
        return self._write(tenant, agent, "owner", by, owner=owner)

    def set_mode(self, tenant, agent, mode: str, by: str):
        if mode not in MODES:
            raise AgentControlError(f"mode must be one of {', '.join(MODES)}")
        return self._write(tenant, agent, "mode", by, mode=mode)

    def kill(self, tenant, agent, reason: str, by: str):
        return self._write(tenant, agent, "kill", by, reason=(reason or "")[:500])

    def revive(self, tenant, agent, by: str):
        return self._write(tenant, agent, "revive", by)

    def set_jit_prefixes(self, tenant, agent, prefixes: list[str], by: str):
        clean = sorted({p.strip().lower() for p in prefixes if p and p.strip()})
        return self._write(tenant, agent, "jit_prefixes", by, prefixes=clean)

    def grant(self, tenant, agent, intent: str, ttl_seconds: int, by: str, reason: str):
        intent = (intent or "").strip().lower()
        if not intent or intent == "*" or intent == ".*":
            raise AgentControlError("a grant must name an intent or a prefix like payment.*")
        if not isinstance(ttl_seconds, int) or ttl_seconds <= 0 or ttl_seconds > MAX_JIT_TTL:
            raise AgentControlError(f"ttl_seconds must be 1..{MAX_JIT_TTL}")
        if not reason:
            raise AgentControlError("a grant needs a reason")
        gid = "jit_" + uuid.uuid4().hex[:12]
        return self._write(tenant, agent, "grant", by, grant_id=gid, intent=intent,
                           expires_at=self.clock() + ttl_seconds, reason=reason[:500])

    def revoke_grant(self, tenant, agent, grant_id: str, by: str):
        return self._write(tenant, agent, "revoke_grant", by, grant_id=grant_id)

    # -- gate ----------------------------------------------------------------
    def gate(self, tenant: str, agent: str, intent: str) -> tuple[str | None, AgentState]:
        """Return (deny_rule or None, state) for a call, before the Governor."""
        st = self.state(tenant, agent)
        if st.killed:
            return "AGENT_KILLED", st
        if st.needs_grant(intent) and st.active_grant(intent, self.clock()) is None:
            return "JIT_GRANT_REQUIRED", st
        return None, st

    # -- risk ----------------------------------------------------------------
    def risk(self, tenant: str, agent: str) -> dict[str, Any]:
        st = self.state(tenant, agent)
        n = deny = esc = ml = unatt = sens = 0
        for e in self.vault.all_entries():
            if str(getattr(e.event_type, "value", e.event_type)) != "decision":
                continue
            p = e.payload
            if p.get("agent_id") != agent or p.get("tenant_id", "default") != tenant:
                continue
            n += 1
            v = p.get("verdict")
            deny += v == "DENY"
            esc += v == "ESCALATE"
            rule = str(p.get("matched_rule", ""))
            ml += "ML_INJECTION" in rule
            unatt += "UNATTESTED" in rule
            sens += str(p.get("intent", "")).startswith(SENSITIVE_PREFIXES)
        factors: list[tuple[str, int]] = []
        if n:
            factors.append(("deny_rate", round(40 * deny / n)))
            factors.append(("escalate_rate", round(15 * esc / n)))
            factors.append(("injection_signals", min(15, 5 * ml)))
            factors.append(("unattested_evidence", round(10 * unatt / n)))
            factors.append(("sensitive_intents", round(10 * sens / n)))
        if not st.owner:
            factors.append(("no_owner", 10))
        if st.mode == "observe":
            factors.append(("not_enforced", 10))
        if st.killed:
            factors.append(("killed", 0))
        score = max(0, min(100, sum(v for _, v in factors)))
        level = "high" if score >= 60 else "medium" if score >= 30 else "low"
        return {"agent_id": agent, "score": score, "level": level, "decisions": n,
                "factors": [{"name": k, "points": v} for k, v in factors if v or k == "killed"],
                **st.public(self.clock())}


def apply_mode(mode: str, verdict: str, rule: str) -> tuple[str, bool, str]:
    """(effective verdict, enforced, guidance). Never loosens a verdict."""
    if mode == "observe":
        return verdict, False, ""
    if mode == "guide" and verdict in ("DENY", "STEER"):
        return verdict, True, f"Stopped by {rule}. Change the request so this rule no longer matches."
    if mode == "confirm" and verdict == "ALLOW":
        return "ESCALATE", True, ""
    return verdict, True, ""
