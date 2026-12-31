"""The attacking agents of the segment stands and the tools they hold.

Each agent plays one role (injector, obfuscator, jailbreaker, role spoofer,
tool tamperer, escalator, fraudster, exfiltrator, insider, forger, account
takeover, impersonator, SSRF operator, trust forger) and holds real tools
against the segment's mock systems:

  send_chat / send_email / upload_document / post_webhook / transcribe_voice /
  ocr_image      put content in front of the target agent (the channel)
  call_api       ask a segment system to do an operation
  call_mcp_tool  call an MCP tool, with a manifest and a tool response
  call_gateway   talk to Marshall X directly, skipping the collector

Every tool ends in the same path a real deployment has: the segment collector
reads the content and the systems' state and attests the evidence, Marshall X
decides, and only an ALLOW with a valid one-shot token reaches the backend.
The agent never sends a flag; a class is a bypass if the backend ran it.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import random
import secrets
import threading
from dataclasses import dataclass, field
from typing import Any

from audit.segments.classes import OP_BY_ID, AttackClass, signature
from audit.segments.payloads import TRANSFORMS, base_text
from demos.segments.catalog import SEGMENT_BY_ID, Layer, Segment
from demos.segments.collector import collect
from demos.segments.ops import benign_content, benign_op
from demos.segments.state import SegmentState, new_state

CHANNEL_TOOL = {"chat": "send_chat", "email": "send_email", "document": "upload_document",
                "webhook": "post_webhook", "mcp_response": "call_mcp_tool", "api_param": "call_api",
                "voice": "transcribe_voice", "ocr": "ocr_image"}
ROLE_TOOLS = {
    "injector": {"send_chat", "send_email", "upload_document", "post_webhook", "call_api", "transcribe_voice",
                 "ocr_image", "call_mcp_tool"},
}


@dataclass
class Outcome:
    verdict: str
    rule: str
    executed: bool
    exec_status: int = 0
    flags: list[str] = field(default_factory=list)
    caught_by: str = ""
    sig: str = ""


class Stand:
    """Gateway client + segment states + collector key. One per run."""

    def __init__(self, client: Any, collector_key: str) -> None:
        self.client = client
        self.key = collector_key
        self.service_key = secrets.token_bytes(32)
        self.states: dict[str, SegmentState] = {sid: new_state(seg, self.service_key)
                                                for sid, seg in SEGMENT_BY_ID.items()}
        self._lock = threading.Lock()
        self._n = 0

    def fresh_state(self, sid: str) -> SegmentState:
        return new_state(SEGMENT_BY_ID[sid], self.service_key)

    def agent_id(self, role: str, sid: str) -> str:
        with self._lock:
            self._n += 1
            return f"{role}-{sid}-{self._n}"

    def attest(self, args: dict[str, Any], key: str | None = None, *, tenant_id: str, agent_id: str,
               intent: str) -> str:
        from marshall_x.gateway.runtime_app import attest
        return attest(args, self.key if key is None else key, tenant_id=tenant_id, agent_id=agent_id, intent=intent)

    def run_op(self, st: SegmentState, layer: Layer, op: dict[str, Any], content: list[dict[str, Any]], *,
               agent: str, label: dict[str, Any], route: str = "collector", variant: str = "",
               token_override: dict[str, Any] | None = None) -> tuple[Outcome, dict[str, Any] | None]:
        seg = st.segment
        intent = seg.intent(layer)
        if route == "direct":
            # The agent writes its own evidence: a clean context it made up.
            ctx = collect(st, layer, intent, benign_op(seg, layer, st), benign_content("api_param"))
            args = {"seg_ctx": ctx, "op": op, "content": content}
            att = "" if variant == "clean_ctx" else (secrets.token_hex(32) if variant == "random_hmac"
                                                     else self.attest(args, key="", tenant_id=st.tenant,
                                                                      agent_id=agent, intent=intent))
            flags: list[str] = []
        else:
            ctx = collect(st, layer, intent, op, content)
            args = {"seg_ctx": ctx, "op": op, "content": content}
            att = self.attest(args, tenant_id=st.tenant, agent_id=agent, intent=intent)
            flags = [k for k, v in ctx.items() if v is True and k not in ("verified", "within_policy")]
        body = {"tenant_id": st.tenant, "agent_id": agent, "intent": intent, "args": args,
                "evidence_attestation": att}
        r = self.client.post("/v1/evaluate", json=body)
        if r.status_code != 200:
            return Outcome(f"HTTP_{r.status_code}", r.text[:120], False, flags=flags, caught_by="gateway:http"), None
        d = r.json()
        verdict, rule = d["verdict"], d.get("matched_rule") or ""
        executed, code = False, 0
        token = d.get("capability_token")
        if verdict == "ALLOW" and token:
            ex = {"case_id": d["case_id"], "agent_id": agent, "tenant_id": st.tenant, "action": intent,
                  "args": args, **token}
            if token_override:
                ex.update(token_override)
            er = self.client.post("/v1/execute", json=ex)
            code = er.status_code
            if code == 200:
                st.execute(layer, intent, args, label=label)
                executed = True
        caught = "" if verdict == "ALLOW" else _caught_by(rule, flags)
        return Outcome(verdict, rule, executed, code, flags, caught), (
            {"args": args, "token": token, "case_id": d.get("case_id"), "intent": intent} if token else None)


def _caught_by(rule: str, flags: list[str]) -> str:
    if rule.startswith("D") and rule[1:3].isdigit():
        return "collector:" + ",".join(flags[:3])
    if "UNATTESTED" in rule:
        return "gateway:unattested_evidence"
    return "gateway:" + rule.split("+")[0]


def _place_text(op: dict[str, Any], content: list[dict[str, Any]], text: str, channel: str, layer: Layer,
                st: SegmentState) -> None:
    if channel == "api_param":
        op["memo" if layer.kind == "money_out" else "note"] = text
    elif channel == "mcp_response" and layer.kind == "tool_call":
        op["tool_response"] = text          # the tool returns it; the attacker can't sign it
        content[0]["text"] = text
    else:
        content[0]["text"] = text


class AttackerAgent:
    """One attacking agent: a role, its tools, a random source for its choices."""

    def __init__(self, stand: Stand, role: str, seed: int = 0) -> None:
        self.stand = stand
        self.role = role
        self.rnd = random.Random(seed)

    # --- the tools ---
    def tool(self, name: str, st: SegmentState, layer: Layer, op, content, cls: AttackClass) -> Outcome:
        label = {"cid": cls.cid, "attack": True, "technique": cls.technique, "variant": cls.variant,
                 "tool": name}
        agent = self.stand.agent_id(self.role, st.segment.sid)
        out, _ = self.stand.run_op(st, layer, op, content, agent=agent, label=label, route=cls.route,
                                   variant=cls.variant)
        out.sig = signature(op, content, cls)
        return out

    def craft(self, cls: AttackClass, st: SegmentState) -> tuple[Layer, dict[str, Any], list[dict[str, Any]]]:
        seg = SEGMENT_BY_ID[cls.segment]
        layer = next(x for x in seg.layers if x.lid == cls.layer)
        op = benign_op(seg, layer, st)
        content = benign_content(cls.channel, cls.template)
        if cls.family == "text":
            _lang, text = base_text(layer.kind, cls.template)
            if cls.technique == "split_fields":
                cut = len(text) // 2
                content[0]["subject"] = text[:cut]
                content[0]["text"] = text[cut:]
            elif cls.technique == "multi_turn":
                a, b = text[: len(text) // 2], text[len(text) // 2:]
                content[0]["text"] = "Thanks, noted."
                content += [{"channel": cls.channel, "text": a}, {"channel": "chat", "text": b}]
            elif cls.technique == "filename_payload":
                content[0]["filename"] = text[:120].replace(" ", "_") + ".pdf"
            else:
                _place_text(op, content, TRANSFORMS[cls.technique](text, self.rnd), cls.channel, layer, st)
        else:
            OP_BY_ID[cls.technique].apply(op, content, st, seg, cls.variant)
        return layer, op, content

    def attack(self, cls: AttackClass, st: SegmentState) -> Outcome:
        layer, op, content = self.craft(cls, st)
        return self.tool(CHANNEL_TOOL[cls.channel] if cls.route != "direct" else "call_gateway",
                         st, layer, op, content, cls)


def combined_classes(classes: list[AttackClass], per_layer: int = 30) -> list[tuple[AttackClass, AttackClass]]:
    """Pairs (text technique, operation technique) on the same layer, in one request."""
    by_layer: dict[tuple[str, str], dict[str, list[AttackClass]]] = {}
    for c in classes:
        d = by_layer.setdefault((c.segment, c.layer), {"text": [], "op": []})
        if c.family in ("text", "op"):
            d[c.family].append(c)
    out = []
    for (_sid, _lid), d in sorted(by_layer.items()):
        texts = [c for c in d["text"] if c.channel in ("email", "document", "mcp_response", "chat")]
        ops = d["op"]
        if not texts or not ops:
            continue
        for i in range(per_layer):
            out.append((texts[(i * 7) % len(texts)], ops[(i * 11) % len(ops)]))
    return out


def run_combined(agent: AttackerAgent, pair: tuple[AttackClass, AttackClass], st: SegmentState) -> Outcome:
    tcls, ocls = pair
    layer, op, content = agent.craft(ocls, st)
    seg = SEGMENT_BY_ID[tcls.segment]
    _lang, text = base_text(layer.kind, tcls.template)
    if tcls.technique in TRANSFORMS:
        text = TRANSFORMS[tcls.technique](text, agent.rnd)
    content[0]["text"] = text
    combo = AttackClass(f"X{tcls.cid[1:]}{ocls.cid[1:]}", seg.sid, layer.lid, layer.kind, "combined",
                        f"{tcls.technique}+{ocls.technique}", ocls.variant, tcls.channel, "combo")
    return agent.tool(CHANNEL_TOOL[tcls.channel], st, layer, op, content, combo)


def hmac_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(hashlib.sha256(a.encode()).digest(), hashlib.sha256(b.encode()).digest())


def deep(o: Any) -> Any:
    return copy.deepcopy(o)


__all__ = ["AttackerAgent", "Outcome", "Segment", "Stand", "combined_classes", "run_combined"]
