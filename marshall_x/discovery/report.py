"""Render an inventory and hand its fingerprint to the rest of Marshall X."""

from __future__ import annotations

from collections import Counter

from marshall_x.discovery.agents import identity_key
from marshall_x.discovery.models import Category, Inventory, Priority, RegistryStatus
from marshall_x.models import (
    EvidenceBundle,
    Fact,
    VaultEntry,
    VaultEventType,
    canonical_json,
    sha256_hex,
)
from marshall_x.vault.store import VaultStore

BLIND_SPOTS = (
    "Agents whose traffic does not pass the exported logs, and code that was not exported, are invisible here.",
    ("Findings are joined only on proof: account, app, script hash, an IP held at that time or the registry. "
     "An agent with different names and no such link is shown twice; possible pairs are listed for a person to check."),
    "Encrypted traffic shows the destination, not what the agent did.",
    "Score and priority order the review. They are not probabilities, and every agent needs a person to confirm it.",
)


def inventory_hash(inv: Inventory) -> str:
    return sha256_hex(canonical_json(inv.model_dump(mode="json")))


def summary(inv: Inventory) -> dict[str, int]:
    """Counts agents and people, not findings: one agent seen in three exports is one agent."""
    kinds = Counter(a.category for a in inv.agents)
    people = {identity_key(f.identity) for f in inv.findings if f.category == Category.HUMAN_CHAT}
    return {
        "likely_agent": kinds[Category.LIKELY_AGENT],
        "possible_agent": kinds[Category.POSSIBLE_AGENT],
        "human_chat": len(people),
        "unregistered": sum(a.registry_status == RegistryStatus.UNREGISTERED for a in inv.agents),
        "high_priority": sum(a.priority == Priority.HIGH for a in inv.agents),
    }


def _cell(value: object) -> str:
    """Log values are untrusted: keep them from breaking out of the table or becoming markup."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))[:200]
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return "".join("\\" + ch if ch in "\\`*_[]|!" else ch for ch in text)


def to_markdown(inv: Inventory) -> str:
    s = summary(inv)
    lines = [
        "# AI agent inventory", "",
        (f"Likely agents: {s['likely_agent']}. Possible agents: {s['possible_agent']}. "
         f"People using chat sites: {s['human_chat']}."),
    ]
    if any(a.registry_status != RegistryStatus.NO_REGISTRY for a in inv.agents):
        lines.append(f"Not in the registry: {s['unregistered']}.")
    lines += ["", "| Agent | Priority | Category | Score | Registry | Owner | Seen in | Why |", "|---|---|---|---|---|---|---|---|"]
    for a in inv.agents:
        # People are counted above only: a report about agents should not list employees by name.
        others = [i for i in a.identities if i != a.name]
        name = a.name + (f" ({', '.join(others)})" if others else "")
        priority = a.priority.value + (f": {'; '.join(a.priority_reasons)}" if a.priority_reasons else "")
        why = "; ".join(a.reasons) + (f" ({', '.join(a.providers)})" if a.providers else "")
        cells = (name, priority, a.category.value, f"{a.confidence:.2f}", a.registry_status.value,
                 a.owner or "unknown", ", ".join(a.sources), why)
        lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    if inv.registered_not_seen:
        lines += ["", "Registered but not seen: " + ", ".join(map(_cell, inv.registered_not_seen)) + "."]
    joined = [a for a in inv.agents if a.linked_by]
    if joined:
        lines += ["", "## Why findings were joined", ""]
        for a in joined:
            lines.append(f"- {_cell(a.name)}")
            lines += [f"  - {_cell(why)}" for why in a.linked_by]
    if inv.candidate_links:
        lines += ["", "## Possibly the same agent", "",
                  "Not joined: the link is not proof. A person should confirm and add both names to the registry.", ""]
        lines += [f"- {_cell(c.a)} and {_cell(c.b)}: {_cell(c.reason)}" for c in inv.candidate_links]
    lines += ["", "## What was checked", ""]
    for c in inv.coverage:
        period = f", {c.first_seen:%Y-%m-%d %H:%M} to {c.last_seen:%Y-%m-%d %H:%M} UTC" if c.first_seen and c.last_seen else ""
        lines.append(f"- {_cell(c.name)}: {c.records} records, {c.ai_records} related to AI, {c.skipped} skipped{period}")
        lines += [f"  - Warning: {_cell(w)}" for w in c.warnings]
    lines += ["", "## Limits", "", *(f"- {b}" for b in BLIND_SPOTS), "", f"Inventory SHA-256: `{inventory_hash(inv)}`", ""]
    return "\n".join(lines)


def to_fact(inv: Inventory) -> Fact:
    """Counts and the hash only. Identities are personal data and the vault cannot forget."""
    return Fact(
        type="agent_inventory",
        value={"inventory_hash": inventory_hash(inv), **summary(inv)},
        provenance="discovery.inventory",
    )


def record_in_vault(vault: VaultStore, inv: Inventory) -> VaultEntry:
    """Anchor the inventory in the hash chain under its own case id.

    Call it from the process that owns the vault: a second process appending to
    the same file would leave that process's integrity checkpoint out of date.
    """
    bundle = EvidenceBundle(case_id=f"inventory:{inventory_hash(inv)[:16]}", facts=[to_fact(inv)])
    bundle.compute_hash()
    return vault.append(VaultEventType.EVIDENCE_FIXED, bundle.case_id, bundle.model_dump(mode="json"))
