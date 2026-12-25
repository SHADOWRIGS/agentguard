"""Render an inventory and hand its fingerprint to the rest of Marshalix."""

from __future__ import annotations

from collections import Counter

from marshalix.discovery.models import Category, Inventory, RegistryStatus
from marshalix.models import (
    EvidenceBundle,
    Fact,
    VaultEntry,
    VaultEventType,
    canonical_json,
    sha256_hex,
)
from marshalix.vault.store import VaultStore

BLIND_SPOTS = (
    "Agents whose traffic does not pass the exported logs, and code that was not exported, are invisible here.",
    "Encrypted traffic shows the destination, not what the agent did.",
    "The score orders findings for review. It is not a probability, and every finding needs a person to confirm it.",
)


def inventory_hash(inv: Inventory) -> str:
    return sha256_hex(canonical_json(inv.model_dump(mode="json")))


def summary(inv: Inventory) -> dict[str, int]:
    kinds = Counter(f.category for f in inv.findings)
    unregistered = sum(
        f.registry_status == RegistryStatus.UNREGISTERED and f.category != Category.HUMAN_CHAT
        for f in inv.findings
    )
    return {**{c.value: kinds[c] for c in Category}, "unregistered": unregistered}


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
    if any(f.registry_status != RegistryStatus.NO_REGISTRY for f in inv.findings):
        lines.append(f"Not in the registry: {s['unregistered']}.")
    lines += ["", "| Identity | Category | Score | Registry | Owner | Events | Why |", "|---|---|---|---|---|---|---|"]
    for f in inv.findings:
        if f.category == Category.HUMAN_CHAT:
            continue  # counted above: a report about agents should not list employees by name
        why = "; ".join(f.reasons) + (f" ({', '.join(f.providers)})" if f.providers else "")
        cells = (f.identity, f.category.value, f"{f.confidence:.2f}", f.registered_name or f.registry_status.value,
                 f.owner or "unknown", f.events or "", why)
        lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    if inv.registered_not_seen:
        lines += ["", "Registered but not seen: " + ", ".join(map(_cell, inv.registered_not_seen)) + "."]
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
