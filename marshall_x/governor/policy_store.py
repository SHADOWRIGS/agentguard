"""Policy versioning, editing and dry-run diff (console policy editor).

Published policy versions live in the vault as ``POLICY_CHANGED`` records, so a
change is hash-chained like every decision: who published it, which key
approved it, the previous and new content hash and the full YAML. The files in
``policies/`` are version 1; on start-up :func:`apply_published` lays the newest
published version of each policy over them, so a restart keeps what was
published and a re-image of the container cannot silently roll a policy back.

Rules for a new version:

* it must parse and pass the analyzer (the same check as at load time; in
  strict mode a warning is fatal too);
* its ``policy`` id must be the one being edited and its version must be
  exactly the current version + 1 (no silent overwrite, no skipped numbers);
* only an approver may publish (segregation of duties: agents and plain API
  keys can read and dry-run, not change the rules);
* the dry-run diff (the candidate replayed over the vault's history) is stored
  with the change, so the audit trail shows what the change was known to do.

Restoring an old version = publishing its YAML again with the next number.
"""

from __future__ import annotations

import os
import tempfile
from typing import Any

import yaml

from marshall_x.governor.dsl import Policy, load_policy
from marshall_x.models import VaultEventType

POLICY_CASE = "policies"  # vault case id that holds policy changes


class PolicyChangeRejected(ValueError):
    pass


def _parse(yaml_text: str) -> Policy:
    if not isinstance(yaml_text, str) or len(yaml_text) > 64 * 1024:
        raise PolicyChangeRejected("policy text must be a string under 64 KiB")
    try:
        data = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise PolicyChangeRejected(f"not valid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise PolicyChangeRejected("policy must be a YAML mapping")
    # load through the file loader so the analyzer runs exactly as at start-up
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write(yaml_text)
        path = f.name
    try:
        return load_policy(path)
    except Exception as exc:  # noqa: BLE001 - every parse/analyzer failure is a rejection
        raise PolicyChangeRejected(str(exc)) from None
    finally:
        os.unlink(path)


def history(vault, policy_id: str) -> list[dict[str, Any]]:
    return [
        {k: v for k, v in e.payload.items() if k != "yaml"} | {"entry_hash": e.entry_hash,
                                                                "at": e.timestamp.isoformat()}
        for e in vault.get_by_case(POLICY_CASE)
        if e.event_type == VaultEventType.POLICY_CHANGED and e.payload.get("policy_id") == policy_id
    ]


def published_yaml(vault, policy_id: str, version: int | None = None) -> str | None:
    found = None
    for e in vault.get_by_case(POLICY_CASE):
        if e.event_type == VaultEventType.POLICY_CHANGED and e.payload.get("policy_id") == policy_id:
            if version is None or e.payload.get("version") == version:
                found = e.payload.get("yaml")
    return found


def current_yaml(governor, vault, policy_id: str) -> str:
    text = published_yaml(vault, policy_id)
    if text is not None:
        return text
    policy = governor.policies.get(policy_id)
    if policy is None:
        raise KeyError(policy_id)
    return yaml.safe_dump(policy.snapshot(), sort_keys=False, allow_unicode=True)


def validate(governor, vault, policy_id: str, yaml_text: str) -> dict[str, Any]:
    """Parse, analyze and dry-run a candidate; changes nothing."""
    from marshall_x.governor.analyzer import analyze_policy

    policy = _parse(yaml_text)
    problems = []
    if policy.policy_id != policy_id:
        problems.append(f"policy id {policy.policy_id!r} does not match {policy_id!r}")
    current = governor.policies.get(policy_id)
    expected = (current.version + 1) if current else 1
    if policy.version != expected:
        problems.append(f"version must be {expected} (current {current.version if current else 'none'})")
    issues = [{"code": i.code, "severity": i.severity, "message": i.message} for i in analyze_policy(policy)]
    diff = dry_run_diff(vault, yaml_text)
    return {"policy_id": policy.policy_id, "version": policy.version, "sha256": policy.sha256(),
            "previous_sha256": current.sha256() if current else "", "problems": problems,
            "issues": issues, "dry_run": diff, "ok": not problems}


def dry_run_diff(vault, yaml_text: str) -> dict[str, Any]:
    from audit.shadow_replay import shadow_replay

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write(yaml_text)
        path = f.name
    try:
        out = shadow_replay(vault, path)
    finally:
        os.unlink(path)
    out["diffs"] = out["diffs"][:200]
    return out


def publish(governor, vault, policy_id: str, yaml_text: str, *, publisher: str, note: str = "") -> dict[str, Any]:
    """Validate, record in the vault, then swap the live policy."""
    report = validate(governor, vault, policy_id, yaml_text)
    if not report["ok"]:
        raise PolicyChangeRejected("; ".join(report["problems"]))
    policy = _parse(yaml_text)
    entry = vault.append(VaultEventType.POLICY_CHANGED, POLICY_CASE, {
        "policy_id": policy_id, "version": policy.version, "sha256": report["sha256"],
        "previous_sha256": report["previous_sha256"], "published_by": publisher, "note": note[:500],
        "dry_run": {k: report["dry_run"][k] for k in ("compared", "changed", "unchanged", "skipped")},
        "yaml": yaml_text,
    }, claim=f"policy:{policy_id}:v{policy.version}")
    governor.policies[policy_id] = policy
    return {**report, "entry_hash": entry.entry_hash}


def apply_published(governor, vault) -> int:
    """Lay the newest published version of every policy over the loaded files."""
    newest: dict[str, tuple[int, str]] = {}
    for e in vault.get_by_case(POLICY_CASE):
        if e.event_type == VaultEventType.POLICY_CHANGED and isinstance(e.payload.get("yaml"), str):
            pid, ver = e.payload.get("policy_id"), int(e.payload.get("version", 0))
            if pid and ver >= newest.get(pid, (0, ""))[0]:
                newest[pid] = (ver, e.payload["yaml"])
    n = 0
    for pid, (ver, text) in newest.items():
        current = governor.policies.get(pid)
        if current is None or ver > current.version:
            governor.policies[pid] = _parse(text)
            n += 1
    return n
