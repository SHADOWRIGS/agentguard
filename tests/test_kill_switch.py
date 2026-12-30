"""EU AI Act art 14 emergency stop: once engaged, no NEW action auto-executes;
the switch can be released so normal execution resumes."""

from __future__ import annotations

from marshall_x.gateway import approvals
from marshall_x.vault.store import VaultStore

KEY = b"a-real-secret"


def test_active_state_tracks_latest_record():
    vault = VaultStore()
    assert approvals.kill_switch_active(vault) is False
    approvals.engage_kill_switch(vault, KEY, operator="alice", reason="incident")
    assert approvals.kill_switch_active(vault) is True
    approvals.release_kill_switch(vault, KEY, operator="alice", reason="all clear")
    assert approvals.kill_switch_active(vault) is False
    # re-engage works
    approvals.engage_kill_switch(vault, KEY, operator="bob")
    assert approvals.kill_switch_active(vault) is True


def _run_once(intent, input_data, engage: bool):
    import asyncio

    from marshall_x import config
    from marshall_x.gateway import deps
    from marshall_x.gateway.app import _process_case

    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)
    try:
        if engage:
            approvals.engage_kill_switch(
                deps.get_vault(), deps.get_executor().signing_key, operator="op"
            )
        return asyncio.run(_process_case(intent, input_data, tenant_id="t"))
    finally:
        config._settings = None
        for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
            setattr(deps, attr, None)


def test_engaged_switch_blocks_what_would_allow():
    """Engaging the switch must turn any would-be ALLOW into kill_switch_active;
    a case that already escalates/denies is unaffected."""
    intent, data = "iam.revoke_token", {"user_id": "u"}
    baseline = _run_once(intent, data, engage=False)
    with_switch = _run_once(intent, data, engage=True)

    if baseline.verdict == "ALLOW":
        assert with_switch.verdict == "ESCALATE"
        assert with_switch.matched_rule == "kill_switch_active"
    else:
        # non-ALLOW outcomes are not changed by the switch
        assert with_switch.verdict == baseline.verdict
