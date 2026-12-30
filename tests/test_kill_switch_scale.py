"""Kill-switch check runs on every ALLOW, so it must not scan the whole vault.

Found in the 26.12 stand stress round: with a few thousand cases in the journal
the full scan made every ALLOW ~15x slower (p50 ~400 ms at 20 agents)."""

from __future__ import annotations

from marshall_x.gateway import approvals
from marshall_x.models import VaultEventType
from marshall_x.vault.store import VaultStore

KEY = b"a-real-secret"


class _CountingVault(VaultStore):
    scans = 0

    def all_entries(self):
        self.scans += 1
        return super().all_entries()


def _check(vault: _CountingVault) -> bool:
    before = vault.scans
    active = approvals.kill_switch_active(vault)
    assert vault.scans == before, "kill_switch_active must not scan the whole vault"
    return active


def test_kill_switch_uses_index_not_full_scan():
    vault = _CountingVault()
    for i in range(200):
        vault.append(VaultEventType.CASE_OPENED, f"c{i}", {"intent": "x"})
    assert _check(vault) is False
    approvals.engage_kill_switch(vault, KEY, operator="alice")
    vault.append(VaultEventType.CASE_OPENED, "after", {"intent": "x"})
    assert _check(vault) is True
    approvals.release_kill_switch(vault, KEY, operator="alice")
    assert _check(vault) is False


def test_legacy_record_without_action_is_engage():
    vault = VaultStore()
    vault.append(VaultEventType.KILL_SWITCH, "system", {"operator": "old"})
    assert approvals.kill_switch_active(vault) is True


def test_latest_by_type_returns_newest():
    vault = VaultStore()
    assert vault.latest_by_type(VaultEventType.KILL_SWITCH) is None
    vault.append(VaultEventType.KILL_SWITCH, "system", {"action": "engage"})
    vault.append(VaultEventType.KILL_SWITCH, "system", {"action": "release"})
    assert vault.latest_by_type(VaultEventType.KILL_SWITCH).payload["action"] == "release"
