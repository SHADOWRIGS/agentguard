"""Audit 2026-12-28 SEC-03: concurrent approvals of one case execute once.

Before the fix, resolve() checked "already resolved?" and wrote the override in
two separate steps. Ten reviewers pressing Approve at the same moment (or two
gateway replicas sharing the vault file) could all pass the check, and each
approval built and executed its own ALLOW decision.

The barrier below holds every thread right after the "already resolved?" check
until all ten have passed it: the worst-case interleaving, every run.
"""

from __future__ import annotations

import asyncio
import threading

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import approvals, deps
from marshall_x.gateway.app import app
from marshall_x.models import VaultEventType
from marshall_x.vault.store import ClaimTaken, VaultStore

N = 10
ESCALATE_CASE = {
    "intent": "revoke_token",
    "input": {
        "auth_log": {"failed_attempts": 2},
        "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard"},
    },
}


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def _escalated_case(monkeypatch, tmp_path, dual: str = "") -> tuple[str, str]:
    db = str(tmp_path / "vault.db")
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", db)
    monkeypatch.setenv("MARSHALL_X_DUAL_APPROVAL_INTENTS", dual)
    cfg._settings = None
    deps.reset_all()
    r = TestClient(app).post("/api/cases", json=ESCALATE_CASE)
    assert r.status_code == 200 and r.json()["verdict"] == "ESCALATE", r.text
    return r.json()["case_id"], db


def _executions(vault, case_id) -> int:
    return sum(
        1 for e in vault.get_by_case(case_id)
        if e.event_type == VaultEventType.EXECUTION_RESULT
        and e.payload.get("status") in ("OK", "DRY_RUN")
    )


def _race(monkeypatch, vaults, case_id, reviewers, approved=True):
    barrier = threading.Barrier(len(reviewers), timeout=10)
    real_is_resolved = approvals._is_resolved

    def held_is_resolved(vault, cid):
        out = real_is_resolved(vault, cid)
        try:
            barrier.wait()  # everyone passes the check before anyone writes
        except threading.BrokenBarrierError:
            pass
        return out

    monkeypatch.setattr(approvals, "_is_resolved", held_is_resolved)
    governor, executor = deps.get_governor(), deps.get_executor()
    key = cfg.get_settings().signing_key.encode()
    results: list[dict] = [None] * len(reviewers)  # type: ignore[list-item]

    def one(i: int) -> None:
        results[i] = asyncio.run(approvals.resolve(
            vaults[i % len(vaults)], governor, executor, case_id, approved,
            reviewers[i], "", key,
            dual_approval_intents=tuple(cfg.get_settings().dual_approval_intents),
        ))

    threads = [threading.Thread(target=one, args=(i,)) for i in range(len(reviewers))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    monkeypatch.setattr(approvals, "_is_resolved", real_is_resolved)
    return results


def test_ten_parallel_approvals_execute_once(monkeypatch, tmp_path):
    cid, _ = _escalated_case(monkeypatch, tmp_path)
    vault = deps.get_vault()
    results = _race(monkeypatch, [vault], cid, [f"reviewer-{i}" for i in range(N)])
    winners = [r for r in results if r.get("verdict") == "ALLOW"]
    assert len(winners) == 1, results
    assert all(r.get("error") == "case already resolved" for r in results if r not in winners)
    assert _executions(vault, cid) == 1
    assert vault.verify_chain()


def test_two_replicas_sharing_the_vault_file_execute_once(monkeypatch, tmp_path):
    """Separate connections to one file behave like separate gateway processes."""
    cid, db = _escalated_case(monkeypatch, tmp_path)
    replicas = [deps.get_vault(), VaultStore(db)]
    results = _race(monkeypatch, replicas, cid, [f"reviewer-{i}" for i in range(N)])
    assert sum(r.get("verdict") == "ALLOW" for r in results) == 1, results
    fresh = VaultStore(db)
    assert _executions(fresh, cid) == 1
    assert fresh.verify_chain()


def test_approve_and_reject_race_has_one_outcome(monkeypatch, tmp_path):
    cid, _ = _escalated_case(monkeypatch, tmp_path)
    vault = deps.get_vault()
    reviewers = [f"reviewer-{i}" for i in range(N)]
    barrier = threading.Barrier(N, timeout=10)
    real = approvals._is_resolved

    def held(v, c):
        out = real(v, c)
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass
        return out

    monkeypatch.setattr(approvals, "_is_resolved", held)
    governor, executor = deps.get_governor(), deps.get_executor()
    key = cfg.get_settings().signing_key.encode()
    out: list[dict] = []

    def one(i):
        out.append(asyncio.run(approvals.resolve(
            vault, governor, executor, cid, i % 2 == 0, reviewers[i], "", key)))

    ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    terminal = [
        e for e in vault.get_by_case(cid)
        if e.event_type == VaultEventType.HUMAN_OVERRIDE and e.payload.get("stage") != "first_approval"
    ]
    assert len(terminal) == 1
    assert _executions(vault, cid) == (1 if terminal[0].payload["approved"] else 0)


def test_dual_control_parallel_first_approvals_record_one(monkeypatch, tmp_path):
    cid, _ = _escalated_case(monkeypatch, tmp_path, dual="revoke_token")
    vault = deps.get_vault()
    results = _race(monkeypatch, [vault], cid, [f"reviewer-{i}" for i in range(N)])
    assert sum(r.get("verdict") == "PENDING_SECOND_APPROVAL" for r in results) == 1, results
    firsts = [e for e in vault.get_by_case(cid)
              if e.event_type == VaultEventType.HUMAN_OVERRIDE
              and e.payload.get("stage") == "first_approval"]
    assert len(firsts) == 1
    # A reviewer who arrives after the first approval landed is a legitimate
    # second approver, so the case may finish — but only once, and only with
    # two distinct people on the final record.
    finals = [e for e in vault.get_by_case(cid)
              if e.event_type == VaultEventType.HUMAN_OVERRIDE and e.payload.get("stage") == "final"]
    assert len(finals) <= 1
    assert _executions(vault, cid) == len(finals)
    if finals:
        approvers = finals[0].payload["approvers"]
        assert len(set(approvers)) == 2


def test_claim_is_atomic_with_the_record(tmp_path):
    v = VaultStore(str(tmp_path / "v.db"))
    v.append(VaultEventType.CASE_OPENED, "c", {}, claim="c:resolved")
    with pytest.raises(ClaimTaken):
        v.append(VaultEventType.HUMAN_OVERRIDE, "c", {"approved": True}, claim="c:resolved")
    assert len(v) == 1 and v.verify_chain()  # the losing record was never written


def test_ten_parallel_http_approvals_one_200_nine_409(monkeypatch, tmp_path):
    """Audit PR-4 criterion over HTTP: 10 parallel approvals -> exactly 1 success, 9 x 409."""
    import socket

    import httpx
    import uvicorn

    cid, _ = _escalated_case(monkeypatch, tmp_path)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    import time
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    codes: list[int] = []
    barrier = threading.Barrier(N)

    def one(i: int) -> None:
        barrier.wait()
        r = httpx.post(f"http://127.0.0.1:{port}/api/approvals/{cid}",
                       json={"approved": True, "reviewer": f"rev-{i}"}, timeout=30)
        codes.append(r.status_code)

    ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
    for x in ts:
        x.start()
    for x in ts:
        x.join(60)
    server.should_exit = True
    t.join(10)
    assert sorted(codes) == [200] + [409] * (N - 1), codes
    assert _executions(deps.get_vault(), cid) == 1
