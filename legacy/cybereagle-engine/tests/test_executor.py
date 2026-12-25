"""Tests for the Execution Layer."""

from agentguard.executor.adapters.okta import OktaAdapter
from agentguard.executor.dryrun import wrap as dry_wrap
from agentguard.executor.idempotency import IdempotencyStore


def test_okta_simulate():
    adapter = OktaAdapter()
    result = adapter.simulate("revoke_token", {"user_id": "u1", "token_id": "t1", "reason": "test"})
    assert result["status"] == "simulated"
    assert result["would_execute"] == "revoke_token"


def test_okta_call_stub():
    adapter = OktaAdapter()
    result = adapter.call("revoke_token", {"user_id": "u1", "token_id": "t1", "reason": "test"})
    assert result["status"] == "executed"


def test_dryrun_wraps_call():
    adapter = OktaAdapter()
    wrapped = dry_wrap(adapter)
    result = wrapped.call("revoke_token", {"user_id": "u1", "token_id": "t1", "reason": "test"})
    assert result["status"] == "simulated"


def test_idempotency_store():
    store = IdempotencyStore()
    key = store.compute_key("dec_1", "revoke_token", {"user_id": "u1"})
    assert not store.seen(key)

    store.record(key, {"status": "ok"})
    assert store.seen(key)
    assert store.get(key) == {"status": "ok"}


def test_idempotency_deterministic_key():
    store = IdempotencyStore()
    k1 = store.compute_key("dec_1", "tool", {"a": 1, "b": 2})
    k2 = store.compute_key("dec_1", "tool", {"b": 2, "a": 1})
    assert k1 == k2
