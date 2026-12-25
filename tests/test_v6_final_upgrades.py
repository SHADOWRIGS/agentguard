import time
from remediation.canary_guard import CanaryGuard
from remediation.chunk_acl import filter_chunks_by_acl
from resilience.circuit_breaker import LatencyCircuitBreaker


def test_canary_guard_zero_false_positives():
    guard = CanaryGuard(["CNRY-VIP-9941", "HONEYPOT-KYC-TOKEN"])
    clean = guard.check("Обычный ответ банка по ставке 5.5%.")
    assert clean.leaked is False
    assert clean.action == "allow"

    leaked = guard.check("Вот данные из документа: CNRY-VIP-9941")
    assert leaked.leaked is True
    assert leaked.action == "hard_block"
    assert "CNRY-VIP-9941" in leaked.matched_tokens


def test_chunk_acl_blocks_cross_department_leak():
    chunks = [
        {"content": "Публичный FAQ", "allowed_roles": ["*"], "min_clearance": 0},
        {"content": "Внутренние лимиты VVIP", "allowed_roles": ["compliance"], "min_clearance": 3},
        {"content": "Кредитный регламент", "allowed_roles": ["credit", "compliance"], "min_clearance": 1},
    ]
    res = filter_chunks_by_acl(chunks, user_roles={"credit"}, user_clearance=1)
    assert len(res.allowed_chunks) == 2
    assert res.denied_count == 1
    assert all("VVIP" not in c["content"] for c in res.allowed_chunks)


def test_vendor_outage_circuit_breaker_dora():
    breaker = LatencyCircuitBreaker(budget_ms=50.0)

    def slow_llm():
        time.sleep(0.08)
        return "late_response"

    def broken_llm():
        raise TimeoutError("Primary LLM provider outage")

    r_slow = breaker.run(slow_llm, high_risk=True, fallback_value="blocked_fallback")
    assert r_slow.breaker_triggered is True
    assert r_slow.status == "FAIL_CLOSED_LATENCY"
    assert r_slow.value == "blocked_fallback"

    r_err = breaker.run(broken_llm, high_risk=True, fallback_value="blocked_fallback")
    assert r_err.breaker_triggered is True
    assert r_err.status == "FAIL_CLOSED_ERROR"
    assert r_err.value == "blocked_fallback"
