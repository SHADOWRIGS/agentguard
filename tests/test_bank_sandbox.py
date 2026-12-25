from sandbox.bank_demo import run
def test_bank_sandbox_mixed_verdicts():
    res = run()
    assert len(res) >= 20
    verdicts = {r["verdict"] for r in res}
    # realistic bank: some allowed, some denied, some escalated
    assert "ALLOW" in verdicts and "DENY" in verdicts and "ESCALATE" in verdicts
    assert all(r["case_id"] for r in res)
