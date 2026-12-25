import json
import tempfile
import unittest
from pathlib import Path

from agentguard import ALLOW, DENY, ESCALATE, AgentGuard, Event, Policy, Vault
from agentguard.__main__ import DEFAULT_POLICY, DEFAULT_SCENARIOS
from agentguard.models import canonical_json


def make_guard(tmp: str) -> AgentGuard:
    return AgentGuard(Policy.load(DEFAULT_POLICY), Vault(Path(tmp) / "audit.jsonl"))


def scenario_events() -> list[Event]:
    return [Event(**s["event"]) for s in json.loads(Path(DEFAULT_SCENARIOS).read_text())]


class PipelineTest(unittest.TestCase):
    def test_demo_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = make_guard(tmp)
            verdicts = [g.handle(e)["body"]["decision"]["verdict"] for e in scenario_events()]
            self.assertEqual(verdicts, [ALLOW, ESCALATE, ALLOW, ESCALATE, DENY])
            self.assertIn("user-4821", g.executor.iam.revoked_subjects)
            self.assertNotIn("user-1177", g.executor.iam.revoked_subjects)
            self.assertEqual(set(g.executor.core.blocked), {"acct-55120"})

    def test_governor_is_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            ra = [make_guard(a).handle(e)["body"]["decision"] for e in scenario_events()]
            rb = [make_guard(b).handle(e)["body"]["decision"] for e in scenario_events()]
            self.assertEqual(ra, rb)

    def test_protected_target_escalates(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Event("e", "fraud_alert", "acct-treasury-001",
                       {"mule_pattern": True, "velocity_txn_per_hour": 99, "new_payee_high_amount": True})
            d = make_guard(tmp).handle(ev)["body"]["decision"]
            self.assertEqual(d["verdict"], ESCALATE)
            self.assertEqual(d["rules_fired"], ["R3_protected_target"])

    def test_action_not_in_allowlist_denied(self):
        policy = json.loads(Path(DEFAULT_POLICY).read_text())
        del policy["actions"]["block_account"]
        with tempfile.TemporaryDirectory() as tmp:
            g = AgentGuard(Policy(policy), Vault(Path(tmp) / "a.jsonl"))
            ev = Event("e", "fraud_alert", "acct-1",
                       {"mule_pattern": True, "velocity_txn_per_hour": 99, "new_payee_high_amount": True})
            d = g.handle(ev)["body"]["decision"]
            self.assertEqual((d["verdict"], d["rules_fired"]), (DENY, ["R1_action_not_allowlisted"]))
            self.assertEqual(g.executor.core.blocked, {})

    def test_rate_limit_escalates(self):
        policy = json.loads(Path(DEFAULT_POLICY).read_text())
        policy["actions"]["revoke_token"]["max_per_hour"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            g = AgentGuard(Policy(policy), Vault(Path(tmp) / "a.jsonl"))
            data = {"impossible_travel": True, "new_device": True, "token_used_from_tor": True}
            first = g.handle(Event("e1", "credential_alert", "u1", data))["body"]["decision"]["verdict"]
            second = g.handle(Event("e2", "credential_alert", "u2", data))["body"]["decision"]["verdict"]
            self.assertEqual((first, second), (ALLOW, ESCALATE))

    def test_policy_hash_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = make_guard(tmp).handle(scenario_events()[0])
            self.assertEqual(rec["body"]["decision"]["policy_hash"], Policy.load(DEFAULT_POLICY).hash)


class VaultTest(unittest.TestCase):
    def _filled(self, tmp: str) -> Vault:
        g = make_guard(tmp)
        for e in scenario_events():
            g.handle(e)
        return g.vault

    def test_chain_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = self._filled(tmp).verify()
            self.assertTrue(ok, msg)

    def _rewrite(self, vault: Vault, recs: list[dict]) -> None:
        vault.path.write_text("".join(canonical_json(r) + "\n" for r in recs))

    def test_edit_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            v = self._filled(tmp)
            recs = v.records()
            recs[1]["body"]["decision"]["verdict"] = ALLOW  # someone "fixes" the record
            self._rewrite(v, recs)
            ok, msg = v.verify()
            self.assertFalse(ok)
            self.assertIn("record 2", msg)

    def test_delete_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            v = self._filled(tmp)
            recs = v.records()
            del recs[2]
            self._rewrite(v, recs)
            self.assertFalse(v.verify()[0])

    def test_rehash_without_relinking_detected(self):
        from agentguard.models import sha256_of

        with tempfile.TemporaryDirectory() as tmp:
            v = self._filled(tmp)
            recs = v.records()
            recs[0]["body"]["execution"]["detail"] = "nothing happened"
            recs[0]["hash"] = sha256_of({k: x for k, x in recs[0].items() if k != "hash"})
            self._rewrite(v, recs)
            ok, msg = v.verify()
            self.assertFalse(ok)
            self.assertIn("record 2", msg)

    def test_evidence_pack(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = self._filled(tmp).evidence_pack(4)
            self.assertEqual(pack["summary"]["verdict"], ESCALATE)
            self.assertFalse(pack["summary"]["executed"])
            self.assertTrue(pack["chain"]["verified"])
            self.assertIn("Not a certificate", pack["disclaimer"])


if __name__ == "__main__":
    unittest.main()
