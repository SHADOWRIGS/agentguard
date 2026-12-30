import json
from pathlib import Path

CAT = json.loads((Path(__file__).resolve().parents[1] / "domains" / "coverage.json").read_text())
GOVERNED = {"payment.authorize", "data.export", "revoke_token", "block_account"}


def test_twenty_domains_each_with_ten():
    doms = {}
    for s in CAT["scenarios"]:
        doms[s["domain"]] = doms.get(s["domain"], 0) + 1
    assert len(doms) == 20, doms
    assert all(n == 10 for n in doms.values()), doms


def test_ids_unique_and_governed_flag_matches_intent():
    ids = [s["id"] for s in CAT["scenarios"]]
    assert len(ids) == len(set(ids))
    for s in CAT["scenarios"]:
        assert s["governed"] == (s["intent"] in GOVERNED), s["id"]


def test_every_scenario_has_required_fields():
    for s in CAT["scenarios"]:
        for k in ("id", "domain", "title", "intent", "params", "governed", "attack"):
            assert k in s, (s.get("id"), k)
