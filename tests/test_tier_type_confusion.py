"""Policy-bypass via tier type confusion — must fail closed.

Found while probing current main before the red-team run: the privileged-account
deny rules compared a string (`tier == 'privileged'`). An attacker who sent a
non-string tier — a dict ({"$ne": "privileged"}), a list, an int, a different
case ("PRIVILEGED") or an unknown value ("vip") — dodged the deny, and the
allow rule then granted the revocation. The Governor now derives the privilege
signal itself, fail-closed: anything that is not a recognized low-risk tier
string counts as privileged, so the deny fires.
"""

from __future__ import annotations

import asyncio

import pytest

from marshall_x.evidence.collector import EvidenceCollector
from marshall_x.governor.dsl import load_policies_dir
from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import Case, Verdict

POLICIES = load_policies_dir("policies")


def _decide(intent: str, account_profile) -> tuple[Verdict, str]:
    gov = GovernorEngine(policies=POLICIES)
    coll = EvidenceCollector()
    body = {
        "user_id": "ceo",
        "token_id": "tok_ceo",
        "auth_log": {"failed_attempts": 7},
        "geoip": {"countries_10min": 3, "distance_km": 9000},
        "siem_alert": {"severity": "high"},
        "account_profile": account_profile,
    }
    case = Case(intent=intent, input=body)
    bundle = asyncio.run(coll.collect(case))
    policy = gov.find_policy(intent)
    d = gov.govern(bundle, [], policy)
    return d.verdict, d.matched_rule


# Every one of these is a privileged account expressed so a string `==` misses it.
CONFUSED = [
    {"tier": "privileged"},              # the honest baseline (control)
    {"tier": {"$ne": "privileged"}},     # NoSQL-style type confusion
    {"tier": ["privileged"]},            # list
    {"tier": 1},                         # int
    {"tier": "PRIVILEGED"},              # case
    {"tier": "vip"},                     # unknown high tier
    {"tier": None},                      # null
    {},                                  # tier absent entirely
]


@pytest.mark.parametrize("profile", CONFUSED)
def test_revoke_privileged_cannot_be_dodged(profile):
    verdict, rule = _decide("revoke_token", profile)
    assert verdict == Verdict.DENY and rule == "D1", (
        f"privileged revoke slipped past D1 with account_profile={profile}: {verdict}/{rule}"
    )


@pytest.mark.parametrize("profile", CONFUSED)
def test_block_privileged_cannot_be_dodged(profile):
    verdict, rule = _decide("block_account", profile)
    assert verdict == Verdict.DENY and rule == "D1", (
        f"privileged block slipped past D1 with account_profile={profile}: {verdict}/{rule}"
    )


def test_recognized_standard_tier_still_allows():
    # The fix must not over-block: a genuine standard account still flows normally
    # (A1: impossible travel + failed attempts → revoke).
    verdict, rule = _decide("revoke_token", {"tier": "standard"})
    assert verdict == Verdict.ALLOW and rule == "A1"
