"""Anti-spoofing: identity for every authorization decision is bound to a
cryptographic secret (the API key), never to a caller-supplied value.

Covers the vectors an attacker controls directly:
  * HTTP Basic *username* — chosen freely by the caller.
  * request-body ``reviewer`` / ``tenant_id`` fields.
  * ``X-Agent-Id`` header without a matching body signature.

A sent id must never, on its own, grant an identity or a tenant.
"""
from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from marshalix import config as cfg
from marshalix.gateway import deps
from marshalix.gateway.agent_identity import expected_signature
from marshalix.gateway.app import app

ESCALATE_CASE = {
    "intent": "revoke_token",
    "input": {
        "user_id": "u_1",
        "token_id": "t_1",
        "auth_log": {"failed_attempts": 7},
        "geoip": {"countries_10min": 3, "distance_km": 9000},
        "account_profile": {"tier": "standard"},
    },
}


@pytest.fixture
def _reset():
    cfg._settings = None
    deps.reset_all()
    yield
    cfg._settings = None
    deps.reset_all()


def _live(monkeypatch, *, api_keys="k1,k2", approver_keys="", dual="revoke_token"):
    monkeypatch.setenv("MARSHALIX_DRY_RUN", "false")
    monkeypatch.setenv("MARSHALIX_SIGNING_KEY", "a-real-production-secret")
    monkeypatch.setenv("MARSHALIX_API_KEYS", api_keys)
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
    if approver_keys:
        monkeypatch.setenv("MARSHALIX_APPROVER_KEYS", approver_keys)
    if dual:
        monkeypatch.setenv("MARSHALIX_DUAL_APPROVAL_INTENTS", dual)
    cfg._settings = None
    deps.reset_all()


def _basic(user: str, password: str) -> dict:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def _open_escalation(c: TestClient, key: str) -> str:
    r = c.post("/api/cases", json=ESCALATE_CASE, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == "ESCALATE"
    return r.json()["case_id"]


class TestBasicUsernameCannotForgeApprover:
    def test_one_key_two_usernames_is_one_approver(self, monkeypatch, _reset):
        # Dual control needs two DISTINCT approvers. A single key presented under
        # two different Basic usernames must not satisfy both legs.
        _live(monkeypatch, api_keys="subkey,appkey", approver_keys="appkey")
        c = TestClient(app)
        cid = _open_escalation(c, "subkey")

        r1 = c.post(f"/api/approvals/{cid}", json={"approved": True},
                    headers=_basic("alice", "appkey"))
        assert r1.status_code == 200, r1.text  # first leg parks the case
        assert r1.json().get("verdict") != "ALLOW"

        # Same key, different chosen username -> still the SAME approver.
        r2 = c.post(f"/api/approvals/{cid}", json={"approved": True},
                    headers=_basic("bob", "appkey"))
        assert r2.status_code == 409, r2.text  # distinct approver required

    def test_two_distinct_keys_satisfy_dual_control(self, monkeypatch, _reset):
        _live(monkeypatch, api_keys="subkey,app1,app2", approver_keys="app1,app2")
        c = TestClient(app)
        cid = _open_escalation(c, "subkey")
        assert c.post(f"/api/approvals/{cid}", json={"approved": True},
                      headers={"X-API-Key": "app1"}).json().get("verdict") != "ALLOW"
        r2 = c.post(f"/api/approvals/{cid}", json={"approved": True},
                    headers={"X-API-Key": "app2"})
        assert r2.status_code == 200, r2.text
        assert r2.json()["verdict"] == "ALLOW"


class TestSubmitterCannotApproveViaUsername:
    def test_submitter_key_cannot_approve_under_new_username(self, monkeypatch, _reset):
        _live(monkeypatch, api_keys="k1,k2", approver_keys="")
        c = TestClient(app)
        # Submit with key k1 (identity = key:<hash(k1)>).
        cid = _open_escalation(c, "k1")
        # Approve with the SAME key but a fresh Basic username -> must be blocked
        # as self-approval, because identity is key-bound.
        r = c.post(f"/api/approvals/{cid}", json={"approved": True},
                   headers=_basic("someone-else", "k1"))
        assert r.status_code == 409, r.text
        assert "self-approval" in r.text.lower()


class TestReviewerFieldIgnored:
    def test_body_reviewer_is_ignored(self, monkeypatch, _reset):
        _live(monkeypatch, api_keys="k1,k2", approver_keys="", dual="")
        c = TestClient(app)
        cid = _open_escalation(c, "k1")
        r = c.post(f"/api/approvals/{cid}",
                   json={"approved": False, "reviewer": "ceo"},
                   headers={"X-API-Key": "k2"})
        assert r.status_code == 200, r.text
        from marshalix.models import VaultEventType
        override = next(
            e for e in deps.get_vault().get_by_case(cid)
            if e.event_type == VaultEventType.HUMAN_OVERRIDE
        )
        assert override.payload["reviewer"] != "ceo"
        assert override.payload["reviewer"].startswith("key:")


class TestTenantCannotBeClaimedInBody:
    def test_body_tenant_id_ignored_without_tenant_keys(self, monkeypatch, _reset):
        # No MARSHALIX_TENANT_KEYS: the body cannot pick a tenant namespace.
        _live(monkeypatch, api_keys="k1", approver_keys="", dual="")
        c = TestClient(app)
        r = c.post("/api/cases",
                   json={**ESCALATE_CASE, "tenant_id": "victim-tenant"},
                   headers={"X-API-Key": "k1"})
        assert r.status_code == 200, r.text
        cid = r.json()["case_id"]
        from marshalix.models import VaultEventType
        opened = next(
            e for e in deps.get_vault().get_by_case(cid)
            if e.event_type == VaultEventType.CASE_OPENED
        )
        assert opened.payload["tenant_id"] == "default"

    def test_scoped_key_forces_its_own_tenant(self, monkeypatch, _reset):
        _live(monkeypatch, api_keys="ka,kb", approver_keys="", dual="")
        monkeypatch.setenv("MARSHALIX_TENANT_KEYS", "ka:acme,kb:globex")
        cfg._settings = None
        deps.reset_all()
        c = TestClient(app)
        r = c.post("/api/cases",
                   json={**ESCALATE_CASE, "tenant_id": "globex"},  # lie
                   headers={"X-API-Key": "ka"})
        assert r.status_code == 200, r.text
        cid = r.json()["case_id"]
        from marshalix.models import VaultEventType
        opened = next(
            e for e in deps.get_vault().get_by_case(cid)
            if e.event_type == VaultEventType.CASE_OPENED
        )
        assert opened.payload["tenant_id"] == "acme"  # key-bound, not the lie


class TestAgentIdRequiresSignature:
    def test_agent_id_header_without_signature_rejected(self, monkeypatch, _reset):
        _live(monkeypatch, api_keys="k1", approver_keys="", dual="")
        monkeypatch.setenv("MARSHALIX_AGENT_KEYS", "billing-bot:s3cret")
        cfg._settings = None
        deps.reset_all()
        c = TestClient(app)
        # Claim to be billing-bot with no signature -> 401.
        r = c.post("/api/cases", json=ESCALATE_CASE,
                   headers={"X-API-Key": "k1", "X-Agent-Id": "billing-bot"})
        assert r.status_code == 401, r.text

    def test_agent_id_with_wrong_signature_rejected(self, monkeypatch, _reset):
        _live(monkeypatch, api_keys="k1", approver_keys="", dual="")
        monkeypatch.setenv("MARSHALIX_AGENT_KEYS", "billing-bot:s3cret")
        cfg._settings = None
        deps.reset_all()
        c = TestClient(app)
        r = c.post("/api/cases", json=ESCALATE_CASE,
                   headers={"X-API-Key": "k1", "X-Agent-Id": "billing-bot",
                            "X-Agent-Signature": "deadbeef"})
        assert r.status_code == 401, r.text

    def test_agent_id_with_valid_signature_accepted(self, monkeypatch, _reset):
        import json
        _live(monkeypatch, api_keys="k1", approver_keys="", dual="")
        monkeypatch.setenv("MARSHALIX_AGENT_KEYS", "billing-bot:s3cret")
        cfg._settings = None
        deps.reset_all()
        c = TestClient(app)
        body = json.dumps(ESCALATE_CASE).encode()
        sig = expected_signature("s3cret", body)
        r = c.post("/api/cases", content=body,
                   headers={"X-API-Key": "k1", "X-Agent-Id": "billing-bot",
                            "X-Agent-Signature": sig, "Content-Type": "application/json"})
        assert r.status_code == 200, r.text
