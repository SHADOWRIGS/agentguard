"""Tests for the Okta adapter (mock + live) and the PDF auditor export."""

from __future__ import annotations

import asyncio

from marshall_x.executor.adapters.iam_block import IAMBlockAccountAdapter
from marshall_x.executor.adapters.iam_revoke import IAMRevokeTokenAdapter
from marshall_x.models import VaultEventType
from marshall_x.vault.pdf_export import case_pdf
from marshall_x.vault.store import VaultStore


def test_iam_revoke_mock_when_unconfigured(monkeypatch):
    monkeypatch.delenv("MARSHALL_X_OKTA_URL", raising=False)
    from marshall_x import config as cfg
    cfg._settings = None
    out = asyncio.run(
        IAMRevokeTokenAdapter().call({"user_id": "u1", "token_id": "t1"})
    )
    assert out["status"] == "revoked"
    assert out["backend"] == "mock"


def test_iam_block_uses_okta_when_configured(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_OKTA_URL", "https://dev-123.okta.com")
    monkeypatch.setenv("MARSHALL_X_OKTA_TOKEN", "test-token")
    from marshall_x import config as cfg
    cfg._settings = None

    import httpx
    calls = {}

    class FakeResp:
        status_code = 204

    async def fake_request(self, method, url, **kw):
        calls["url"] = url
        return FakeResp()

    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)
    from marshall_x.executor.adapters import okta
    monkeypatch.setattr(okta, "_resolve", lambda host: ["93.184.216.34"])
    out = asyncio.run(
        IAMBlockAccountAdapter().call({"account_id": "u9", "reason": "fraud"})
    )
    assert out["backend"] == "okta"
    assert out["status"] == "blocked"
    assert "/api/v1/users/u9/lifecycle/suspend" in calls["url"]
    cfg._settings = None


def test_case_pdf_is_valid_pdf():
    v = VaultStore()
    v.append(VaultEventType.CASE_OPENED, "c1", {"intent": "revoke_token"})
    v.append(VaultEventType.DECISION, "c1", {"verdict": "ALLOW", "matched_rule": "A1",
                                             "policy_id": "POL-IAM-007", "policy_version": 1,
                                             "signature": "abc123"})
    pdf = case_pdf(v, "c1")
    assert pdf[:5] == b"%PDF-"
    assert len(pdf) > 500
