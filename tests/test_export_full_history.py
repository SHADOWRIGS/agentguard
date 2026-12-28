"""Audit 2026-12-28 SEC-09: a four-eyes case exports BOTH approvals and every
decision, and the package verifies offline.

Before the fix export_case() assigned package["decision"] and
package["human_override"] in a loop, so a dual-control case lost the original
ESCALATE and the first approval: the auditor saw one approver.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshalix import config as cfg
from marshalix.gateway import deps
from marshalix.gateway.app import app
from marshalix.vault.export import export_case
from marshalix.vault.verify_offline import parse_public_key, verify_export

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


def _four_eyes_case(monkeypatch) -> str:
    monkeypatch.setenv("MARSHALIX_DUAL_APPROVAL_INTENTS", "revoke_token")
    monkeypatch.setenv("MARSHALIX_API_KEYS", "k1,k2,k3")
    monkeypatch.setenv("MARSHALIX_SIGNING_ALGO", "ed25519")
    monkeypatch.setenv("MARSHALIX_ED25519_PRIVATE_KEY", "a7" * 16 + "3c" * 16)
    cfg._settings = None
    deps.reset_all()
    c = TestClient(app)
    cid = c.post("/api/cases", json=ESCALATE_CASE, headers={"X-API-Key": "k1"}).json()["case_id"]
    assert c.post(f"/api/approvals/{cid}", json={"approved": True},
                  headers={"X-API-Key": "k2"}).json()["verdict"] == "PENDING_SECOND_APPROVAL"
    assert c.post(f"/api/approvals/{cid}", json={"approved": True},
                  headers={"X-API-Key": "k3"}).json()["verdict"] == "ALLOW"
    return cid


def test_four_eyes_export_keeps_both_approvals_and_all_decisions(monkeypatch):
    cid = _four_eyes_case(monkeypatch)
    pkg = export_case(deps.get_vault(), cid)
    stages = [o.get("stage") for o in pkg["human_overrides"]]
    assert stages == ["first_approval", "final"]
    assert len({o["reviewer"] for o in pkg["human_overrides"]}) == 2
    verdicts = [d["verdict"] for d in pkg["decisions"]]
    assert verdicts[0] == "ESCALATE" and verdicts[-1] == "ALLOW"
    # backwards compatible: the single fields are the last of each
    assert pkg["decision"] == pkg["decisions"][-1]
    assert pkg["human_override"] == pkg["human_overrides"][-1]


def test_export_package_verifies_offline(monkeypatch):
    cid = _four_eyes_case(monkeypatch)
    pkg = export_case(deps.get_vault(), cid)
    pub = deps.get_executor().signing_key.public_key()
    from cryptography.hazmat.primitives import serialization

    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    report = verify_export(pkg, parse_public_key(raw))
    assert report.ok, report.errors
    assert report.decisions == 2
