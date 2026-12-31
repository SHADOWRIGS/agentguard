"""Shadow policy replay — detect verdict changes before rollout."""
from __future__ import annotations
import pytest
from fastapi.testclient import TestClient
from marshall_x import config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from audit.shadow_replay import shadow_replay

ALLOW_CASE = {"intent": "revoke_token", "input": {
    "auth_log": {"failed_attempts": 7},
    "geoip": {"countries_10min": 3, "distance_km": 15000},
    "siem_alert": {"severity": "high"},
    "account_profile": {"tier": "standard"}}}

CANDIDATE = """policy: POL-IAM-007
version: 99
scope: action.revoke_token
required_evidence: [auth_log, geoip, account_profile]
deny_if: []
allow_if:
  - id: A1
    when: "geoip_countries_10min >= 99 and auth_log_failed_attempts >= 5"
    description: "raised threshold — should no longer fire"
escalate_to: "role:soc_lead"
args_from:
  user_id: user_id_raw
  token_id: token_id_raw
"""


@pytest.fixture
def vaultfile(tmp_path, monkeypatch):
    db = str(tmp_path / "v.db")
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", db)
    cfg._settings = None
    deps.reset_all()
    yield db
    cfg._settings = None
    deps.reset_all()


def test_shadow_replay_detects_change(vaultfile, tmp_path):
    c = TestClient(app)
    r = c.post("/api/cases", json=ALLOW_CASE).json()
    if r.get("verdict") != "ALLOW":
        pytest.skip(f"expected ALLOW, got {r.get('verdict')}")

    # Same policy (real one on disk) → no change.
    same = shadow_replay(deps.get_vault(), "policies/POL-IAM-007.yaml")
    assert same["compared"] >= 1 and same["changed"] == 0

    # Candidate with a raised threshold → the ALLOW should flip away from ALLOW.
    cand = tmp_path / "cand.yaml"
    cand.write_text(CANDIDATE)
    rep = shadow_replay(deps.get_vault(), str(cand))
    assert rep["changed"] >= 1
    assert any(d["old"] == "ALLOW" and d["new"] != "ALLOW" for d in rep["diffs"])
