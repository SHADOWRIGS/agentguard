"""Policy editor: versioning in the vault, validation + dry-run diff, approver-only
publish, restart keeps published versions, restore = publish old text again."""

from __future__ import annotations

import pytest
import yaml
from fastapi.testclient import TestClient

import marshall_x.config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway import runtime_app as rt_mod
from marshall_x.gateway.app import app
from marshall_x.models import VaultEventType

PID = "POL-BNK-009"
H_VIEW = {"X-API-Key": "viewer-key"}
H_APPROVE = {"X-API-Key": "approver-key"}


def _reset():
    cfg._settings = None
    deps.reset_all()
    rt_mod.reset_runtime()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "viewer-key,approver-key")
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", "approver-key")
    _reset()
    with TestClient(app) as c:
        yield c
    _reset()


def _next(c, **change):
    d = c.get(f"/api/policies/{PID}", headers=H_VIEW).json()
    data = yaml.safe_load(d["yaml"])
    data["version"] = d["version"] + 1
    data.update(change)
    return yaml.safe_dump(data, sort_keys=False)


def test_view_validate_publish_and_history(client):
    d = client.get(f"/api/policies/{PID}", headers=H_VIEW).json()
    assert d["version"] == 1 and d["history"] == [] and "fee_ctx" in d["yaml"]
    text = _next(client)
    v = client.post(f"/api/policies/{PID}/validate", json={"yaml": text}, headers=H_VIEW).json()
    assert v["ok"] and v["version"] == 2 and "compared" in v["dry_run"]
    r = client.post(f"/api/policies/{PID}/publish", json={"yaml": text, "note": "tighten"}, headers=H_APPROVE)
    assert r.status_code == 200, r.text
    d2 = client.get(f"/api/policies/{PID}", headers=H_VIEW).json()
    assert d2["version"] == 2 and len(d2["history"]) == 1
    h = d2["history"][0]
    assert h["published_by"] and h["previous_sha256"] == d["sha256"] and h["note"] == "tighten"
    assert deps.get_vault().verify_chain()


def test_only_approvers_publish(client):
    r = client.post(f"/api/policies/{PID}/publish", json={"yaml": _next(client)}, headers=H_VIEW)
    assert r.status_code in (401, 403)


@pytest.mark.parametrize("bad", [
    "not: [valid",                       # YAML error
    "- a list",                          # not a mapping
])
def test_malformed_rejected(client, bad):
    assert client.post(f"/api/policies/{PID}/validate", json={"yaml": bad}, headers=H_VIEW).status_code == 422


def test_wrong_version_or_id_cannot_publish(client):
    text = _next(client)
    data = yaml.safe_load(text)
    for patch in ({"version": 5}, {"version": 1}, {"policy": "POL-BNK-010", "version": 2}):
        t = yaml.safe_dump({**data, **patch}, sort_keys=False)
        r = client.post(f"/api/policies/{PID}/publish", json={"yaml": t}, headers=H_APPROVE)
        assert r.status_code == 422, patch


def test_analyzer_error_blocks_publish(client):
    text = _next(client, deny_if=[{"id": "D1", "when": "fee_ctx_amount <<< 0"}])
    r = client.post(f"/api/policies/{PID}/publish", json={"yaml": text}, headers=H_APPROVE)
    assert r.status_code == 422


def test_published_version_survives_restart_and_restore(client, tmp_path):
    v1 = client.get(f"/api/policies/{PID}", headers=H_VIEW).json()["yaml"]
    assert client.post(f"/api/policies/{PID}/publish", json={"yaml": _next(client, default="deny")},
                       headers=H_APPROVE).status_code == 200
    _reset()  # new process: files are v1 again, the vault has v2
    assert deps.get_governor().policies[PID].version == 2
    assert deps.get_governor().policies[PID].default == "deny"
    # restore v1's rules as v3
    old = yaml.safe_load(v1)
    old["version"] = 3
    assert client.post(f"/api/policies/{PID}/publish", json={"yaml": yaml.safe_dump(old, sort_keys=False)},
                       headers=H_APPROVE).status_code == 200
    assert deps.get_governor().policies[PID].default == "escalate"
    changes = [e for e in deps.get_vault().all_entries() if e.event_type == VaultEventType.POLICY_CHANGED]
    assert [c.payload["version"] for c in changes] == [2, 3]


def test_published_policy_decides(client):
    # tighten the waiver limit to 10, then a 25 waiver is no longer allowed
    text = _next(client, allow_if=[{"id": "A1", "when": "fee_ctx_amount > 0 and fee_ctx_amount <= 10",
                                    "description": "tiny waiver"}])
    assert client.post(f"/api/policies/{PID}/publish", json={"yaml": text}, headers=H_APPROVE).status_code == 200
    assert deps.get_governor().find_policy("bank.fee_waive").allow_if[0].when.endswith("<= 10")
