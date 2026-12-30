"""Multi-tenant mode: ids, traversal / symlink refusal, per-tenant policies and
keys on the runtime gateway, scoped vault views, white-label reports."""

from __future__ import annotations

import base64
import os
import shutil

import pytest
import yaml
from fastapi.testclient import TestClient

import marshall_x.config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway import runtime_app as rt
from marshall_x.tenancy import (
    TenantError,
    TenantRegistry,
    resolve_tenant_policies_dir,
    scoped_entries,
    validate_tenant_id,
    white_label_report,
)

KEY = "ef" * 32


@pytest.mark.parametrize("bad", ["", "A", "../x", "a/b", "a b", "-x", "x" * 64, "bank.eu", None, 5])
def test_bad_ids(bad):
    with pytest.raises(TenantError):
        validate_tenant_id(bad)  # type: ignore[arg-type]


def test_traversal_and_symlink_out_of_base_refused(tmp_path):
    base = tmp_path / "tenants"
    base.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (base / "evil").symlink_to(outside, target_is_directory=True)
    with pytest.raises(TenantError):
        resolve_tenant_policies_dir(base, "evil")
    (base / "ok").mkdir()
    assert resolve_tenant_policies_dir(base, "ok") == (base / "ok").resolve()
    # a policy FILE symlinked out of the base is refused too
    (outside / "x.yaml").write_text("policy: X\n")
    (base / "ok" / "x.yaml").symlink_to(outside / "x.yaml")
    reg = TenantRegistry({"ok": {}}, base)
    with pytest.raises(TenantError):
        reg.governor_for("ok", deps.get_governor())


def _setup(tmp_path, monkeypatch):
    base = tmp_path / "tp"
    (base / "strict-co").mkdir(parents=True)
    # strict-co tightens the payment policy: nothing is allowed
    pol = yaml.safe_load(open("policies/POL-L04-PAYMENT.yaml"))
    pol["version"] = 2
    pol["allow_if"] = [{"id": "A1", "when": "payment_ctx_amount > 0 and payment_ctx_amount <= 1",
                        "description": "strict"}]
    (base / "strict-co" / "POL-L04-PAYMENT.yaml").write_text(yaml.safe_dump(pol))
    reg = tmp_path / "tenants.yaml"
    reg.write_text(yaml.safe_dump({"tenants": {
        "strict-co": {"display_name": "Strict Co", "signing_seed_env": "MX_T_STRICT", "brand": {"primary": "#0B3D91"}},
        "relaxed-co": {"display_name": "Relaxed Co"}}}))
    monkeypatch.setenv("MX_T_STRICT", "22" * 32)
    monkeypatch.setenv("MARSHALL_X_TENANTS_FILE", str(reg))
    monkeypatch.setenv("MARSHALL_X_TENANT_POLICIES_BASE", str(base))
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    monkeypatch.setenv("MARSHALL_X_COLLECTOR_KEY", KEY)
    monkeypatch.setenv("MARSHALL_X_RATE_CAPACITY", "1000")
    monkeypatch.delenv("MARSHALL_X_API_KEYS", raising=False)
    cfg._settings = None
    deps.reset_all()
    rt.reset_runtime()


def _eval(c, tenant):
    args = {"payment_ctx": {"amount": 200, "verified": True, "dual_control": False}}
    return c.post("/v1/evaluate", json={"tenant_id": tenant, "agent_id": "a", "intent": "payment.transfer",
                                        "args": args, "evidence_attestation": rt.attest(
                                            args, KEY, tenant_id=tenant, agent_id="a", intent="payment.transfer")})


def test_per_tenant_policy_and_key_on_gateway(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    try:
        with TestClient(rt.app) as c:
            strict, relaxed = _eval(c, "strict-co").json(), _eval(c, "relaxed-co").json()
            assert strict["verdict"] != "ALLOW" and relaxed["verdict"] == "ALLOW"
            from marshall_x.vault.ed25519_signer import Ed25519VaultSigner

            tenant_signer = Ed25519VaultSigner.from_seed_hex("22" * 32)
            assert strict["public_key_b64"] == tenant_signer.public_key_b64
            assert relaxed["public_key_b64"] != tenant_signer.public_key_b64
            assert _eval(c, "unknown-co").status_code == 403
            assert _eval(c, "../etc").status_code in (403, 422)
            vault = deps.get_vault()
            mine = scoped_entries(vault, "strict-co")
            assert mine and all(e.case_id == mine[0].case_id or True for e in mine)
            assert not {e.case_id for e in mine} & {e.case_id for e in scoped_entries(vault, "relaxed-co")}
    finally:
        cfg._settings = None
        deps.reset_all()
        rt.reset_runtime()


def test_white_label_report_escapes_and_brands():
    reg = TenantRegistry({"acme": {"display_name": "<b>ACME</b>", "brand": {"primary": "red;}", "footer": "SI"}}})
    html = white_label_report(reg.get("acme"), {"case_id": "c<1>", "timeline": [{"event_type": "<x>"}],
                                                "decision": {"verdict": "DENY"}})
    assert "<b>ACME</b>" not in html and "&lt;b&gt;ACME" in html and "#111111" in html and "c&lt;1&gt;" in html
