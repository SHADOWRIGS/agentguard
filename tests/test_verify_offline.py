"""The auditor's offline check, run on data produced by the real gateway."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from marshalix import config as cfg
from marshalix.gateway import deps
from marshalix.gateway.app import app
from marshalix.vault import verify_offline as vo

INPUT = json.loads((Path(__file__).parent / "fixtures/suspicious_token_input.json").read_text())


def _public(seed: str) -> str:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)).public_key().public_bytes_raw().hex()


@pytest.fixture
def bank(tmp_path, monkeypatch):
    """A gateway signing with Ed25519 into a file vault, with two finished cases."""
    seed = os.urandom(32).hex()
    db = tmp_path / "vault.db"
    monkeypatch.setenv("MARSHALIX_SIGNING_ALGO", "ed25519")
    monkeypatch.setenv("MARSHALIX_ED25519_PRIVATE_KEY", seed)
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", str(db))
    cfg._settings = None
    deps.reset_all()
    client = TestClient(app)
    ids = []
    for data in (INPUT, {**INPUT, "geoip": {"countries_10min": 1, "distance_km": 3000}}):
        r = client.post("/api/cases", json={"intent": "revoke_token", "input": data})
        assert r.status_code == 200, r.text
        ids.append(r.json()["case_id"])
    export = tmp_path / "case.json"
    export.write_text(client.get(f"/api/cases/{ids[0]}/export").text)
    copy = tmp_path / "copy.db"
    with sqlite3.connect(db) as src, sqlite3.connect(copy) as dst:
        src.backup(dst)
    yield {"key": _public(seed), "export": export, "vault": copy}
    cfg._settings = None
    deps.reset_all()


def _run(capsys, *args) -> tuple[int, dict]:
    code = vo.main([str(a) for a in args])
    return code, json.loads(capsys.readouterr().out)


def _tampered(bank, change) -> None:
    """Edit the export and repair the record hash, as a careful attacker would."""
    package = json.loads(bank["export"].read_text())
    change(package)
    for e in package["events"]:
        body = {k: e[k] for k in ("entry_id", "event_type", "case_id", "payload", "prev_hash")}
        e["entry_hash"] = vo._sha256(body | {"timestamp": e["timestamp"].replace("Z", "+00:00")})
    bank["export"].write_text(json.dumps(package))


def _payload(package: dict, event: str) -> dict:
    return next(e["payload"] for e in package["events"] if e["event_type"] == event)


def _edit(path: Path, sql: str, *params) -> None:
    """Tamper like someone with the file: drop the append-only triggers first."""
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TRIGGER vault_no_update")
        conn.execute("DROP TRIGGER vault_no_delete")
        assert conn.execute(sql, params).rowcount == 1


def test_untouched_export_and_vault_verify(bank, capsys):
    code, out = _run(capsys, "--public-key", bank["key"], "--export", bank["export"])
    assert (code, out["verified"], out["decisions"]) == (0, True, 1)
    code, out = _run(capsys, "--public-key", bank["key"], "--vault", bank["vault"])
    assert (code, out["verified"], out["decisions"]) == (0, True, 2)
    code, _ = _run(capsys, "--public-key", bank["key"], "--vault", bank["vault"], "--expect-head", out["chain_head"])
    assert code == 0


SIGNED_CHANGES = {
    "verdict": "DENY", "matched_rule": "X", "policy_id": "X", "policy_version": 99, "decision_id": "X",
    "allowed_tools": ["block_account"], "action_plan": {"steps": []}, "evidence_bundle_hash": "0" * 64,
    "policy_sha256": "0" * 64,
    "expires_at": "2099-01-01T00:00:00+00:00",
}


@pytest.mark.parametrize("field", SIGNED_CHANGES)
def test_every_signed_field_is_checked(bank, capsys, field):
    _tampered(bank, lambda p: _payload(p, "decision").update({field: SIGNED_CHANGES[field]}))
    code, out = _run(capsys, "--public-key", bank["key"], "--export", bank["export"])
    assert code == 1 and "signature does not match" in out["errors"][0]


def test_decision_cannot_move_to_another_case(bank, capsys):
    _tampered(bank, lambda p: [e.update(case_id="other") for e in p["events"]])
    assert _run(capsys, "--public-key", bank["key"], "--export", bank["export"])[0] == 1


def test_changed_evidence_is_caught(bank, capsys):
    _tampered(bank, lambda p: _payload(p, "evidence_fixed")["facts"][0].update(value={"failed_attempts": 0}))
    code, out = _run(capsys, "--public-key", bank["key"], "--export", bank["export"])
    assert code == 1 and "evidence differs" in out["errors"][0]


def test_changed_policy_text_is_caught(bank, capsys):
    _tampered(bank, lambda p: _payload(p, "decision")["policy_snapshot"].update(default="allow"))
    code, out = _run(capsys, "--public-key", bank["key"], "--export", bank["export"])
    assert code == 1 and "policy text differs" in out["errors"][0]


def test_decision_after_human_approval_verifies(bank, capsys, tmp_path):
    client = TestClient(app)
    case = client.post("/api/cases", json={"intent": "revoke_token", "input": {
        "auth_log": {"failed_attempts": 2}, "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"}, "account_profile": {"tier": "standard"}}}).json()["case_id"]
    assert client.post(f"/api/approvals/{case}", json={"approved": True}).json()["verdict"] == "ALLOW"
    path = tmp_path / "approved.json"
    path.write_text(client.get(f"/api/cases/{case}/export").text)
    code, out = _run(capsys, "--public-key", bank["key"], "--export", path)
    assert (code, out["decisions"], len(out["notes"])) == (0, 2, 1)  # only "one case only"
    # The second decision names the policy but does not repeat its text.
    package = json.loads(path.read_text())
    package["events"].remove(next(e for e in package["events"] if e["event_type"] == "decision"))
    path.write_text(json.dumps(package))
    code, out = _run(capsys, "--public-key", bank["key"], "--export", path)
    assert code == 0 and any("policy text is not in this file" in n for n in out["notes"])


def test_unrepaired_edit_of_an_unsigned_record_is_caught(bank, capsys):
    package = json.loads(bank["export"].read_text())
    _payload(package, "execution_result")["status"] = "FAILED"
    bank["export"].write_text(json.dumps(package))
    code, out = _run(capsys, "--public-key", bank["key"], "--export", bank["export"])
    assert code == 1 and "content was changed" in out["errors"][0]


def test_forged_key_inside_the_file_does_not_help(bank, capsys):
    """An attacker re-signs with their own key and publishes it in the file."""
    mine = Ed25519PrivateKey.generate()

    def forge(package):
        dec = _payload(package, "decision")
        dec["verdict"] = "DENY"
        payload = {f: dec[f] for f in vo._SIGNED_FIELDS} | {"case_id": package["case_id"], "expires_at": dec["expires_at"]}
        dec["signature"] = mine.sign(vo._canonical(payload)).hex()
        dec["public_key"] = mine.public_key().public_bytes_raw().hex()

    _tampered(bank, forge)
    assert _run(capsys, "--public-key", bank["key"], "--export", bank["export"])[0] == 1
    # The forgery itself is well made: only the trusted key tells them apart.
    assert _run(capsys, "--public-key", mine.public_key().public_bytes_raw().hex(), "--export", bank["export"])[0] == 0


@pytest.mark.parametrize("change", [{"sig_algo": "hmac"}, {"sig_algo": ""}, {"signature": ""}])
def test_downgrade_is_never_a_pass(bank, capsys, change):
    _tampered(bank, lambda p: _payload(p, "decision").update(change))
    code, out = _run(capsys, "--public-key", bank["key"], "--export", bank["export"])
    assert code == 1 and not out["verified"]


def test_edited_and_deleted_records_break_the_chain(bank, capsys, tmp_path):
    removed = tmp_path / "removed.db"
    shutil.copy(bank["vault"], removed)
    _edit(bank["vault"], "UPDATE vault SET payload='{}' WHERE seq=(SELECT MIN(seq) FROM vault WHERE event_type='debate_output')")
    code, out = _run(capsys, "--public-key", bank["key"], "--vault", bank["vault"])
    assert code == 1 and any("content was changed" in e for e in out["errors"])
    _edit(removed, "DELETE FROM vault WHERE seq=2")
    code, out = _run(capsys, "--public-key", bank["key"], "--vault", removed)
    assert code == 1 and any("chain is broken" in e for e in out["errors"])


def test_cut_tail_needs_the_expected_head(bank, capsys):
    key = ("--public-key", bank["key"], "--vault", bank["vault"])
    head = _run(capsys, *key)[1]["chain_head"]
    _edit(bank["vault"], "DELETE FROM vault WHERE seq=(SELECT MAX(seq) FROM vault)")
    code, out = _run(capsys, *key)
    assert code == 0 and any("--expect-head" in n for n in out["notes"])
    assert _run(capsys, *key, "--expect-head", head)[0] == 1


def test_empty_or_unreadable_input_is_not_a_pass(bank, capsys, tmp_path):
    empty = tmp_path / "e.json"
    empty.write_text('{"events": []}')
    assert _run(capsys, "--public-key", bank["key"], "--export", empty)[0] == 1
    empty.write_text("[]")
    missing = tmp_path / "none.db"
    assert vo.main(["--public-key", bank["key"], "--export", str(empty)]) == 2
    assert vo.main(["--public-key", bank["key"], "--vault", str(missing)]) == 2
    assert not missing.exists()
    assert vo.main(["--public-key", "abc", "--export", str(bank["export"])]) == 2


def test_runs_as_one_file_without_marshalix(bank, tmp_path):
    """What the auditor receives: the script alone, in an empty folder."""
    alone = tmp_path / "auditor"
    alone.mkdir()
    shutil.copy(vo.__file__, alone / "verify_offline.py")
    code = ("import sys, runpy; sys.modules['marshalix'] = None; "
            "sys.argv[0] = 'verify_offline.py'; runpy.run_path('verify_offline.py', run_name='__main__')")
    done = subprocess.run([sys.executable, "-c", code, "--public-key", bank["key"], "--export", str(bank["export"])],
                          cwd=alone, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["verified"]
