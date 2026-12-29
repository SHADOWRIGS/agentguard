"""WebAuthn / FIDO2 reviewer approvals: a simulated authenticator (P-256 and
Ed25519) signs the approval statement as its challenge; the server holds the
public key only."""

from __future__ import annotations

import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from marshalix import config as cfg
from marshalix.gateway import deps, webauthn
from marshalix.gateway.app import app
from marshalix.gateway.auth import _key_identity
from marshalix.gateway.reviewer_keys import approval_statement
from tests.test_client_signed_approvals import ESCALATE_CASE

RP, ORIGIN = "console.bank.eu", "https://console.bank.eu"
APPROVER = _key_identity("approver-key")


class Authenticator:
    def __init__(self, kind="es256"):
        self.kind = kind
        self.priv = ec.generate_private_key(ec.SECP256R1()) if kind == "es256" else ed25519.Ed25519PrivateKey.generate()
        self.counter = 0

    def registered(self) -> str:
        der = self.priv.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)
        return "webauthn:" + webauthn.b64url(der)

    def assert_(self, statement, *, origin=ORIGIN, rp=RP, flags=0x05, typ="webauthn.get", challenge=None,
                counter=None):
        self.counter += 1
        c = self.counter if counter is None else counter
        cdj = json.dumps({"type": typ, "challenge": challenge or webauthn.challenge_for(statement),
                          "origin": origin, "crossOrigin": False}).encode()
        auth = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + c.to_bytes(4, "big")
        msg = auth + hashlib.sha256(cdj).digest()
        sig = self.priv.sign(msg, ec.ECDSA(hashes.SHA256())) if self.kind == "es256" else self.priv.sign(msg)
        return json.dumps({"authenticatorData": webauthn.b64url(auth), "clientDataJSON": webauthn.b64url(cdj),
                           "signature": webauthn.b64url(sig)})


ST = approval_statement("c1", "d1", "h1", True, "rev")
KW = {"rp_id": RP, "origins": {ORIGIN}, "require_uv": True}


@pytest.mark.parametrize("kind", ["es256", "ed25519"])
def test_valid_assertion(kind):
    a = Authenticator(kind)
    assert webauthn.verify_assertion(ST, a.assert_(ST), a.registered(), **KW) == (True, "")


@pytest.mark.parametrize("mut,why", [
    ({"origin": "https://evil.example"}, "origin"),
    ({"rp": "evil.example"}, "rpIdHash"),
    ({"flags": 0x01}, "verification"),
    ({"flags": 0x04}, "presence"),
    ({"typ": "webauthn.create"}, "type"),
    ({"challenge": "AAAA"}, "challenge"),
])
def test_bad_assertions(mut, why):
    a = Authenticator()
    ok, reason = webauthn.verify_assertion(ST, a.assert_(ST, **mut), a.registered(), **KW)
    assert not ok and why in reason


def test_assertion_for_another_statement_fails():
    a = Authenticator()
    other = approval_statement("c1", "d1", "h1", False, "rev")  # rejection, not approval
    assert not webauthn.verify_assertion(ST, a.assert_(other), a.registered(), **KW)[0]


def test_other_key_and_counter_rollback():
    a, b = Authenticator(), Authenticator()
    assert not webauthn.verify_assertion(ST, a.assert_(ST), b.registered(), **KW)[0]
    assert webauthn.verify_assertion(ST, a.assert_(ST, counter=10), a.registered(), **KW)[0]
    ok, why = webauthn.verify_assertion(ST, a.assert_(ST, counter=5), a.registered(), **KW)
    assert not ok and "counter" in why


def test_garbage_does_not_raise():
    a = Authenticator()
    for junk in ("", "{}", "not json", '{"authenticatorData": "!!"}'):
        assert not webauthn.verify_assertion(ST, junk, a.registered(), **KW)[0]
    assert not webauthn.verify_assertion(ST, a.assert_(ST), a.registered(), rp_id="", origins=set())[0]


def test_approval_flow_with_webauthn(monkeypatch):
    a = Authenticator()
    monkeypatch.setenv("MARSHALIX_API_KEYS", "submitter-key,approver-key")
    monkeypatch.setenv("MARSHALIX_APPROVER_KEYS", "approver-key")
    monkeypatch.setenv("MARSHALIX_REVIEWER_PUBLIC_KEYS", f"{APPROVER}={a.registered()}")
    monkeypatch.setenv("MARSHALIX_WEBAUTHN_RP_ID", RP)
    monkeypatch.setenv("MARSHALIX_WEBAUTHN_ORIGINS", ORIGIN)
    cfg._settings = None
    deps.reset_all()
    try:
        c = TestClient(app)
        cid = c.post("/api/cases", json=ESCALATE_CASE, headers={"X-API-Key": "submitter-key"}).json()["case_id"]
        item = next(p for p in c.get("/api/approvals", headers={"X-API-Key": "approver-key"}).json()
                    if p["case_id"] == cid)
        w = item["sign_with"]
        st = approval_statement(w["case_id"], w["decision_id"], w["evidence_bundle_hash"], True, APPROVER)
        bad = c.post(f"/api/approvals/{cid}", json={"approved": True, "client_signature": a.assert_(st, origin="https://x")},
                     headers={"X-API-Key": "approver-key"})
        assert "WebAuthn approval refused" in bad.text
        ok = c.post(f"/api/approvals/{cid}", json={"approved": True, "client_signature": a.assert_(st)},
                    headers={"X-API-Key": "approver-key"})
        assert ok.status_code == 200 and "error" not in ok.json(), ok.text
        rec = [e for e in deps.get_vault().get_by_case(cid) if e.event_type.value == "human_override"][-1]
        assert rec.payload["client_sig_algo"] == "webauthn"
    finally:
        cfg._settings = None
        deps.reset_all()
