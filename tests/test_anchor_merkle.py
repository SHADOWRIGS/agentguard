"""External anchors (file, webhook, S3 Object Lock, RFC 3161) and the Merkle
root: a rewrite of the whole database AND its sidecar is caught by the anchor."""

from __future__ import annotations

import base64
import json
import sqlite3

import httpx
import pytest

from marshall_x.models import VaultEventType
from marshall_x.vault import anchor as A
from marshall_x.vault.merkle import inclusion_proof, merkle_root, verify_inclusion
from marshall_x.vault.store import VaultStore


def _fill(v, n=7):
    for i in range(n):
        v.append(VaultEventType.DECISION, f"c{i}", {"verdict": "DENY", "i": i})


def test_merkle_inclusion_proofs_for_every_size():
    for n in range(1, 18):
        hs = [f"{i:064x}" for i in range(n)]
        root = merkle_root(hs)
        for i in range(n):
            assert verify_inclusion(hs[i], inclusion_proof(hs, i), root)
        assert not verify_inclusion("ff" * 32, inclusion_proof(hs, 0), root)


def test_file_anchor_detects_full_rewrite(tmp_path):
    db = tmp_path / "v.db"
    v = VaultStore(str(db))
    _fill(v)
    prov = A.FileAnchor(tmp_path / "other-mount" / "anchor.jsonl")
    A.anchor_now(v, prov)
    _fill(v, 3)  # appending after an anchor is fine
    assert A.verify_anchors(v, prov)["ok"]

    # attacker with root: rebuild the whole vault with one record changed, new sidecar
    rows = [(e.event_type, e.case_id, e.payload) for e in v.all_entries()]
    db.unlink()
    (tmp_path / "v.db.checkpoint").unlink()
    for suffix in ("-wal", "-shm"):
        p = tmp_path / f"v.db{suffix}"
        if p.exists():
            p.unlink()
    forged = VaultStore(str(db))
    for i, (et, cid, payload) in enumerate(rows):
        if i == 2:
            payload = {**payload, "verdict": "ALLOW"}
        forged.append(et, cid, payload)
    assert forged.verify_chain()                     # internally consistent...
    assert not A.verify_anchors(forged, prov)["ok"]  # ...but not what was anchored


def test_webhook_anchor_roundtrip():
    held = {}

    def notary(req: httpx.Request):
        body = json.loads(req.content)
        if req.url.path.endswith("/verify"):
            return httpx.Response(200, json={"verified": body["digest"] in held})
        held[body["digest"]] = body["checkpoint"]
        return httpx.Response(200, json={"receipt_id": "r1"})

    prov = A.WebhookAnchor("https://notary.example.com/anchor",
                           client=httpx.Client(transport=httpx.MockTransport(notary), base_url="https://notary.example.com"))
    v = VaultStore()
    _fill(v)
    A.anchor_now(v, prov)
    assert A.verify_anchors(v, prov)["ok"]
    held.clear()  # notary lost / never had it
    assert not A.verify_anchors(v, prov)["ok"]


def test_webhook_anchor_refuses_unsafe_urls():
    for url in ("http://notary.example.com", "https://10.0.0.1/x", "https://u:p@notary.example.com"):
        with pytest.raises(ValueError):
            A.WebhookAnchor(url)


class FakeS3:
    def __init__(self):
        self.objs = {}

    def put_object(self, **kw):
        assert kw["ObjectLockMode"] == "COMPLIANCE" and kw["ObjectLockRetainUntilDate"]
        self.objs[kw["Key"]] = kw["Body"]
        return {"VersionId": "v1"}

    def get_object(self, **kw):
        import io
        return {"Body": io.BytesIO(self.objs[kw["Key"]])}

    def get_object_retention(self, **kw):
        return {"Retention": {"Mode": "COMPLIANCE"}}


def test_s3_object_lock_anchor():
    s3 = FakeS3()
    prov = A.S3ObjectLockAnchor("audit-bucket", client=s3)
    v = VaultStore()
    _fill(v)
    out = A.anchor_now(v, prov)
    assert A.verify_anchors(v, prov)["ok"]
    s3.objs[out["receipt"]["key"]] = b'{"count": 1}'  # (impossible under COMPLIANCE, simulated)
    assert not A.verify_anchors(v, prov)["ok"]
    with pytest.raises(ValueError):
        A.S3ObjectLockAnchor("")


def _fake_tsa(req: httpx.Request) -> httpx.Response:
    """Answer like a TSA: granted status + a token that embeds the request's imprint and nonce."""
    assert req.headers["content-type"] == "application/timestamp-query"
    q = req.content
    status = A._tlv(0x30, A._int(0))
    token = A._tlv(0x30, b"\x06\x09" + bytes.fromhex("2a864886f70d010702") + q)  # carries imprint + nonce
    return httpx.Response(200, content=A._tlv(0x30, status + token))


def test_rfc3161_request_shape_and_anchor():
    d = b"\x11" * 32
    req = A.timestamp_request(d, 12345)
    assert req[0] == 0x30 and A._tlv(0x04, d) in req and A._SHA256_OID in req
    prov = A.RFC3161Anchor("https://tsa.example.com/tsr", transport=httpx.MockTransport(_fake_tsa))
    v = VaultStore()
    _fill(v)
    out = A.anchor_now(v, prov)
    assert A.verify_anchors(v, prov)["ok"]
    bad = dict(out["receipt"])
    bad["tsr_b64"] = base64.b64encode(A._tlv(0x30, A._tlv(0x30, A._int(2)))).decode()  # rejection
    assert not prov.verify(out["checkpoint"], bad)


def test_rfc3161_refused_status_raises():
    refuse = httpx.MockTransport(lambda r: httpx.Response(200, content=A._tlv(0x30, A._tlv(0x30, A._int(2)))))
    with pytest.raises(RuntimeError):
        A.RFC3161Anchor("https://tsa.example.com", transport=refuse).publish({"count": 0})


def test_build_from_env(tmp_path):
    assert A.build_anchor_provider({}) is None
    assert isinstance(A.build_anchor_provider({"MARSHALL_X_ANCHOR_PROVIDER": "file",
                                               "MARSHALL_X_ANCHOR_FILE": str(tmp_path / "a")}), A.FileAnchor)
    with pytest.raises(ValueError):
        A.build_anchor_provider({"MARSHALL_X_ANCHOR_PROVIDER": "blockchain"})


def test_anchor_endpoints(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import marshall_x.config as cfg
    from marshall_x.gateway import deps
    from marshall_x.gateway.app import app

    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    monkeypatch.delenv("MARSHALL_X_API_KEYS", raising=False)
    monkeypatch.delenv("MARSHALL_X_ANCHOR_PROVIDER", raising=False)
    cfg._settings = None
    deps.reset_all()
    try:
        c = TestClient(app)
        assert c.post("/api/journal/anchor").status_code == 409
        monkeypatch.setenv("MARSHALL_X_ANCHOR_PROVIDER", "file")
        monkeypatch.setenv("MARSHALL_X_ANCHOR_FILE", str(tmp_path / "anchor.jsonl"))
        _fill(deps.get_vault(), 3)
        assert c.post("/api/journal/anchor").json()["checkpoint"]["count"] == 3
        r = c.get("/api/journal/anchors").json()
        assert r["ok"] and r["anchors"] == 1
    finally:
        cfg._settings = None
        deps.reset_all()
