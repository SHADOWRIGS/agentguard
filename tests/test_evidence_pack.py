"""Signed evidence pack + proof certificates: verify offline, catch any change."""

from __future__ import annotations

import io
import json
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from marshall_x.models import VaultEventType
from marshall_x.vault.evidence_pack import build_pack, proof_certificate, verify_pack
from marshall_x.vault.merkle import verify_inclusion
from marshall_x.vault.store import VaultStore


def _vault():
    v = VaultStore()
    for c in ("c1", "c2", "c3"):
        v.append(VaultEventType.CASE_OPENED, c, {"intent": "payment.transfer"})
        v.append(VaultEventType.DECISION, c, {"verdict": "DENY"})
    v.append(VaultEventType.HUMAN_OVERRIDE, "c2", {"approved": True, "stage": "first_approval"})
    return v


def _rewrite(data: bytes, name: str, new: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, "w") as dst:
        for n in src.namelist():
            dst.writestr(n, new if n == name else src.read(n))
    return out.getvalue()


def test_pack_builds_and_verifies(tmp_path):
    key = Ed25519PrivateKey.generate()
    out = build_pack(_vault(), tmp_path / "p.zip", key, policies_dir="policies")
    pub = key.public_key().public_bytes_raw().hex()
    r = verify_pack(tmp_path / "p.zip", pub)
    assert r["ok"], r["problems"]
    assert r["cases"] == 3 and r["records_proven"] == 7 and out["key_id"].startswith("ed25519:")
    with zipfile.ZipFile(tmp_path / "p.zip") as z:
        names = z.namelist()
        assert any(n.startswith("policies/POL-") for n in names) and "VERIFY.md" in names
        case = json.loads(z.read("cases/c2.json"))
        assert len(case["human_overrides"]) == 1  # all human records kept


def test_tampering_is_caught(tmp_path):
    key = Ed25519PrivateKey.generate()
    build_pack(_vault(), tmp_path / "p.zip", key)
    pub = key.public_key().public_bytes_raw().hex()
    data = (tmp_path / "p.zip").read_bytes()
    bad_case = _rewrite(data, "cases/c1.json", b'{"verdict": "ALLOW"}')
    assert not verify_pack(bad_case, pub)["ok"]
    m = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("manifest.json"))
    m["journal"]["merkle_root"] = "00" * 32
    assert not verify_pack(_rewrite(data, "manifest.json", json.dumps(m).encode()), pub)["ok"]
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    assert not verify_pack(data, other)["ok"]  # wrong trusted key


def test_proof_certificate_discloses_only_the_session():
    v = _vault()
    cert = proof_certificate(v, ["c2"])
    assert {r["case_id"] for r in cert["records"]} == {"c2"} and len(cert["records"]) == 3
    for r in cert["records"]:
        assert verify_inclusion(r["entry_hash"], r["proof"], cert["merkle_root"])


def test_cli_roundtrip(tmp_path):
    from marshall_x.vault import evidence_pack as ep

    db = tmp_path / "v.db"
    v = VaultStore(str(db))
    v.append(VaultEventType.CASE_OPENED, "c1", {})
    seed = "11" * 32
    assert ep._main(["build", "--vault", str(db), "--out", str(tmp_path / "x.zip"), "--seed-hex", seed]) == 0
    pub = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)).public_key().public_bytes_raw().hex()
    assert ep._main(["verify", str(tmp_path / "x.zip"), "--public-key", pub]) == 0
