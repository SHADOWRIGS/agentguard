"""Signed evidence pack (DORA / EU AI Act) and session proof certificates.

``build_pack`` writes one ZIP for an auditor:

    manifest.json        file list with SHA-256 of each file, vault head, Merkle root,
                         key id, the regulatory articles each file supports
    manifest.sig         Ed25519 signature over manifest.json (base64)
    public_key.txt       the signing public key (hex) — CHECK IT AGAINST A COPY
                         YOU GOT THROUGH ANOTHER CHANNEL; a key inside the pack proves nothing
    cases/<id>.json      full case export (every decision and human override)
    proofs/<id>.json     proof certificate: the case's records with Merkle inclusion
                         proofs against the root in the manifest
    anchors.json         external anchor receipts recorded in the vault
    policies/*.yaml      the policy texts in force
    VERIFY.md            how to check the pack offline

``verify_pack`` (or ``python -m marshall_x.vault.evidence_pack verify PACK --public-key HEX``)
re-checks everything with nothing but the pack and the trusted public key:
manifest signature, every file hash, every inclusion proof against the Merkle
root, and that every record in a proof is in the case file.

A *proof certificate* is the per-session receipt: one agent session's (or one
case's) records, each with its inclusion proof, plus the root and the signed
manifest. It proves that exactly those records were in the journal when the
pack was signed, without disclosing the rest of the journal.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from marshall_x.vault.merkle import inclusion_proof, merkle_root, verify_inclusion

REGULATORY_MAP = {
    "cases": ["EU AI Act art. 12 (record-keeping)", "EU AI Act art. 14 (human oversight)",
              "DORA art. 17 (ICT incident records)"],
    "proofs": ["EU AI Act art. 12", "DORA art. 9 (integrity of ICT systems)"],
    "policies": ["EU AI Act art. 9 (risk management)", "DORA art. 6 (ICT risk framework)"],
    "anchors": ["DORA art. 12 (backup / immutability)"],
}

VERIFY_MD = """# Verifying this evidence pack offline

1. Get Marshall X's public key from the operator through a channel other than this file.
   Compare it with `public_key.txt`. If they differ, stop: the pack is not trustworthy.
2. Run (needs only Python 3.11+ and the `cryptography` package):

       python -m marshall_x.vault.evidence_pack verify pack.zip --public-key <HEX>

   or check by hand: Ed25519-verify `manifest.sig` (base64) over the bytes of
   `manifest.json`; SHA-256 every file listed in the manifest; for each record in
   `proofs/*.json`, fold its inclusion proof (leaf = SHA-256(0x00||entry_hash),
   node = SHA-256(0x01||left||right)) and compare with `merkle_root`.
3. If `anchors.json` holds RFC 3161 tokens, check them with
   `openssl ts -verify -in token.tsr -digest <hex> -CAfile <tsa-chain.pem>`.

A pass means: these files are the ones the key holder signed, and every record in
the proofs was part of the journal whose Merkle root is in the manifest.
"""


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _key_id(pub: Ed25519PublicKey) -> str:
    from marshall_x.governor.keyring import key_id_for

    return key_id_for(pub.public_bytes_raw())


def proof_certificate(vault, case_ids: list[str], *, entries=None) -> dict[str, Any]:
    entries = entries if entries is not None else vault.all_entries()
    hashes = [e.entry_hash for e in entries]
    root = merkle_root(hashes)
    want = set(case_ids)
    records = []
    for i, e in enumerate(entries):
        if e.case_id in want:
            records.append({"index": i, "case_id": e.case_id, "event_type": e.event_type.value,
                            "entry_hash": e.entry_hash, "proof": inclusion_proof(hashes, i)})
    return {"merkle_root": root, "journal_size": len(hashes), "case_ids": sorted(want), "records": records}


def build_pack(vault, out_path: str | Path, private_key: Ed25519PrivateKey, *, case_ids: list[str] | None = None,
               policies_dir: str | Path | None = None, title: str = "Marshall X evidence pack") -> dict[str, Any]:
    from marshall_x.models import VaultEventType
    from marshall_x.vault.export import export_case

    entries = vault.all_entries()
    if case_ids is None:
        case_ids = sorted({e.case_id for e in entries if e.event_type == VaultEventType.CASE_OPENED})
    files: dict[str, bytes] = {}
    for cid in case_ids:
        files[f"cases/{cid}.json"] = json.dumps(export_case(vault, cid), indent=2, sort_keys=True, default=str).encode()
        files[f"proofs/{cid}.json"] = json.dumps(proof_certificate(vault, [cid], entries=entries), indent=2).encode()
    anchors = [e.payload for e in entries if e.event_type == VaultEventType.ANCHOR]
    files["anchors.json"] = json.dumps(anchors, indent=2, sort_keys=True).encode()
    if policies_dir:
        for p in sorted(Path(policies_dir).glob("*.yaml")):
            files[f"policies/{p.name}"] = p.read_bytes()
    files["VERIFY.md"] = VERIFY_MD.encode()
    pub = private_key.public_key()
    manifest = {
        "title": title, "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "format": "marshall-x-evidence-pack/1",
        "journal": {"size": len(entries), "head": entries[-1].entry_hash if entries else "",
                    "merkle_root": merkle_root([e.entry_hash for e in entries]),
                    "chain_valid": vault.verify_chain()},
        "key_id": _key_id(pub), "alg": "ed25519",
        "files": {name: _sha(data) for name, data in sorted(files.items())},
        "regulatory_map": REGULATORY_MAP,
    }
    mbytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    files["manifest.json"] = mbytes
    files["manifest.sig"] = base64.b64encode(private_key.sign(mbytes))
    files["public_key.txt"] = pub.public_bytes_raw().hex().encode()
    out_path = Path(out_path)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))  # reproducible bytes
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, files[name])
    return {"path": str(out_path), "sha256": _sha(out_path.read_bytes()), "cases": len(case_ids),
            "merkle_root": manifest["journal"]["merkle_root"], "key_id": manifest["key_id"]}


def verify_pack(pack: str | Path | bytes, trusted_public_key_hex: str) -> dict[str, Any]:
    problems: list[str] = []
    data = pack if isinstance(pack, bytes) else Path(pack).read_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        read = {n: z.read(n) for n in names}
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_public_key_hex.strip()))
    except ValueError:
        return {"ok": False, "problems": ["trusted public key is not 32 bytes of hex"]}
    if read.get("public_key.txt", b"").decode().strip() != trusted_public_key_hex.strip().lower():
        problems.append("public_key.txt is not the trusted key")
    mbytes = read.get("manifest.json", b"")
    try:
        pub.verify(base64.b64decode(read.get("manifest.sig", b""), validate=True), mbytes)
    except (InvalidSignature, ValueError):
        return {"ok": False, "problems": problems + ["manifest signature does not verify"]}
    manifest = json.loads(mbytes)
    for name, digest in manifest["files"].items():
        if name not in read:
            problems.append(f"missing file {name}")
        elif _sha(read[name]) != digest:
            problems.append(f"hash mismatch {name}")
    extra = names - set(manifest["files"]) - {"manifest.json", "manifest.sig", "public_key.txt"}
    if extra:
        problems.append(f"files not in the manifest: {sorted(extra)[:5]}")
    root = manifest["journal"]["merkle_root"]
    checked = 0
    for name in sorted(n for n in manifest["files"] if n.startswith("proofs/")):
        cert = json.loads(read[name])
        if cert["merkle_root"] != root:
            problems.append(f"{name}: root differs from the manifest")
        case = json.loads(read.get(name.replace("proofs/", "cases/"), b"{}"))
        in_case = {ev.get("entry_hash") for ev in case.get("events", [])}
        for rec in cert["records"]:
            checked += 1
            if not verify_inclusion(rec["entry_hash"], rec["proof"], root):
                problems.append(f"{name}: record {rec['index']} is not in the journal")
            if rec["entry_hash"] not in in_case:
                problems.append(f"{name}: record {rec['index']} is missing from the case file")
    if not manifest["journal"].get("chain_valid"):
        problems.append("the journal's own hash chain did not verify when the pack was built")
    return {"ok": not problems, "problems": problems, "records_proven": checked,
            "cases": sum(1 for n in manifest["files"] if n.startswith("cases/")), "key_id": manifest["key_id"],
            "merkle_root": root}


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m marshall_x.vault.evidence_pack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--vault", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--seed-hex", required=True, help="Ed25519 private seed (32-byte hex); from env/KMS")
    b.add_argument("--policies", default="policies")
    b.add_argument("--case", action="append")
    v = sub.add_parser("verify")
    v.add_argument("pack")
    v.add_argument("--public-key", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        from marshall_x.vault.store import VaultStore

        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(a.seed_hex))
        print(json.dumps(build_pack(VaultStore(a.vault), a.out, key, case_ids=a.case, policies_dir=a.policies), indent=2))
        return 0
    r = verify_pack(a.pack, a.public_key)
    print(json.dumps(r, indent=2))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(_main())
