"""External anchors for the vault: WORM storage and RFC 3161 timestamps.

The sidecar checkpoint (``<vault>.checkpoint``) catches a cut tail, but someone
with root on the server can rewrite the database AND the sidecar. An anchor puts
a checkpoint where the server cannot change it afterwards:

* :class:`FileAnchor`         — append-only JSON lines on another mount / host
  (a minimal anchor for pilots; as strong as that mount's permissions).
* :class:`WebhookAnchor`      — POST to an external notary service you run
  (``MARSHALL_X_ANCHOR_URL``), https + pinned address via ``net_safety``.
* :class:`S3ObjectLockAnchor` — one immutable object per checkpoint in an S3
  bucket with Object Lock (COMPLIANCE mode: not even the account root can
  delete it before the retention date).
* :class:`RFC3161Anchor`      — a trusted timestamp from a TSA: the TSA signs
  SHA-256(checkpoint), so the token itself proves the checkpoint existed at that
  time; it can be kept anywhere, including inside the vault.

A checkpoint is ``{count, last_hash, merkle_root, genesis}``. Verification is a
*prefix* check: the first ``count`` entries of today's chain must still end in
``last_hash`` and have the same Merkle root. Appending after an anchor is fine;
rewriting anything before it is not.

Adapted from PR #49 (Gemini): the providers keep its interface (publish /
verify / load) but no longer replace the fail-closed sidecar, which stays.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx


def checkpoint_digest(cp: dict[str, Any]) -> bytes:
    body = {k: cp.get(k) for k in ("count", "last_hash", "merkle_root", "genesis")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).digest()


class AnchorProvider(ABC):
    name = "anchor"

    @abstractmethod
    def publish(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        """Send ``checkpoint`` out; return a receipt to keep (in the vault)."""

    @abstractmethod
    def verify(self, checkpoint: dict[str, Any], receipt: dict[str, Any]) -> bool:
        """True iff the anchor still vouches for exactly ``checkpoint``."""


class FileAnchor(AnchorProvider):
    name = "file"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def publish(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps({**checkpoint, "digest": checkpoint_digest(checkpoint).hex()}, sort_keys=True)
        with open(self.path, "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        return {"provider": self.name, "path": str(self.path), "digest": checkpoint_digest(checkpoint).hex()}

    def verify(self, checkpoint: dict[str, Any], receipt: dict[str, Any]) -> bool:
        want = checkpoint_digest(checkpoint).hex()
        if receipt.get("digest") != want or not self.path.exists():
            return False
        for line in self.path.read_text().splitlines():
            try:
                if json.loads(line).get("digest") == want:
                    return True
            except ValueError:
                continue
        return False


class WebhookAnchor(AnchorProvider):
    """POST {checkpoint, digest} to a notary; it must answer {"receipt_id": ...}
    and, on POST <url>/verify, {"verified": true} for a digest it holds."""

    name = "webhook"

    def __init__(self, url: str, *, token: str = "", timeout: float = 5.0, client: httpx.Client | None = None):
        from marshall_x import net_safety

        self.target = net_safety.check_url(url, allow_any_public_host=True)
        self.url = url.rstrip("/")
        self.token, self.timeout, self._client = token, timeout, client

    def _post(self, path: str, body: dict) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        if self._client is not None:
            return self._client.post(self.url + path, json=body, headers=headers)
        from marshall_x import net_safety

        ip = net_safety.pin_address(self.target)
        t = net_safety.Target(self.target.host, self.target.port, self.target.path.rstrip("/") + path)
        with httpx.Client(timeout=self.timeout, follow_redirects=False) as c:
            return c.post(net_safety.pinned_url(t, ip), json=body,
                          headers={**headers, "Host": t.host}, extensions={"sni_hostname": t.host})

    def publish(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        digest = checkpoint_digest(checkpoint).hex()
        r = self._post("", {"checkpoint": checkpoint, "digest": digest})
        r.raise_for_status()
        return {"provider": self.name, "digest": digest, "receipt_id": (r.json() or {}).get("receipt_id", "")}

    def verify(self, checkpoint: dict[str, Any], receipt: dict[str, Any]) -> bool:
        digest = checkpoint_digest(checkpoint).hex()
        if receipt.get("digest") != digest:
            return False
        try:
            r = self._post("/verify", {"digest": digest, "receipt_id": receipt.get("receipt_id", "")})
            return r.status_code < 300 and bool((r.json() or {}).get("verified"))
        except (httpx.HTTPError, ValueError):
            return False


class S3ObjectLockAnchor(AnchorProvider):
    name = "s3"

    def __init__(self, bucket: str, prefix: str = "marshall_x/checkpoints/", *, retention_days: int = 2555,
                 mode: str = "COMPLIANCE", client: Any = None) -> None:
        if not bucket.strip():
            raise ValueError("S3ObjectLockAnchor needs a bucket (MARSHALL_X_ANCHOR_S3_BUCKET)")
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("Object Lock mode must be COMPLIANCE or GOVERNANCE")
        self.bucket, self.prefix = bucket.strip(), prefix.lstrip("/")
        self.retention_days, self.mode, self._client = retention_days, mode, client

    def _s3(self) -> Any:
        if self._client is None:
            import boto3

            self._client = boto3.client("s3")
        return self._client

    def _key(self, cp: dict[str, Any]) -> str:
        return f"{self.prefix}{int(cp['count']):012d}-{checkpoint_digest(cp).hex()[:16]}.json"

    def publish(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(checkpoint, sort_keys=True).encode()
        key = self._key(checkpoint)
        resp = self._s3().put_object(
            Bucket=self.bucket, Key=key, Body=body, ContentType="application/json",
            ChecksumAlgorithm="SHA256", ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=self.retention_days))
        return {"provider": self.name, "bucket": self.bucket, "key": key,
                "version_id": (resp or {}).get("VersionId", ""), "digest": checkpoint_digest(checkpoint).hex()}

    def verify(self, checkpoint: dict[str, Any], receipt: dict[str, Any]) -> bool:
        try:
            kw = {"Bucket": receipt.get("bucket", self.bucket), "Key": receipt["key"]}
            if receipt.get("version_id"):
                kw["VersionId"] = receipt["version_id"]
            raw = self._s3().get_object(**kw)["Body"].read()
            stored = json.loads(raw)
            ret = self._s3().get_object_retention(**kw).get("Retention", {})
        except Exception:  # noqa: BLE001 - any storage error means "cannot vouch"
            return False
        return (checkpoint_digest(stored) == checkpoint_digest(checkpoint)
                and ret.get("Mode") in ("COMPLIANCE", "GOVERNANCE"))


# --- RFC 3161 ---

_SHA256_OID = bytes.fromhex("0609608648016503040201")  # 2.16.840.1.101.3.4.2.1


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _int(n: int) -> bytes:
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=False)
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def timestamp_request(digest: bytes, nonce: int) -> bytes:
    """DER TimeStampReq (RFC 3161 §2.4.1): v1, SHA-256 imprint, nonce, certReq."""
    alg = _tlv(0x30, _SHA256_OID + b"\x05\x00")
    imprint = _tlv(0x30, alg + _tlv(0x04, digest))
    return _tlv(0x30, _int(1) + imprint + _int(nonce) + b"\x01\x01\xff")


def _read_tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    tag = buf[i]
    ln = buf[i + 1]
    j = i + 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[j:j + k], "big")
        j += k
    return tag, j, j + ln


def parse_response_status(resp: bytes) -> int:
    """PKIStatus of a TimeStampResp (0 granted, 1 grantedWithMods, else refused)."""
    tag, s, _e = _read_tlv(resp, 0)
    if tag != 0x30:
        raise ValueError("not a TimeStampResp")
    tag, s2, _e2 = _read_tlv(resp, s)  # PKIStatusInfo
    tag, s3, e3 = _read_tlv(resp, s2)  # status INTEGER
    if tag != 0x02:
        raise ValueError("no PKIStatus")
    return int.from_bytes(resp[s3:e3], "big")


class RFC3161Anchor(AnchorProvider):
    """Trusted timestamp from a TSA (``MARSHALL_X_ANCHOR_TSA_URL``).

    ``publish`` sends a TimeStampReq and keeps the whole TimeStampResp (base64)
    in the receipt. ``verify`` checks that the response was granted and that the
    signed token carries our SHA-256 imprint and nonce. The TSA's CMS signature
    and certificate chain are checked offline with
    ``openssl ts -verify -in resp.tsr -digest <hex> -CAfile tsa-chain.pem``
    (see docs/VERIFY_OFFLINE.md); this class does not embed a CMS verifier."""

    name = "rfc3161"

    def __init__(self, tsa_url: str, *, timeout: float = 10.0, transport: httpx.BaseTransport | None = None):
        self.tsa_url, self.timeout, self._transport = tsa_url, timeout, transport

    def publish(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        digest = checkpoint_digest(checkpoint)
        nonce = secrets.randbits(63)
        req = timestamp_request(digest, nonce)
        with httpx.Client(timeout=self.timeout, transport=self._transport, follow_redirects=False) as c:
            r = c.post(self.tsa_url, content=req, headers={"Content-Type": "application/timestamp-query"})
        r.raise_for_status()
        if parse_response_status(r.content) not in (0, 1):
            raise RuntimeError("TSA refused the timestamp request")
        return {"provider": self.name, "tsa": self.tsa_url, "digest": digest.hex(), "nonce": nonce,
                "tsr_b64": base64.b64encode(r.content).decode()}

    def verify(self, checkpoint: dict[str, Any], receipt: dict[str, Any]) -> bool:
        digest = checkpoint_digest(checkpoint)
        if receipt.get("digest") != digest.hex():
            return False
        try:
            tsr = base64.b64decode(receipt["tsr_b64"], validate=True)
            if parse_response_status(tsr) not in (0, 1):
                return False
        except (KeyError, ValueError):
            return False
        imprint = _tlv(0x04, digest)
        return imprint in tsr and _int(int(receipt.get("nonce", -1))) in tsr


def build_anchor_provider(env: dict[str, str] | None = None) -> AnchorProvider | None:
    """From MARSHALL_X_ANCHOR_PROVIDER = file | webhook | s3 | rfc3161 (empty = none)."""
    env = dict(os.environ if env is None else env)
    kind = env.get("MARSHALL_X_ANCHOR_PROVIDER", "").strip().lower()
    if not kind:
        return None
    if kind == "file":
        return FileAnchor(env.get("MARSHALL_X_ANCHOR_FILE") or "marshall-x-anchor.jsonl")
    if kind == "webhook":
        return WebhookAnchor(env["MARSHALL_X_ANCHOR_URL"], token=env.get("MARSHALL_X_ANCHOR_TOKEN", ""))
    if kind == "s3":
        return S3ObjectLockAnchor(env.get("MARSHALL_X_ANCHOR_S3_BUCKET", ""),
                                  env.get("MARSHALL_X_ANCHOR_S3_PREFIX", "marshall_x/checkpoints/"))
    if kind == "rfc3161":
        return RFC3161Anchor(env["MARSHALL_X_ANCHOR_TSA_URL"])
    raise ValueError(f"unknown anchor provider {kind!r}")


def anchor_now(vault, provider: AnchorProvider) -> dict[str, Any]:
    """Checkpoint the vault as it is, publish it, and record the receipt in the vault."""
    from marshall_x.models import VaultEventType
    from marshall_x.vault.merkle import merkle_root

    entries = vault.all_entries()
    cp = {"count": len(entries), "last_hash": entries[-1].entry_hash if entries else "",
          "merkle_root": merkle_root([e.entry_hash for e in entries]),
          "genesis": entries[0].prev_hash if entries else ""}
    receipt = provider.publish(cp)
    vault.append(VaultEventType.ANCHOR, "anchors", {"checkpoint": cp, "receipt": receipt})
    return {"checkpoint": cp, "receipt": receipt}


def verify_anchors(vault, provider: AnchorProvider | None = None) -> dict[str, Any]:
    """Re-check every anchor recorded in the vault against today's chain (prefix)
    and, when a provider is given, against the outside anchor itself."""
    from marshall_x.models import VaultEventType
    from marshall_x.vault.merkle import merkle_root

    entries = vault.all_entries()
    hashes = [e.entry_hash for e in entries]
    results = []
    for e in entries:
        if e.event_type != VaultEventType.ANCHOR:
            continue
        cp, receipt = e.payload.get("checkpoint", {}), e.payload.get("receipt", {})
        n = int(cp.get("count", -1))
        prefix_ok = 0 <= n <= len(hashes) and (n == 0 or hashes[n - 1] == cp.get("last_hash")) \
            and merkle_root(hashes[:n]) == cp.get("merkle_root")
        outside = provider.verify(cp, receipt) if provider is not None else None
        results.append({"count": n, "provider": receipt.get("provider"), "prefix_ok": prefix_ok, "outside_ok": outside})
    ok = all(r["prefix_ok"] and r["outside_ok"] is not False for r in results)
    return {"anchors": len(results), "ok": ok, "results": results}
