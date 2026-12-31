"""Trusted signing keys, addressed by ``key_id`` (rotation and offline audit).

A signature only means something if it is checked against a key the verifier
already trusts — never against the public key that travels with the record.
Every Ed25519 key has a stable ``key_id`` (``ed25519:`` + the first 16 hex of
SHA-256 of the raw public key). A :class:`KeyRing` maps key ids to public keys;
verification looks the key up by the record's ``key_id``, requires the
record's ``alg`` to be on the allow-list, and recomputes the id from the key so
a ring entry filed under the wrong id cannot vouch for anything.

Rotation: add the new public key to the ring, switch the server's private seed,
keep the old public key in the ring for as long as its records must verify.

    MARSHALL_X_TRUSTED_PUBLIC_KEYS="ed25519:1a2b...=<pub hex>,ed25519:9f8e...=<pub hex>"
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ALLOWED_ALGS = frozenset({"ed25519", "Ed25519", "EdDSA"})


def key_id_for(public_raw: bytes) -> str:
    if len(public_raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return "ed25519:" + hashlib.sha256(public_raw).hexdigest()[:16]


def _decode_key(text: str) -> bytes:
    text = text.strip()
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raw = base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise ValueError("public key must be 32 bytes (hex or base64)")
    return raw


class KeyRing:
    def __init__(self, keys: dict[str, bytes] | None = None) -> None:
        self._keys: dict[str, bytes] = {}
        for kid, raw in (keys or {}).items():
            self.add(raw, kid)

    def add(self, public_raw: bytes | str, key_id: str | None = None) -> str:
        raw = _decode_key(public_raw) if isinstance(public_raw, str) else bytes(public_raw)
        kid = key_id_for(raw)
        if key_id is not None and key_id != kid:
            raise ValueError(f"key id {key_id!r} does not match the key (expected {kid})")
        self._keys[kid] = raw
        return kid

    def __contains__(self, key_id: str) -> bool:
        return key_id in self._keys

    def ids(self) -> list[str]:
        return sorted(self._keys)

    def public_key(self, key_id: str) -> Ed25519PublicKey | None:
        raw = self._keys.get(key_id)
        return Ed25519PublicKey.from_public_bytes(raw) if raw else None

    @classmethod
    def from_env(cls, extra: list[bytes] | None = None) -> KeyRing:
        ring = cls()
        raw = os.environ.get("MARSHALL_X_TRUSTED_PUBLIC_KEYS", "")
        for part in filter(None, (p.strip() for p in raw.split(","))):
            kid, sep, key = part.partition("=")
            if not sep:
                ring.add(kid)
            else:
                ring.add(key, kid.strip())
        for k in extra or []:
            ring.add(k)
        return ring

    def verify(self, message: bytes, signature: str | bytes, key_id: str, alg: str = "ed25519") -> bool:
        """True only if ``alg`` is allowed, ``key_id`` is trusted and the
        signature checks. Only a bad signature or malformed encoding returns
        False; programming errors still raise."""
        if alg not in ALLOWED_ALGS:
            return False
        pub = self.public_key(key_id)
        if pub is None:
            return False
        try:
            sig = signature if isinstance(signature, bytes) else _decode_sig(signature)
            pub.verify(sig, message)
            return True
        except InvalidSignature:
            return False
        except (binascii.Error, ValueError):
            return False


def _decode_sig(text: str) -> bytes:
    """Signatures are base64 (vault records) or hex (decisions)."""
    if len(text) == 128:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    return base64.b64decode(text, validate=True)


def verify_decision(decision: Any, ring: KeyRing) -> bool:
    """Verify a governor Decision by its recorded key_id against ``ring``."""
    from marshall_x.governor.sign import _signable_payload

    if (decision.sig_algo or "") != "ed25519" or not decision.signature:
        return False
    return ring.verify(_signable_payload(decision), decision.signature, decision.key_id, "ed25519")
