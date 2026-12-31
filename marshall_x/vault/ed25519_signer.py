"""Ed25519 signatures on vault records, verifiable offline by an auditor."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _normalize(obj: Any) -> Any:
    """Make the canonical form deterministic for every value json can hold.

    NaN / +-Infinity are not JSON (json.dumps would write the bare tokens NaN
    and Infinity, which other parsers reject or read differently), so they are
    tagged; -0.0 becomes 0.0; tuples become lists; dict keys must be strings so
    {1: x} and {"1": y} can never collide into one canonical form."""
    if isinstance(obj, float):
        if obj != obj:
            return {"$float": "NaN"}
        if obj in (float("inf"), float("-inf")):
            return {"$float": "Infinity" if obj > 0 else "-Infinity"}
        return 0.0 if obj == 0 else obj
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"canonical form needs string keys, got {type(k).__name__}")
            out[k] = _normalize(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_normalize(v) for v in obj]
    return obj


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    """Sorted keys, no whitespace, ASCII-escaped unicode (byte-identical on every
    platform), non-finite floats tagged. Unknown types fall back to str()."""
    return json.dumps(_normalize(payload), sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), default=str, allow_nan=False).encode()


@dataclass
class SignedRecord:
    payload: dict[str, Any]
    signature_b64: str
    public_key_b64: str
    key_id: str = ""
    alg: str = "ed25519"


class Ed25519VaultSigner:
    """Подписывает записи Vault и позволяет аудитору проверять их офлайн."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> Ed25519VaultSigner:
        """Stable key from a 32-byte hex seed (MARSHALL_X_ED25519_PRIVATE_KEY), so
        signatures stay verifiable across restarts."""
        return cls(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex)))

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._public_key.public_bytes_raw()).decode("ascii")

    @property
    def key_id(self) -> str:
        from marshall_x.governor.keyring import key_id_for

        return key_id_for(self._public_key.public_bytes_raw())

    def sign(self, payload: dict[str, Any]) -> SignedRecord:
        sig = self._private_key.sign(canonical_bytes(payload))
        return SignedRecord(
            payload=payload,
            signature_b64=base64.b64encode(sig).decode("ascii"),
            public_key_b64=self.public_key_b64,
            key_id=self.key_id,
        )

    @staticmethod
    def verify_trusted(payload: dict[str, Any], signature_b64: str, key_id: str,
                       ring: Any, alg: str = "ed25519") -> bool:
        """Verify against a trusted KeyRing by key_id (never the embedded key)."""
        return ring.verify(canonical_bytes(payload), signature_b64, key_id, alg)

    @staticmethod
    def verify_offline(payload: dict[str, Any], signature_b64: str, public_key_b64: str) -> bool:
        import binascii

        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
            pub.verify(base64.b64decode(signature_b64, validate=True), canonical_bytes(payload))
            return True
        except (InvalidSignature, binascii.Error, ValueError):
            return False
