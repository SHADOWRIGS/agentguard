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


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str).encode()


@dataclass
class SignedRecord:
    payload: dict[str, Any]
    signature_b64: str
    public_key_b64: str


class Ed25519VaultSigner:
    """Подписывает записи Vault и позволяет аудитору проверять их офлайн."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> Ed25519VaultSigner:
        """Stable key from a 32-byte hex seed (MARSHALIX_ED25519_PRIVATE_KEY), so
        signatures stay verifiable across restarts."""
        return cls(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex)))

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._public_key.public_bytes_raw()).decode("ascii")

    def sign(self, payload: dict[str, Any]) -> SignedRecord:
        sig = self._private_key.sign(canonical_bytes(payload))
        return SignedRecord(
            payload=payload,
            signature_b64=base64.b64encode(sig).decode("ascii"),
            public_key_b64=self.public_key_b64,
        )

    @staticmethod
    def verify_offline(payload: dict[str, Any], signature_b64: str, public_key_b64: str) -> bool:
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
            pub.verify(base64.b64decode(signature_b64), canonical_bytes(payload))
            return True
        except (InvalidSignature, ValueError):
            return False
