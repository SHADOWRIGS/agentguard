"""Ed25519 signing for Governor decisions.

Every ALLOW/DENY/ESCALATE decision is signed so the Execution Layer
can verify it came from a legitimate Governor instance.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


class Signer:
    """Ed25519 sign/verify for Governor decision integrity."""

    def __init__(self) -> None:
        priv, pub = self.generate_keypair()
        self._private_key = priv
        self._public_key = pub

    @property
    def public_key(self) -> bytes:
        return self._public_key

    @staticmethod
    def generate_keypair() -> tuple[bytes, bytes]:
        private_key = Ed25519PrivateKey.generate()
        priv_bytes = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pub_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return priv_bytes, pub_bytes

    @staticmethod
    def sign(private_key_bytes: bytes, data: bytes) -> str:
        private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
        sig = private_key.sign(data)
        return sig.hex()

    @staticmethod
    def verify(public_key_bytes: bytes, signature_hex: str, data: bytes) -> bool:
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        try:
            public_key.verify(bytes.fromhex(signature_hex), data)
            return True
        except Exception:
            return False

    _SIGN_EXCLUDE = {"signature", "vault_ref"}

    def sign_decision(self, decision: object) -> str:
        from agentguard.models import canonical_json

        data = self._dump(decision)
        return self.sign(self._private_key, canonical_json(data))

    def verify_decision(self, decision: object) -> bool:
        from agentguard.models import canonical_json

        sig = getattr(decision, "signature", "")
        if not sig:
            return False
        data = self._dump(decision)
        return self.verify(self._public_key, sig, canonical_json(data))

    def _dump(self, decision: object) -> dict:
        if hasattr(decision, "model_dump"):
            return decision.model_dump(exclude=self._SIGN_EXCLUDE)
        return {}
