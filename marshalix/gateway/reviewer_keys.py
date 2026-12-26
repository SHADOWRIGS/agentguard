"""Per-reviewer Ed25519 signing keys for human-approval & kill-switch records.

Why
---
By default a single symmetric secret (``MARSHALIX_SIGNING_KEY``) HMAC-signs
*every* reviewer approval and kill-switch record (see
``approvals._reviewer_signature``). Two weaknesses follow:

* **Forgeable by one secret.** Anyone who holds that shared key can mint *any*
  reviewer's approval; there is no per-person attribution.
* **Not publicly auditable.** An external auditor needs the shared secret to
  check a record — the same secret that can forge it.

This module lets each reviewer have their own Ed25519 keypair. An approval is
then signed with that reviewer's *private* key, and the record carries the
reviewer's *public* key and the algorithm, so an auditor can check "this
approval was signed by the key registered to reviewer X" using only public
material, and no single shared secret can forge every reviewer.

HONEST LIMITATION — interim, NOT full non-repudiation
-----------------------------------------------------
Here the **server** holds the reviewers' private keys (loaded from config), so
a compromised server could still mint approvals in a reviewer's name. This is a
real hardening step (per-identity attribution, asymmetric + publicly verifiable,
no single forge-everything secret), but it is **not** cryptographic
non-repudiation against the server operator. True non-repudiation requires the
reviewer to hold their own private key and sign client-side, with the server
never seeing it — a protocol change left for future work.

Trust model for verification (important)
----------------------------------------
The public key embedded in a record proves nothing on its own — a forger would
simply embed their own. Verification therefore uses the public key from a
**trusted, out-of-band registry** (the key the operator registered for that
reviewer), never the one copied into the record. The embedded public key is a
convenience/audit breadcrumb only.

``MARSHALIX_REVIEWER_KEYS`` is NOT that trusted source — it holds the PRIVATE
seeds, and anyone who receives it can forge every reviewer's approval. Auditors
must be given PUBLIC keys only. Derive them without exposing any private seed:

    python -m marshalix.gateway.reviewer_keys   # prints reviewer_id=PUBLIC_HEX

Each line feeds the offline verifier as ``--reviewer-key <reviewer_id>=<hex>``.

Backward compatibility
-----------------------
If a reviewer is absent from the registry (or the registry is empty), signing
falls back to HMAC with the shared key exactly as before, and the record's algo
field is ``"hmac"``. Legacy records written before this change carry no algo
field and are verified as HMAC.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from marshalix.governor.sign import ALGO_ED25519, ALGO_HMAC
from marshalix.models import canonical_json

# Meta fields a signed record carries ALONGSIDE the body. They are added AFTER
# the signature is computed, so they are never part of the signed bytes.
# Two field-name conventions exist in the vault:
#   HUMAN_OVERRIDE records: reviewer_signature / reviewer_sig_algo / reviewer_public_key
#   KILL_SWITCH records:    signature          / sig_algo          / public_key
# The signed form is canonical_json(body) where body = record minus this trio.


@dataclass(frozen=True)
class ReviewerKeyRegistry:
    """Maps a reviewer identity label (e.g. ``key:ab12cd34``) to an Ed25519 key.

    The server holds the private keys; callers address reviewers by the same
    identity label the auth layer binds to a key (``auth._key_identity``)."""

    _keys: dict[str, Ed25519PrivateKey]

    @classmethod
    def from_mapping(cls, mapping: dict[str, str]) -> ReviewerKeyRegistry:
        """Build from {reviewer_id: 32-byte-hex-seed}. Malformed seeds raise."""
        keys: dict[str, Ed25519PrivateKey] = {}
        for reviewer_id, seed_hex in mapping.items():
            raw = bytes.fromhex(seed_hex)
            if len(raw) != 32:
                raise ValueError(
                    f"reviewer key for {reviewer_id!r} must be 32 bytes of hex"
                )
            keys[reviewer_id] = Ed25519PrivateKey.from_private_bytes(raw)
        return cls(_keys=keys)

    def has(self, reviewer_id: str) -> bool:
        return reviewer_id in self._keys

    def private_for(self, reviewer_id: str) -> Ed25519PrivateKey | None:
        return self._keys.get(reviewer_id)

    def public_hex_for(self, reviewer_id: str) -> str | None:
        key = self._keys.get(reviewer_id)
        if key is None:
            return None
        return _public_hex(key.public_key())


EMPTY_REGISTRY = ReviewerKeyRegistry(_keys={})


def _public_hex(pub: Ed25519PublicKey) -> str:
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def sign_record(
    body: dict,
    reviewer_id: str,
    registry: ReviewerKeyRegistry | None,
    hmac_key: bytes,
) -> tuple[str, str, str]:
    """Sign ``canonical_json(body)`` for ``reviewer_id``.

    ``body`` must NOT yet contain any signature/algo/public-key fields.
    Returns ``(signature_hex, algo, public_key_hex)``. Ed25519 when the reviewer
    is in the registry; otherwise HMAC fallback (algo ``"hmac"``, empty pubkey).
    """
    data = canonical_json(body)
    priv = registry.private_for(reviewer_id) if registry else None
    if priv is not None:
        return priv.sign(data).hex(), ALGO_ED25519, _public_hex(priv.public_key())
    return hmac.new(hmac_key, data, hashlib.sha256).hexdigest(), ALGO_HMAC, ""


def verify_record(
    body: dict,
    signature_hex: str,
    algo: str,
    reviewer_id: str,
    registry: ReviewerKeyRegistry | None,
    hmac_key: bytes,
) -> bool:
    """Verify a reviewer/kill-switch signature over ``canonical_json(body)``.

    ``body`` is the record with the signature/algo/public-key fields removed.
    Ed25519 is checked against the TRUSTED registry key for ``reviewer_id`` (never
    a public key embedded in the record). Empty/legacy algo means HMAC."""
    data = canonical_json(body)
    if algo == ALGO_ED25519:
        pub = registry.private_for(reviewer_id) if registry else None
        if pub is None:
            return False  # no trusted key on file → cannot verify → fail closed
        try:
            pub.public_key().verify(bytes.fromhex(signature_hex), data)
            return True
        except (InvalidSignature, ValueError):
            return False
    # "" (legacy) or "hmac": symmetric check with the shared key.
    expected = hmac.new(hmac_key, data, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex)


def public_registry(mapping: dict[str, str]) -> dict[str, str]:
    """From {reviewer_id: PRIVATE 32-byte-hex seed} return {reviewer_id: PUBLIC
    key hex}. Only public material — safe to hand to an external auditor.

    WHY THIS EXISTS: ``MARSHALIX_REVIEWER_KEYS`` contains PRIVATE seeds. It must
    NEVER be given to an auditor — whoever holds it can forge every reviewer's
    approval. Auditors need the PUBLIC half only; this derives it so the private
    seeds never leave the server."""
    reg = ReviewerKeyRegistry.from_mapping(mapping)
    return {rid: reg.public_hex_for(rid) for rid in mapping}


def _main(argv: list[str] | None = None) -> int:
    """Print ``reviewer_id=PUBLIC_HEX`` lines (one per reviewer) for the registry
    in ``MARSHALIX_REVIEWER_KEYS``. Output is safe to share: it contains public
    keys only. Each line is ready to pass to the offline verifier as
    ``--reviewer-key <reviewer_id>=<PUBLIC_HEX>``.

    Usage: ``python -m marshalix.gateway.reviewer_keys``"""
    import os

    from marshalix.config import _parse_reviewer_keys

    mapping = _parse_reviewer_keys(os.environ.get("MARSHALIX_REVIEWER_KEYS", ""))
    for reviewer_id, pub in public_registry(mapping).items():
        print(f"{reviewer_id}={pub}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
