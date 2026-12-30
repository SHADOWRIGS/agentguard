"""WebAuthn / FIDO2 reviewer signatures (security key, Touch ID, Windows Hello).

The approval statement (``reviewer_keys.approval_statement``) becomes the
WebAuthn *challenge*: ``base64url(SHA-256(canonical statement))``. The browser
asks the authenticator to sign it (``navigator.credentials.get``); the private
key never leaves the device and needs a touch / biometric, so nobody on the
server — operator included — can produce a reviewer's approval.

Registered key format in ``MARSHALL_X_REVIEWER_PUBLIC_KEYS``::

    reviewer-id=webauthn:<base64url SPKI DER from AuthenticatorAttestationResponse.getPublicKey()>

``client_signature`` for such a reviewer is the JSON of the assertion::

    {"authenticatorData": b64url, "clientDataJSON": b64url, "signature": b64url}

Checks (WebAuthn L2 §7.2): type is ``webauthn.get``; challenge equals the
statement's; origin is one of ``MARSHALL_X_WEBAUTHN_ORIGINS``; rpIdHash equals
SHA-256(``MARSHALL_X_WEBAUTHN_RP_ID``); user-present flag set (and user-verified
when ``MARSHALL_X_WEBAUTHN_REQUIRE_UV`` is true, the default); the signature over
``authenticatorData || SHA-256(clientDataJSON)`` verifies with the registered
key (ES256 / P-256 or EdDSA / Ed25519); the signature counter, when the
authenticator keeps one, only goes up.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from marshall_x.models import canonical_json

PREFIX = "webauthn:"
_COUNTERS: dict[str, int] = {}
_LOCK = threading.Lock()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def challenge_for(statement: dict) -> str:
    return b64url(hashlib.sha256(canonical_json(statement)).digest())


def is_webauthn_key(registered: str) -> bool:
    return isinstance(registered, str) and registered.startswith(PREFIX)


def load_key(registered: str):
    der = b64url_decode(registered[len(PREFIX):])
    key = serialization.load_der_public_key(der)
    if not isinstance(key, (ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey)):
        raise ValueError("only ES256 (P-256) and EdDSA (Ed25519) authenticator keys are accepted")
    if isinstance(key, ec.EllipticCurvePublicKey) and not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("ES256 keys must be on P-256")
    return key


def _settings() -> tuple[str, set[str], bool]:
    rp = os.environ.get("MARSHALL_X_WEBAUTHN_RP_ID", "")
    origins = {o.strip() for o in os.environ.get("MARSHALL_X_WEBAUTHN_ORIGINS", "").split(",") if o.strip()}
    uv = os.environ.get("MARSHALL_X_WEBAUTHN_REQUIRE_UV", "true").lower() not in ("0", "false", "no")
    return rp, origins, uv


def verify_assertion(statement: dict, assertion_json: str, registered: str, *, reviewer: str = "",
                     rp_id: str | None = None, origins: set[str] | None = None,
                     require_uv: bool | None = None) -> tuple[bool, str]:
    """(ok, reason). Never raises on bad input."""
    env_rp, env_origins, env_uv = _settings()
    rp_id = rp_id if rp_id is not None else env_rp
    origins = origins if origins is not None else env_origins
    require_uv = env_uv if require_uv is None else require_uv
    if not rp_id or not origins:
        return False, "WebAuthn is not configured (MARSHALL_X_WEBAUTHN_RP_ID / _ORIGINS)"
    try:
        a = json.loads(assertion_json)
        auth = b64url_decode(a["authenticatorData"])
        cdj = b64url_decode(a["clientDataJSON"])
        sig = b64url_decode(a["signature"])
        client = json.loads(cdj)
        key = load_key(registered)
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return False, f"malformed assertion: {type(exc).__name__}"
    if client.get("type") != "webauthn.get":
        return False, "clientData.type is not webauthn.get"
    if client.get("challenge") != challenge_for(statement):
        return False, "challenge does not match this approval statement"
    if client.get("origin") not in origins:
        return False, "origin is not allowed"
    if client.get("crossOrigin") is True:
        return False, "cross-origin assertion refused"
    if len(auth) < 37 or auth[:32] != hashlib.sha256(rp_id.encode()).digest():
        return False, "rpIdHash does not match"
    flags = auth[32]
    if not flags & 0x01:
        return False, "user presence flag not set"
    if require_uv and not flags & 0x04:
        return False, "user verification required"
    signed = auth + hashlib.sha256(cdj).digest()
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, signed)
        else:
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "signature does not verify"
    counter = int.from_bytes(auth[33:37], "big")
    with _LOCK:
        last = _COUNTERS.get(registered, 0)
        if counter and counter <= last:
            return False, "signature counter went backwards (cloned authenticator?)"
        if counter:
            _COUNTERS[registered] = counter
    return True, ""


def verify_assertion_offline(statement: dict, assertion_json: str, registered: str) -> tuple[bool, str]:
    """Re-check a stored WebAuthn approval with no server state (offline audit).

    Checks the signature with the reviewer's registered key, the challenge
    binding to the approval statement, clientData.type, the user-presence
    flag, and that rpIdHash belongs to the origin's own domain. The counter
    and the server's origin allow-list cannot be re-checked offline; the
    online check already enforced them when the approval was made."""
    from urllib.parse import urlsplit

    try:
        a = json.loads(assertion_json)
        auth = b64url_decode(a["authenticatorData"])
        cdj = b64url_decode(a["clientDataJSON"])
        sig = b64url_decode(a["signature"])
        client = json.loads(cdj)
        key = load_key(registered)
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return False, f"malformed assertion: {type(exc).__name__}"
    if client.get("type") != "webauthn.get":
        return False, "clientData.type is not webauthn.get"
    if client.get("challenge") != challenge_for(statement):
        return False, "challenge does not match this approval statement"
    host = (urlsplit(str(client.get("origin", ""))).hostname or "").lower()
    labels = host.split(".")
    candidates = {".".join(labels[i:]) for i in range(len(labels) - 1)} | ({host} if host else set())
    if len(auth) < 37 or not any(auth[:32] == hashlib.sha256(c.encode()).digest() for c in candidates):
        return False, "rpIdHash does not belong to the origin's domain"
    if not auth[32] & 0x01:
        return False, "user presence flag not set"
    signed = auth + hashlib.sha256(cdj).digest()
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, signed)
        else:
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "signature does not verify"
    return True, ""
