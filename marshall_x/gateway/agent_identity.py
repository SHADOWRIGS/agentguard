"""Agent identity — authenticate the *agent* behind a case, before the policy.

The gateway's API-key auth answers "is this a known caller?". Agent identity
answers two more questions, and answers them *before* the Governor ever sees the
case:

  1. **Which agent is this, really?** The caller presents ``X-Agent-Id`` and
     ``X-Agent-Signature`` — an HMAC-SHA256 of the *raw request body* keyed with
     that agent's shared secret. Because the signature binds the body, a value
     that was tampered with in flight (or an agent whose prompt was injected to
     swap the target) cannot change ``intent``/``input`` without invalidating the
     signature. An unknown agent, a missing signature or a bad signature is a
     401 — the request never reaches evidence collection, debate or policy.

  2. **Is this agent allowed to ask for this intent?** Each agent may be pinned
     to a set of intents (least privilege). A payments bot asking to
     ``revoke_token`` is a 403, regardless of what any policy would say.

When ``MARSHALL_X_AGENT_KEYS`` is empty the whole mechanism is disabled (dev /
back-compat): no agent headers are required and any intent is allowed. Enabling
it is strictly additive to the existing API-key / tenant checks.
"""

from __future__ import annotations

import hashlib
import hmac
import logging

from fastapi import HTTPException, status

from marshall_x.config import Settings

logger = logging.getLogger(__name__)

AGENT_ID_HEADER = "X-Agent-Id"
AGENT_SIG_HEADER = "X-Agent-Signature"


def agent_identity_enabled(settings: Settings) -> bool:
    """True when at least one agent secret is configured."""
    return bool(settings.agent_keys)


def expected_signature(secret: str, body: bytes) -> str:
    """HMAC-SHA256 of the raw body with the agent's shared secret (hex)."""
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_agent(
    settings: Settings,
    agent_id: str | None,
    signature: str | None,
    body: bytes,
) -> str | None:
    """Authenticate the agent and return its id (or None when disabled).

    Fail-closed: when agent identity is enabled, a missing id, an unknown id, a
    missing signature or a signature that does not match the body is a 401.
    """
    if not agent_identity_enabled(settings):
        return None
    if not agent_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"{AGENT_ID_HEADER} header is required",
        )
    secret = settings.agent_keys.get(agent_id)
    if not secret:
        # Same response whether the id is unknown or the signature is wrong, so a
        # caller cannot probe which agent ids exist.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unknown agent or invalid agent signature",
        )
    if not signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"{AGENT_SIG_HEADER} header is required",
        )
    expected = expected_signature(secret, body)
    if not hmac.compare_digest(signature, expected):
        logger.warning("agent %s: body signature mismatch — rejecting case", agent_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unknown agent or invalid agent signature",
        )
    return agent_id


def assert_intent_allowed(settings: Settings, agent_id: str | None, intent: str) -> None:
    """Least privilege: a known agent may only request the intents it is pinned
    to. ``*`` or no intent list means any intent. No-op when disabled."""
    if agent_id is None or not agent_identity_enabled(settings):
        return
    allowed = settings.agent_intents.get(agent_id)
    if not allowed or "*" in allowed:
        return
    if intent not in allowed:
        logger.warning(
            "agent %s not permitted intent %r (allowed: %s)", agent_id, intent, allowed
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"agent '{agent_id}' is not permitted to request intent '{intent}'",
        )
