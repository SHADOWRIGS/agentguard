"""Audit row 33: a forged/malformed user_id must not reshape the Okta URL
(path traversal, extra segments, query injection), and the token-revoke blast
radius must be declared honestly (it ends all of a user's sessions)."""

from __future__ import annotations

import pytest

from marshall_x.executor.adapters.iam_revoke import IAMRevokeTokenAdapter
from marshall_x.executor.adapters.okta import (
    okta_sessions_url,
    okta_suspend_url,
)

BASE = "https://acme.okta.com"


def test_plain_user_id():
    assert okta_sessions_url(BASE, "00u123") == f"{BASE}/api/v1/users/00u123/sessions"


@pytest.mark.parametrize("forged", ["../../admin", "00u?filter=all", "00u#x", "a/b", "u 1", "..", "a..b", "x\n"])
def test_forged_user_id_is_rejected_not_escaped(forged):
    # Before 2026-12-29 these were percent-encoded and sent; now a forged id
    # never reaches Okta in any shape.
    with pytest.raises(ValueError):
        okta_sessions_url(BASE, forged)
    with pytest.raises(ValueError):
        okta_suspend_url(BASE, forged)


def test_login_style_user_id_is_accepted():
    assert okta_suspend_url(BASE, "jane.doe+ops@bank.eu").endswith(
        "/users/jane.doe+ops@bank.eu/lifecycle/suspend")


@pytest.mark.parametrize("bad", ["", "   ", None, 123])
def test_empty_or_non_string_rejected(bad):
    with pytest.raises(ValueError):
        okta_sessions_url(BASE, bad)  # type: ignore[arg-type]


def test_blast_radius_declared_honestly():
    # The tool is "revoke_token" but the Okta backend ends all user sessions.
    assert "sessions" in IAMRevokeTokenAdapter.max_blast_radius
