"""Audit row 33: a forged/malformed user_id must not reshape the Okta URL
(path traversal, extra segments, query injection), and the token-revoke blast
radius must be declared honestly (it ends all of a user's sessions)."""

from __future__ import annotations

import pytest

from marshalix.executor.adapters.iam_revoke import IAMRevokeTokenAdapter
from marshalix.executor.adapters.okta import (
    okta_sessions_url,
    okta_suspend_url,
)

BASE = "https://acme.okta.com"


def test_plain_user_id():
    assert okta_sessions_url(BASE, "00u123") == f"{BASE}/api/v1/users/00u123/sessions"


def test_path_traversal_is_escaped():
    url = okta_sessions_url(BASE, "../../admin")
    # the slashes must be percent-encoded, keeping it a single path segment
    assert "/users/..%2F..%2Fadmin/sessions" in url
    assert "/admin/sessions" not in url


def test_query_injection_is_escaped():
    url = okta_suspend_url(BASE, "00u?filter=all")
    assert "?" not in url.split("/lifecycle/")[0].split("/users/")[1]
    assert "%3F" in url


@pytest.mark.parametrize("bad", ["", "   ", None, 123])
def test_empty_or_non_string_rejected(bad):
    with pytest.raises(ValueError):
        okta_sessions_url(BASE, bad)  # type: ignore[arg-type]


def test_blast_radius_declared_honestly():
    # The tool is "revoke_token" but the Okta backend ends all user sessions.
    assert "sessions" in IAMRevokeTokenAdapter.max_blast_radius
