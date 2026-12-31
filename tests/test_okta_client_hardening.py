"""Audit 2026-12-28 SEC-06: the Okta client never sends its SSWS admin token to
anything but an https Okta tenant, never follows a redirect, and stops calling
a tenant that keeps failing.

Before the fix OktaClient took MARSHALL_X_OKTA_URL as is: http://127.0.0.1 or an
internal host got the token, and a 302 from the tenant was not treated as a
failure.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from marshall_x.executor.adapters import okta
from marshall_x.executor.adapters.okta import (
    OktaClient,
    OktaConfigError,
    _Breaker,
    validate_okta_base_url,
)


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(okta, "_resolve", lambda host: ["93.184.216.34"])
    okta._BREAKERS.clear()
    yield
    okta._BREAKERS.clear()


@pytest.fixture
def sent(monkeypatch):
    calls: list[dict] = []

    class Resp:
        def __init__(self, code):
            self.status_code = code

    codes: list[int] = []

    async def fake_request(self, method, url, headers=None, **kw):
        calls.append({"method": method, "url": url, "headers": headers or {},
                      "follow": self.follow_redirects,
                      "sni": (kw.get("extensions") or {}).get("sni_hostname")})
        return Resp(codes.pop(0) if codes else 204)

    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)
    calls_codes = (calls, codes)
    return calls_codes


@pytest.mark.parametrize("url", [
    "http://dev-1.okta.com",            # not https
    "http://127.0.0.1",
    "https://127.0.0.1",                # IP literal
    "https://[::1]",
    "https://10.0.0.5",
    "https://evil.example.com",         # not an Okta domain
    "https://dev-1.okta.com.evil.io",   # suffix trick
    "https://user:pw@dev-1.okta.com",   # credentials
    "https://dev-1.okta.com:8443",      # port
    "https://dev-1.okta.com/api",       # path
    "https://dev-1.okta.com?x=1",
])
def test_bad_urls_are_refused_and_no_token_is_sent(url, sent):
    calls, _ = sent
    with pytest.raises(OktaConfigError):
        validate_okta_base_url(url)
    out = asyncio.run(OktaClient(base_url=url, token="SECRET").suspend_user("u1"))
    assert out["status"] == "error" and out["error"].startswith("okta_url_refused")
    assert calls == []  # the SSWS header never left the process


def test_okta_host_resolving_to_a_private_address_is_refused(monkeypatch, sent):
    calls, _ = sent
    monkeypatch.setattr(okta, "_resolve", lambda host: ["10.1.2.3"])
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").revoke_sessions("u1"))
    assert out["error"].startswith("okta_url_refused") and calls == []


def test_custom_domain_only_when_listed(monkeypatch):
    with pytest.raises(OktaConfigError):
        validate_okta_base_url("https://login.bank.eu")
    monkeypatch.setenv("MARSHALL_X_OKTA_ALLOWED_HOSTS", "login.bank.eu")
    assert validate_okta_base_url("https://login.bank.eu/") == "https://login.bank.eu"


def test_redirect_is_not_followed_and_is_a_failure(sent):
    calls, codes = sent
    codes.append(302)
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").suspend_user("u1"))
    assert out["status"] == "error" and out["error"] == "redirect_refused"
    assert len(calls) == 1 and calls[0]["follow"] is False


def test_good_call_goes_out_with_the_token(sent):
    calls, _ = sent
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").suspend_user("00u1"))
    assert out["status"] == "blocked"
    # pinned to the validated address; the name rides in Host and SNI
    assert calls[0]["url"] == "https://93.184.216.34/api/v1/users/00u1/lifecycle/suspend"
    assert calls[0]["headers"]["Host"] == "dev-1.okta.com"
    assert calls[0]["sni"] == "dev-1.okta.com"
    assert calls[0]["headers"]["Authorization"] == "SSWS SECRET"


def test_breaker_opens_after_repeated_failures_and_stops_calling(sent):
    calls, codes = sent
    codes.extend([503] * 5)
    c = OktaClient(base_url="https://dev-1.okta.com", token="SECRET")
    for _ in range(5):
        assert asyncio.run(c.suspend_user("u1"))["error"] == "http_error"
    out = asyncio.run(c.suspend_user("u1"))
    assert out["error"] == "circuit_open"
    assert len(calls) == 5  # the sixth call never reached the network


def test_breaker_half_opens_after_cooldown():
    t = [0.0]
    b = _Breaker(threshold=2, cooldown=10, clock=lambda: t[0])
    b.record(False)
    b.record(False)
    assert not b.allow()
    t[0] = 11
    assert b.allow()
    b.record(False)
    assert not b.allow()  # one more failure in half-open re-opens it


# --- 2026-12-29: DNS rebinding, IPv6 ranges, bad user id, open breaker ---

def test_dns_rebinding_cannot_redirect_the_token(monkeypatch, sent):
    """The resolver answers "public" once and "internal" afterwards. The client
    resolves exactly once per request and connects to that address, so the
    second (rebinding) answer is never used."""
    calls, _ = sent
    answers = iter([["93.184.216.34"], ["10.0.0.5"], ["10.0.0.5"]])
    seen = []

    def rebinding(host):
        seen.append(host)
        return next(answers)

    monkeypatch.setattr(okta, "_resolve", rebinding)
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").suspend_user("00u1"))
    assert out["status"] == "blocked"
    assert len(seen) == 1                       # one resolution per request
    assert "10.0.0.5" not in calls[0]["url"]    # connected to the checked address
    # the next request resolves again and this time is refused
    out2 = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").suspend_user("00u1"))
    assert out2["error"].startswith("okta_url_refused") and len(calls) == 1


@pytest.mark.parametrize("addr", [
    "fd00::1", "fc00::5", "fec0::1", "::", "::1", "fe80::1", "ff02::1",
    "::ffff:10.0.0.1", "2002:0a00:0001::1", "100.64.0.1", "0.0.0.0", "240.0.0.1",
    "169.254.169.254",
])
def test_non_public_addresses_are_refused(monkeypatch, sent, addr):
    calls, _ = sent
    monkeypatch.setattr(okta, "_resolve", lambda host: [addr])
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").revoke_sessions("00u1"))
    assert out["error"].startswith("okta_url_refused") and calls == []


def test_mixed_answer_with_one_private_address_is_refused(monkeypatch, sent):
    calls, _ = sent
    monkeypatch.setattr(okta, "_resolve", lambda host: ["93.184.216.34", "192.168.1.10"])
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").revoke_sessions("00u1"))
    assert out["error"].startswith("okta_url_refused") and calls == []


def test_bad_user_id_never_leaves_the_process(sent):
    calls, _ = sent
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").revoke_sessions("../admin"))
    assert out["status"] == "error" and out["error"].startswith("invalid_user_id")
    assert calls == []


def test_open_breaker_fails_closed_without_network(sent):
    calls, codes = sent
    codes.extend([500] * 5)
    c = OktaClient(base_url="https://dev-1.okta.com", token="SECRET")
    for _ in range(5):
        asyncio.run(c.revoke_sessions("00u1"))
    n = len(calls)
    for _ in range(3):
        assert asyncio.run(c.revoke_sessions("00u1"))["error"] == "circuit_open"
    assert len(calls) == n


def test_transport_error_counts_as_failure(monkeypatch):
    async def boom(self, *a, **kw):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx.AsyncClient, "request", boom)
    out = asyncio.run(OktaClient(base_url="https://dev-1.okta.com", token="SECRET").suspend_user("00u1"))
    assert out["error"].startswith("transport_error")
