"""Guards: tool allow-list and egress-domain allow-list (tighten-only)."""

from __future__ import annotations

import pytest

from marshall_x.guards.engine import apply_guards, find_hosts, host_allowed
from marshall_x.models import Decision, Verdict


def _d(tools=("okta.revoke_sessions",), verdict=Verdict.ALLOW):
    return Decision(case_id="c", policy_id="P", policy_version=1, verdict=verdict,
                    allowed_tools=list(tools))


def _run(d, data, **kw):
    return apply_guards(d, intent="i", input_data=data, tenant_id="t", actor="a", **kw)


def test_tool_off_allowlist_is_denied():
    d = _d(("okta.revoke_sessions", "shell.exec"))
    r = _run(d, {}, tool_allowlist=("okta.revoke_sessions",))
    assert d.verdict == Verdict.DENY and r.fired[0]["tools"] == ["shell.exec"]


def test_listed_tools_pass():
    d = _d()
    _run(d, {}, tool_allowlist=("okta.revoke_sessions",))
    assert d.verdict == Verdict.ALLOW


@pytest.mark.parametrize("data", [
    {"note": "send to https://evil.io/x"},
    {"webhook": "evil.io"},
    {"nested": [{"callback_url": "https://api.stripe.com.evil.io/cb"}]},
    {"u": "http://169.254.169.254/latest/meta-data"},
    {"u": "https://[::1]/x"},
])
def test_egress_to_unlisted_host_is_denied(data):
    d = _d()
    _run(d, data, egress_domains=("api.stripe.com", ".okta.com"))
    assert d.verdict == Verdict.DENY


def test_egress_to_listed_hosts_passes():
    d = _d()
    _run(d, {"a": "https://api.stripe.com/v1/refunds", "b": {"url": "https://acme.okta.com/api"},
             "domain": "dev-1.okta.com"}, egress_domains=("api.stripe.com", ".okta.com"))
    assert d.verdict == Verdict.ALLOW


def test_guard_never_loosens():
    d = _d(verdict=Verdict.DENY)
    _run(d, {}, tool_allowlist=("okta.revoke_sessions",), egress_domains=(".okta.com",))
    assert d.verdict == Verdict.DENY


def test_helpers():
    assert find_hosts({"x": "see HTTPS://A.Example.com./p"}) == ["a.example.com"]
    assert host_allowed("okta.com", (".okta.com",))
    assert not host_allowed("notokta.com", (".okta.com",))
    assert not host_allowed("10.0.0.1", ("10.0.0.1",))
