"""SIEM export: Splunk HEC / Sentinel / Elastic formats, https + SSRF + pinning,
PII stripped before sending, retry with backoff. Mocks only."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from marshall_x import net_safety
from marshall_x.vault import siem_export
from marshall_x.vault.siem_export import build_request, detect_format, send_siem_event


@pytest.fixture
def net(monkeypatch):
    state = {"calls": [], "codes": [], "dns": ["93.184.216.34"]}
    monkeypatch.setattr(net_safety, "resolve", lambda host, port=443: state["dns"])

    class Resp:
        def __init__(self, code):
            self.status_code = code

    async def fake_request(self, method, url, headers=None, extensions=None, **kw):
        state["calls"].append({"url": url, "headers": headers, "json": kw.get("json"),
                               "sni": (extensions or {}).get("sni_hostname"),
                               "follow": self.follow_redirects})
        code = state["codes"].pop(0) if state["codes"] else 200
        if code == "boom":
            raise httpx.ConnectError("down")
        return Resp(code)

    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)
    return state


def run(coro):
    return asyncio.run(coro)


async def _nosleep(_):
    return None


HEC = "https://acme.splunkcloud.com:8088/services/collector/event"


def test_splunk_format_and_pinning(net):
    out = run(send_siem_event(HEC, {"verdict": "DENY", "case_id": "c1"}, "TOKEN", sleep=_nosleep))
    assert out["ok"] and out["format"] == "splunk"
    c = net["calls"][0]
    assert c["url"] == "https://93.184.216.34:8088/services/collector/event"
    assert c["headers"]["Host"] == "acme.splunkcloud.com:8088" and c["sni"] == "acme.splunkcloud.com"
    assert c["headers"]["Authorization"] == "Splunk TOKEN"
    assert c["json"]["event"]["verdict"] == "DENY" and c["json"]["sourcetype"] == "marshall_x:decision"
    assert c["follow"] is False


def test_sentinel_and_elastic_formats():
    h, body = build_request("sentinel", {"v": 1}, "tok")
    assert h["Authorization"] == "Bearer tok" and isinstance(body, list) and "TimeGenerated" in body[0]
    h, body = build_request("elastic", {"v": 1}, "key")
    assert h["Authorization"] == "ApiKey key" and "@timestamp" in body
    assert detect_format("https://x.ingest.monitor.azure.com/dataCollectionRules/dcr-1/streams/s") == "sentinel"
    assert detect_format("https://x.es.io/marshall_x/_doc") == "elastic"


def test_pii_is_stripped_before_sending(net):
    ev = {"agent": "pay-bot", "note": "to DE89370400440532013000, mail a@b.co"}
    run(send_siem_event(HEC, ev, "T", sleep=_nosleep))
    sent = str(net["calls"][0]["json"])
    assert "DE89370400440532013000" not in sent and "a@b.co" not in sent
    assert ev["note"].startswith("to DE89")  # the caller's event is untouched


@pytest.mark.parametrize("url", [
    "http://acme.splunkcloud.com/services/collector",   # not https
    "https://10.0.0.5/services/collector",               # IP literal
    "https://splunk.internal.corp/services/collector",   # not allow-listed
    "https://acme.splunkcloud.com.evil.io/x",
    "https://u:p@acme.splunkcloud.com/x",
    "https://acme.splunkcloud.com:2222/x",
])
def test_bad_urls_refused_without_network(net, url):
    out = run(send_siem_event(url, {"a": 1}, "T", sleep=_nosleep))
    assert not out["ok"] and out["error"].startswith("siem_url_refused") and net["calls"] == []


def test_private_resolution_refused(net):
    net["dns"] = ["fd12::1"]
    out = run(send_siem_event(HEC, {"a": 1}, "T", sleep=_nosleep))
    assert out["error"].startswith("siem_url_refused") and net["calls"] == []


def test_custom_host_only_when_listed(net, monkeypatch):
    url = "https://splunk.bank.eu/services/collector/event"
    assert not run(send_siem_event(url, {}, "T", sleep=_nosleep))["ok"]
    monkeypatch.setenv("MARSHALL_X_SIEM_ALLOWED_HOSTS", "splunk.bank.eu")
    assert run(send_siem_event(url, {}, "T", sleep=_nosleep))["ok"]


def test_retry_with_backoff_on_5xx_and_transport(net):
    net["codes"] = [503, "boom", 429, 200]
    slept = []

    async def sleep(s):
        slept.append(s)

    out = run(send_siem_event(HEC, {}, "T", retries=3, backoff=0.5, sleep=sleep))
    assert out["ok"] and out["attempts"] == 4
    assert slept == [0.5, 1.0, 2.0]


def test_no_retry_on_4xx(net):
    net["codes"] = [401, 200]
    out = run(send_siem_event(HEC, {}, "T", sleep=_nosleep))
    assert not out["ok"] and out["http_status"] == 401 and out["attempts"] == 1


def test_redirect_is_a_failure(net):
    net["codes"] = [302]
    out = run(send_siem_event(HEC, {}, "T", sleep=_nosleep))
    assert out["error"] == "redirect_refused" and len(net["calls"]) == 1


def test_gives_up_after_retries(net):
    net["codes"] = [500] * 10
    out = run(send_siem_event(HEC, {}, "T", retries=2, sleep=_nosleep))
    assert not out["ok"] and out["attempts"] == 3


def test_legacy_entry_point(net):
    out = run(siem_export.export_to_siem(HEC, {"a": 1}, api_token="T"))
    assert out["ok"] and out["status_code"] == 200
