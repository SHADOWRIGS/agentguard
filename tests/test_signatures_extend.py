"""signatures.yaml can be extended by a bank's own file without touching code."""

from __future__ import annotations

import json

import pytest
import yaml

from marshall_x.discovery.__main__ import main
from marshall_x.discovery.endpoint import scan_endpoint
from marshall_x.discovery.signatures import default_signatures, load_signatures


def _extra(tmp_path, data, name="bank.yaml"):
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data) if not isinstance(data, str) else data, encoding="utf-8")
    return path


def test_extra_file_adds_hosts_packages_and_programs(tmp_path):
    sigs = load_signatures(_extra(tmp_path, {
        "llm_api_hosts": {"inhouse": ["llm.bank.internal"], "openai": ["eu.api.openai.com"]},
        "packages": {"python": {"framework": ["bank-agent-kit"]}},
        "endpoint": {"interpreters": ["java"], "shared_accounts": ["svc-batch"]},
    }))
    assert sigs.target("llm.bank.internal", 443, "/").provider == "inhouse"
    assert sigs.target("eu.api.openai.com", 443, "/").provider == "openai"
    assert sigs.target("api.openai.com", 443, "/").provider == "openai"  # defaults stay
    assert sigs.package_kind("python", "bank_agent_kit") == "framework"
    assert sigs.is_interpreter("java") and sigs.is_interpreter("python3.12")
    assert "svc-batch" in sigs.shared_accounts and "root" in sigs.shared_accounts


def test_extra_files_never_shrink_the_defaults(tmp_path):
    sigs = load_signatures(_extra(tmp_path, {"endpoint": {"browsers": []}}))
    assert "chrome" in sigs.browsers


@pytest.mark.parametrize("data", [
    {"llm_api_hostz": {"x": ["y"]}},  # typo in a section name would silently find nothing
    {"endpoint": {"interpreters": "java"}},
    {"llm_api_host_patterns": {"bad": "("}},
    {"local_llm_ports": {"a": 1}},
    "- just a list\n",
    "not: [valid",
])
def test_malformed_extra_file_is_an_error(tmp_path, data):
    with pytest.raises(ValueError):
        load_signatures(_extra(tmp_path, data))


def test_defaults_are_untouched_by_an_extra_load(tmp_path):
    load_signatures(_extra(tmp_path, {"chat_ui_hosts": {"inhouse": ["chat.bank.internal"]}}))
    assert default_signatures().target("chat.bank.internal", 443, "/") is None


def test_endpoint_scan_uses_the_catalogue(tmp_path):
    log = tmp_path / "edr.jsonl"
    log.write_text(json.dumps({"timestamp": "2026-12-03T10:00:00Z", "hostname": "app01", "user": "svc-batch",
                               "process": "java", "cmdline": "java -jar /opt/agent/agent.py",
                               "remote_host": "llm.bank.internal", "remote_port": 443}) + "\n")
    extra = _extra(tmp_path, {"llm_api_hosts": {"inhouse": ["llm.bank.internal"]},
                              "endpoint": {"shared_accounts": ["svc-batch"]}})
    (finding,), _ = scan_endpoint(log, load_signatures(extra))
    assert finding.providers == ["inhouse"] and not any(k.startswith("account:") for k in finding.links)
    assert scan_endpoint(log, default_signatures())[0] == []


def test_cli_signatures_flag(tmp_path, capsys):
    proxy = tmp_path / "proxy.jsonl"
    proxy.write_text(json.dumps({"timestamp": "2026-12-03T10:00:00Z", "user": "svc-x",
                                 "url": "https://llm.bank.internal/v1/x", "user_agent": "OpenAI/Python 1"}) + "\n")
    extra = _extra(tmp_path, {"llm_api_hosts": {"inhouse": ["llm.bank.internal"]}})
    assert main(["--proxy-log", str(proxy), "--signatures", str(extra)]) == 0
    assert "inhouse" in capsys.readouterr().out
    assert main(["--proxy-log", str(proxy), "--signatures", str(_extra(tmp_path, {"oops": 1}, "bad.yaml"))]) == 2
