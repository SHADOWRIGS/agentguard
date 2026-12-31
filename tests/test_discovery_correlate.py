"""Correlator: one agent identity from code, network and endpoint findings."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from marshall_x.discovery.__main__ import main
from marshall_x.discovery.endpoint import scan_endpoint, script_of
from marshall_x.discovery.inventory import RegisteredAgent, build_inventory
from marshall_x.discovery.models import Category, RegistryStatus
from marshall_x.discovery.report import to_markdown
from marshall_x.discovery.signatures import default_signatures

BOT = "from crewai import Agent\n\nagent = Agent(role='claims triage')  # long enough to hash\n"
BOT_HASH = hashlib.sha256(BOT.encode()).hexdigest()


def _code(tmp_path: Path, name: str = "claims-bot", text: str = BOT) -> Path:
    root = tmp_path / "export"
    (root / name).mkdir(parents=True, exist_ok=True)
    (root / name / "main.py").write_text(text, encoding="utf-8")
    return root


def _conn(**over) -> dict:
    row = {"timestamp": "2026-12-03T10:00:00Z", "hostname": "app01", "local_ip": "10.0.0.5",
           "user": "svc-claims", "process": "/usr/bin/python3",
           "cmdline": "python3 -u /opt/claims-bot/main.py --api-key sk-secret",
           "script_sha256": BOT_HASH, "remote_host": "api.openai.com", "remote_port": 443}
    row.update(over)
    return {k: v for k, v in row.items() if v is not None}


def _endpoint(tmp_path: Path, *rows: dict, name: str = "edr.jsonl") -> Path:
    path = tmp_path / name
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _proxy(tmp_path: Path, identity: str, ts: str = "2026-12-03T10:05:00Z") -> Path:
    path = tmp_path / "proxy.jsonl"
    path.write_text(json.dumps({"timestamp": ts, "user": identity, "url": "https://api.openai.com/v1/x",
                                "user_agent": "OpenAI/Python 1"}) + "\n", encoding="utf-8")
    return path


def test_code_network_and_endpoint_become_one_agent(tmp_path):
    inv = build_inventory(proxy_logs=[_proxy(tmp_path, "svc-claims")], code_dirs=[_code(tmp_path)],
                          endpoint_logs=[_endpoint(tmp_path, _conn())])
    (agent,) = inv.agents
    assert agent.sources == ["code", "endpoint", "proxy_log"]
    assert agent.category == Category.LIKELY_AGENT
    assert "seen independently in 3 kinds of source" in agent.reasons
    joined = " | ".join(agent.linked_by)
    assert "same account" in joined and "same SHA-256" in joined
    assert not inv.candidate_links


def test_command_line_arguments_never_reach_the_inventory(tmp_path):
    inv = build_inventory(endpoint_logs=[_endpoint(tmp_path, _conn())])
    dumped = inv.model_dump_json()
    assert "sk-secret" not in dumped and "/opt/claims-bot/main.py on app01" in dumped


def test_ip_joins_only_when_the_host_held_it_at_that_time(tmp_path):
    rows = _conn(user=None, script_sha256=None)
    same = build_inventory(proxy_logs=[_proxy(tmp_path, "10.0.0.5")], endpoint_logs=[_endpoint(tmp_path, rows)])
    assert len(same.agents) == 1 and "IP" in same.agents[0].linked_by[0]

    later = build_inventory(proxy_logs=[_proxy(tmp_path, "10.0.0.5", ts="2026-12-20T10:00:00Z")],
                            endpoint_logs=[_endpoint(tmp_path, rows)])
    assert len(later.agents) == 2  # DHCP may have given the address to another machine
    assert "not seen at the same time" in later.candidate_links[0].reason


def test_shared_service_account_does_not_merge_two_programs(tmp_path):
    a = _conn(script_sha256=None)
    b = _conn(cmdline="python3 /opt/report-bot/run.py", script_sha256=None)
    inv = build_inventory(proxy_logs=[_proxy(tmp_path, "svc-claims")], endpoint_logs=[_endpoint(tmp_path, a, b)])
    assert len(inv.agents) == 3  # two programs and the proxy account, none joined by a guess
    assert inv.candidate_links
    assert all("shared by more than one program" in c.reason for c in inv.candidate_links)


def test_generic_accounts_are_not_links(tmp_path):
    a = _conn(user="root", script_sha256=None)
    inv = build_inventory(proxy_logs=[_proxy(tmp_path, "root")], endpoint_logs=[_endpoint(tmp_path, a)])
    assert len(inv.agents) == 2 and not any("account" in w for a in inv.agents for w in a.linked_by)


def test_same_file_name_is_a_candidate_not_a_join(tmp_path):
    other = "from crewai import Agent\n# a different build of the same bot, so a different hash\n"
    inv = build_inventory(code_dirs=[_code(tmp_path, text=other)], endpoint_logs=[_endpoint(tmp_path, _conn())])
    assert len(inv.agents) == 2
    (candidate,) = inv.candidate_links
    assert candidate.reason == "same path ending claims-bot/main.py"
    assert "Possibly the same agent" in to_markdown(inv)


def test_empty_or_tiny_files_are_never_proof(tmp_path):
    root = _code(tmp_path)
    (root / "claims-bot/__init__.py").write_text("", encoding="utf-8")
    (root / "web").mkdir()
    (root / "web/__init__.py").write_text("", encoding="utf-8")
    (root / "web/app.py").write_text("import openai\n", encoding="utf-8")
    inv = build_inventory(code_dirs=[root])
    empty = "sha256:" + hashlib.sha256(b"").hexdigest()
    assert all(empty not in f.links for f in inv.findings)


def test_vendored_file_in_two_projects_is_ambiguous(tmp_path):
    root = _code(tmp_path)
    _code(tmp_path, name="claims-bot-copy")
    inv = build_inventory(code_dirs=[root], endpoint_logs=[_endpoint(tmp_path, _conn(user=None))])
    assert len(inv.agents) == 3
    assert any("shared by more than one program" in c.reason for c in inv.candidate_links)


def test_registry_names_the_endpoint_program_through_its_account(tmp_path):
    registry = [RegisteredAgent(name="Claims assistant", owner="claims-team", identities=["svc-claims"])]
    inv = build_inventory(proxy_logs=[_proxy(tmp_path, "svc-claims")], code_dirs=[_code(tmp_path)],
                          endpoint_logs=[_endpoint(tmp_path, _conn())], registry=registry)
    (agent,) = inv.agents
    assert agent.name == "Claims assistant" and agent.registry_status == RegistryStatus.REGISTERED
    assert agent.owner == "claims-team"


@pytest.mark.parametrize("key", [None, b"k"])
def test_links_survive_pseudonymization(tmp_path, key):
    inv = build_inventory(proxy_logs=[_proxy(tmp_path, "svc-claims")],
                          endpoint_logs=[_endpoint(tmp_path, _conn(script_sha256=None))], pseudonym_key=key)
    assert len(inv.agents) == 1
    assert ("svc-claims" in inv.model_dump_json()) == (key is None)


def test_browser_chat_on_a_workstation_is_a_person(tmp_path):
    row = _conn(process="C:\\Program Files\\Google\\Chrome\\chrome.exe", cmdline="chrome.exe",
                remote_host="chatgpt.com", user="anna", script_sha256=None)
    inv = build_inventory(endpoint_logs=[_endpoint(tmp_path, row)])
    assert inv.agents == [] and inv.findings[0].category == Category.HUMAN_CHAT


def test_bad_records_and_ip_only_destinations_are_counted(tmp_path):
    path = tmp_path / "edr.jsonl"
    path.write_text("not json\n" + json.dumps(_conn(remote_host="104.18.0.1")) + "\n" + json.dumps(_conn()) + "\n",
                    encoding="utf-8")
    findings, cov = scan_endpoint(path, default_signatures())
    assert (cov.records, cov.skipped, cov.ai_records, len(findings)) == (3, 1, 1, 1)
    assert any("only an IP address" in w for w in cov.warnings)


def test_csv_export_works_too(tmp_path):
    path = tmp_path / "edr.csv"
    path.write_text("timestamp,hostname,user,process,cmdline,remote_host,remote_port\n"
                    "2026-12-03T10:00:00Z,app02,svc-x,node,node /srv/bot/index.js,api.anthropic.com,443\n",
                    encoding="utf-8")
    (finding,), _ = scan_endpoint(path, default_signatures())
    assert finding.identity == "/srv/bot/index.js on app02" and finding.providers == ["anthropic"]


@pytest.mark.parametrize(("process", "cmdline", "cwd", "expected"), [
    ("python3", "python3 -u main.py --key x", "/opt/bot", "/opt/bot/main.py"),
    ("python", "python -m mypkg", "", ""),
    ("uv", "uv run agent.py", "/srv", "/srv/agent.py"),
    ("bash", "bash run.py", "", ""),
])
def test_script_path_is_taken_from_the_command_line(process, cmdline, cwd, expected):
    assert script_of(process, cmdline, cwd) == expected


def test_cli_accepts_endpoint_log(tmp_path, capsys):
    assert main(["--endpoint-log", str(_endpoint(tmp_path, _conn())), "--code", str(_code(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert "Why findings were joined" in out and "sk-secret" not in out
