"""Agent discovery: detection, honest coverage, hostile input, and no effect on the vault chain."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from marshall_x.discovery.__main__ import main
from marshall_x.discovery.inventory import build_inventory, load_registry
from marshall_x.discovery.models import Category, RegistryStatus
from marshall_x.discovery.report import record_in_vault, summary, to_markdown
from marshall_x.discovery.signatures import default_signatures
from marshall_x.vault.store import VaultStore

FIX = Path(__file__).parent / "fixtures" / "discovery"
CHROME = "Mozilla/5.0 (Macintosh) Chrome/140"


def _jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _row(user: str, url: str, ua: str = "", ts: str = "2026-12-01T10:00:00Z") -> dict:
    return {"timestamp": ts, "user": user, "url": url, "user_agent": ua}


@pytest.mark.parametrize(("host", "port", "path", "expected"), [
    ("api.openai.com", 443, "", ("openai", "api")),
    ("bank.openai.azure.com", 443, "", ("azure_openai", "api")),
    ("bedrock-runtime.eu-central-1.amazonaws.com", 443, "", ("aws_bedrock", "api")),
    ("bedrock-agent-runtime.eu-west-1.amazonaws.com", 443, "", ("aws_bedrock_agents", "agent_runtime")),
    ("europe-west1-aiplatform.googleapis.com", 443, "", ("google", "api")),
    ("llm.bank.local", 8000, "/v1/chat/completions", ("self_hosted", "api")),
    ("10.0.0.5", 11434, "", ("self_hosted", "api")),
    ("claude.ai", 443, "", ("claude", "chat_ui")),
])
def test_known_destinations(host, port, path, expected):
    t = default_signatures().target(host, port, path)
    assert (t.provider, t.kind) == expected


@pytest.mark.parametrize("host", ["api.openai.com.evil.test", "notclaude.ai", "openai.azure.com.test", "bank.eu"])
def test_lookalike_hosts_do_not_match(host):
    assert default_signatures().target(host, 443, "/") is None


def test_service_and_person_are_told_apart(tmp_path):
    rows = [_row("svc-claims", "https://api.openai.com/v1/responses", "OpenAI/Python 1.50", f"2026-12-01T{h:02}:00:00Z")
            for h in range(24)]
    rows += [_row("anna", "https://chatgpt.com/", CHROME), _row("bob", "https://bank.eu/", CHROME)]
    inv = build_inventory([_jsonl(tmp_path / "p.jsonl", rows)])
    got = {f.identity: f for f in inv.findings}
    assert set(got) == {"svc-claims", "anna"}
    assert got["svc-claims"].category == Category.LIKELY_AGENT
    assert "calls arrive at regular intervals" in got["svc-claims"].reasons
    assert got["anna"].category == Category.HUMAN_CHAT
    md = to_markdown(inv)
    assert "People using chat sites: 1" in md and "anna" not in md


def test_one_sdk_call_is_only_a_possible_agent(tmp_path):
    inv = build_inventory([_jsonl(tmp_path / "p.jsonl", [_row("dev", "https://api.openai.com/v1/x", "OpenAI/Python 1")])])
    assert inv.findings[0].category == Category.POSSIBLE_AGENT


def test_browser_and_script_under_one_account_stay_separate(tmp_path):
    rows = [_row("anna", "https://claude.ai/", CHROME), _row("anna", "https://api.anthropic.com/v1/messages", "Anthropic/Python 1")]
    inv = build_inventory([_jsonl(tmp_path / "p.jsonl", rows)])
    assert {(f.client_class, f.category) for f in inv.findings} == {
        ("browser", Category.HUMAN_CHAT), ("sdk", Category.POSSIBLE_AGENT)}


def test_squid_and_csv(tmp_path):
    squid = tmp_path / "access.log"
    squid.write_text(
        "1796119200.123 90 10.1.1.7 TCP_TUNNEL/200 3900 CONNECT api.anthropic.com:443 - HIER_DIRECT/1.2.3.4 -\n"
        "1796119201.123 90 10.1.1.8 TCP_TUNNEL/200 3900 CONNECT bank.eu:443 - HIER_DIRECT/1.2.3.4 -\n")
    table = tmp_path / "p.csv"
    table.write_text("Time,Src_IP,Host,User_Agent\n2026-12-01 10:00:00,10.1.1.9,api.mistral.ai,python-httpx/0.28\n")
    inv = build_inventory([squid, table])
    assert {f.identity: f.client_class for f in inv.findings} == {"10.1.1.7": "unknown", "10.1.1.9": "automation"}
    assert any("no User-Agent" in w for w in inv.coverage[0].warnings)


def test_unreadable_input_is_reported_not_hidden(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"broken\n[1]\n{"user":"a","url":"http://[::1"}\n' + "[" * 60000 + "\n" + "x" * 200_000 + "\n")
    inv = build_inventory([bad])
    assert not inv.findings
    assert inv.coverage[0].records == inv.coverage[0].skipped == 5
    assert "no record could be read" in to_markdown(inv)


def test_query_strings_never_reach_the_report(tmp_path):
    log = _jsonl(tmp_path / "p.jsonl", [_row("svc", "https://generativelanguage.googleapis.com/v1?key=SECRET123")])
    inv = build_inventory([log])
    assert inv.findings
    assert "SECRET123" not in inv.model_dump_json() + to_markdown(inv)


def test_hostile_identity_cannot_inject_markup(tmp_path):
    evil = "x|<script>a</script>\n# Approved [ok](http://evil.test)"
    md = to_markdown(build_inventory([_jsonl(tmp_path / "p.jsonl", [_row(evil, "https://api.openai.com/v1/x")])]))
    assert "<script>" not in md and "\n# Approved" not in md and "[ok](" not in md


def test_code_scan_and_registry():
    inv = build_inventory(code_dirs=[FIX / "code"], registry=load_registry(FIX / "registry.yaml"))
    assert [f.identity for f in inv.findings] == ["code/claims-bot"]
    assert inv.findings[0].registry_status == RegistryStatus.REGISTERED
    assert inv.findings[0].owner == "claims-team"
    assert inv.registered_not_seen == ["Retired bot"]


def test_code_scan_of_current_folder_has_a_real_name(monkeypatch):
    monkeypatch.chdir(FIX / "code")
    inv = build_inventory(code_dirs=[Path()])
    assert [f.identity for f in inv.findings] == ["code/claims-bot"]
    assert inv.coverage[0].name == "code"


def test_code_scan_reads_common_manifests_and_ignores_links(tmp_path):
    def put(rel: str, text: str) -> None:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    put("a/pyproject.toml", '[project]\ndependencies=["Pydantic_AI[x]>=1"]\n')
    put("b/pyproject.toml", '[tool.poetry.dependencies]\nlanggraph="*"\n')
    put("c/package.json", '{"dependencies":{"@langchain/langgraph":"1"}}')
    put("d/.mcp.json", "{}")
    put("e/requirements.txt", "langchain-notes-unrelated\n")
    put("f/package.json", "not json")
    put("node_modules/x/package.json", '{"dependencies":{"langchain":"1"}}')
    (tmp_path / "g").mkdir()
    (tmp_path / "g/requirements.txt").symlink_to(FIX / "code/claims-bot/requirements.txt")
    inv = build_inventory(code_dirs=[tmp_path])
    assert {Path(f.identity).name for f in inv.findings} == {"a", "b", "c", "d"}
    assert inv.coverage[0].skipped == 2


def _tree(root: Path, files: dict[str, str]) -> dict:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return {Path(f.identity).relative_to(root.name).as_posix(): f for f in build_inventory(code_dirs=[root]).findings}


def test_agent_code_without_a_manifest_is_found(tmp_path):
    got = _tree(tmp_path, {
        "scripts/run.py": "import os, crewai as c\n",
        "scripts/sub/more.py": "from llama_index.core import x\n",
        "tool/a.ts": 'import { Agent } from "@openai/agents";\n',
        "adk/a.py": "    from google.adk.agents import Agent\n",
        "plain/a.js": 'const c = require("openai/helpers");\n',
    })
    assert set(got) == {"scripts", "tool", "adk", "plain"}
    assert "crewai (scripts/run.py)" in got["scripts"].reasons[0] and "llama-index" in got["scripts"].reasons[0]
    assert got["tool"].category == got["adk"].category == Category.LIKELY_AGENT
    assert got["plain"].category == Category.POSSIBLE_AGENT


def test_imports_belong_to_the_project_that_owns_them(tmp_path):
    got = _tree(tmp_path, {
        "app/requirements.txt": "openai\nflask\n",
        "app/src/deep/a.py": "import openai\nimport langgraph\n",
        "web/package.json": "{}",
        "web/src/a.py": "import flask\n",
    })
    assert set(got) == {"app"}
    assert got["app"].reasons == [
        "declares model SDK: openai", "imports undeclared agent framework: langgraph (app/src/deep/a.py)"]
    assert got["app"].confidence == 0.8


def test_mentions_are_not_imports(tmp_path):
    assert not _tree(tmp_path, {
        "a.py": "# import crewai\nx = 'from langchain import y'\nimport crewai_notes, os\nfrom .openai import z\nfrom google import cloud\n",
        "b.js": '// import x from "langchain"\nconst s = "openai";\nimport y from "./openai";\n',
    })


def test_registry_rejects_ambiguous_identity(tmp_path):
    reg = tmp_path / "r.yaml"
    reg.write_text("agents:\n  - {name: A, identities: [x]}\n  - {name: B, identities: [x]}\n")
    with pytest.raises(ValueError, match="two agents"):
        build_inventory(code_dirs=[FIX / "code"], registry=load_registry(reg))


@pytest.mark.parametrize("text", ["agents: [", "- a", "agents: {x: 1}", ""])
def test_malformed_registry_is_an_error(tmp_path, text):
    reg = tmp_path / "r.yaml"
    reg.write_text(text)
    assert main(["--code", str(FIX / "code"), "--registry", str(reg)]) == 2


def test_pseudonyms_are_stable_per_key_and_keep_registry_match(tmp_path):
    log = _jsonl(tmp_path / "p.jsonl", [_row("svc-claims", "https://api.openai.com/v1/x")])
    reg = load_registry(FIX / "registry.yaml")
    a, b, c = (build_inventory([log], registry=reg, pseudonym_key=k) for k in (b"k1", b"k1", b"k2"))
    assert "svc-claims" not in a.model_dump_json()
    assert a.findings[0].registered_name == "Claims assistant"
    assert a.findings[0].identity == b.findings[0].identity != c.findings[0].identity


def test_vault_gets_counts_only_and_chain_holds(tmp_path):
    log = _jsonl(tmp_path / "p.jsonl", [_row("svc-secret-name", "https://api.openai.com/v1/x")])
    inv = build_inventory([log])
    vault = VaultStore()
    entry = record_in_vault(vault, inv)
    assert vault.verify_chain()
    assert "svc-secret-name" not in json.dumps(entry.payload)
    assert entry.payload["facts"][0]["value"]["possible_agent"] == summary(inv)["possible_agent"] == 1


def test_cli(tmp_path, capsys):
    out = tmp_path / "inv.json"
    assert main(["--code", str(FIX / "code"), "--json", str(out)]) == 0
    assert "claims-bot" in capsys.readouterr().out
    assert json.loads(out.read_text())["findings"]
    assert main(["--proxy-log", str(tmp_path / "missing.log")]) == 2
