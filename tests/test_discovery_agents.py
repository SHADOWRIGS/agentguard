"""SaaS audit exports, joining findings into agents, and review priority."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from marshall_x.discovery import saas_audit
from marshall_x.discovery.__main__ import main
from marshall_x.discovery.inventory import RegisteredAgent, build_inventory
from marshall_x.discovery.models import Category, Inventory, Priority, RegistryStatus, Trait
from marshall_x.discovery.report import summary, to_markdown

ROLE = "arn:aws:iam::111122223333:role/claims-bot"


def _aws(event: str, who: dict, source: str = "bedrock.amazonaws.com", **extra) -> dict:
    return {"eventTime": "2026-12-01T10:00:00Z", "eventSource": source, "eventName": event, "userIdentity": who, **extra}


def _role(session: str, role: str = "claims-bot", issuer: str = ROLE) -> dict:
    return {"type": "AssumedRole", "arn": f"arn:aws:sts::111122223333:assumed-role/{role}/{session}",
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": issuer}} if issuer else {}}


def _okta(event: str, actor: dict, target: list[dict], **debug) -> dict:
    return {"eventType": event, "published": "2026-12-01T10:00:00.000Z", "actor": actor, "target": target,
            "outcome": {"result": "SUCCESS"}, "debugContext": {"debugData": debug}}


def _consent(app: str, scope: str, everyone: str = "False", **extra) -> dict:
    # Same shape as a real exported record, including the JSON-quoted values.
    permissions = f'"[] => [[Id: x, ClientId: y, ConsentType: Principal, Scope: {scope}, CreatedDateTime: ]]; "'
    return {"activityDisplayName": "Consent to application", "activityDateTime": "2026-12-01T10:00:00Z", "result": "success",
            "initiatedBy": {"user": {"userPrincipalName": "anna@bank.eu"}},
            "targetResources": [{"type": "ServicePrincipal", "displayName": app, "modifiedProperties": [
                {"displayName": "ConsentContext.OnBehalfOfAll", "newValue": f'"{everyone}"'},
                {"displayName": "ConsentAction.Permissions", "newValue": permissions}]}], **extra}


def _scan(tmp_path: Path, records: object, **kwargs) -> Inventory:
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(records), encoding="utf-8")
    return build_inventory(saas_audits=[path], **kwargs)


def _proxy(tmp_path: Path, user: str, host: str = "api.openai.com") -> Path:
    path = tmp_path / "proxy.jsonl"
    path.write_text(json.dumps({"timestamp": "2026-12-03T10:00:00Z", "user": user, "url": f"https://{host}/v1/x",
                                "user_agent": "OpenAI/Python 1"}) + "\n", encoding="utf-8")
    return path


def test_cloudtrail_sessions_of_one_role_are_one_agent(tmp_path):
    inv = _scan(tmp_path, {"Records": [
        _aws("InvokeAgent", _role("run-1")), _aws("InvokeModel", _role("run-2", issuer="")),
        _aws("GetObject", _role("run-3"), source="s3.amazonaws.com"),
        _aws("ListFoundationModels", _role("run-4")),
    ]})
    (agent,) = inv.agents
    assert agent.name == ROLE and agent.category == Category.LIKELY_AGENT
    assert agent.traits == [Trait.AGENT_RUNTIME]
    assert (inv.coverage[0].records, inv.coverage[0].ai_records, inv.coverage[0].skipped) == (4, 2, 0)


@pytest.mark.parametrize("record", [
    _aws("InvokeModel", _role("anna@bank.eu", "AWSReservedSSO_Dev_0123")),
    _aws("InvokeModel", {"type": "IAMUser", "arn": "arn:aws:iam::1:user/anna"}, sessionCredentialFromConsole="true"),
    _okta("user.authentication.sso", {"type": "User", "alternateId": "anna@bank.eu"},
          [{"type": "AppInstance", "displayName": "ChatGPT"}]),
    {"createdDateTime": "2026-12-01T10:00:00Z", "userPrincipalName": "anna@bank.eu", "appDisplayName": "Claude"},
])
def test_people_are_counted_and_never_named(tmp_path, record):
    inv = _scan(tmp_path, [record])
    assert summary(inv)["human_chat"] == 1 and not inv.agents
    assert "anna" not in to_markdown(inv)


def test_iam_user_is_only_a_possible_agent(tmp_path):
    inv = _scan(tmp_path, [_aws("Converse", {"type": "IAMUser", "arn": "arn:aws:iam::1:user/batch"})])
    assert inv.agents[0].category == Category.POSSIBLE_AGENT


def test_missing_aws_data_events_are_reported(tmp_path):
    assert any("data events" in w for w in _scan(tmp_path, [_aws("InvokeModel", _role("a"))]).coverage[0].warnings)
    assert not _scan(tmp_path, [_aws("InvokeAgent", _role("a"))]).coverage[0].warnings


def test_entra_grant_reports_the_app_not_the_person(tmp_path):
    inv = _scan(tmp_path, {"value": [_consent("ChatGPT", "Mail.ReadWrite User.Read"), _consent("Payroll", "Mail.ReadWrite")]})
    (agent,) = inv.agents
    assert agent.name == "ChatGPT" and agent.traits == [Trait.BROAD_ACCESS]
    assert "may change data or read all of it: Mail.ReadWrite" in agent.reasons
    assert "anna" not in inv.model_dump_json()


def test_entra_grant_variants(tmp_path):
    narrow = _scan(tmp_path, [_consent("ChatGPT", "User.Read offline_access")]).agents[0]
    assert narrow.category == Category.POSSIBLE_AGENT and not narrow.traits
    everyone = _scan(tmp_path, [_consent("ChatGPT", "User.Read", everyone="True")]).agents[0]
    assert "access was granted for the whole company" in everyone.reasons
    assert not _scan(tmp_path, [_consent("ChatGPT", "Mail.ReadWrite", result="failure")]).agents


def test_azure_monitor_wrapper_and_service_principal(tmp_path):
    signin = {"createdDateTime": "2026-12-01T10:00:00Z", "servicePrincipalName": "svc-claims", "appDisplayName": "svc-claims",
              "servicePrincipalId": "1", "userPrincipalName": "", "resourceDisplayName": "Microsoft Cognitive Services"}
    inv = _scan(tmp_path, [{"category": "ServicePrincipalSignInLogs", "properties": signin},
                           {"category": "AuditLogs", "properties": _consent("Copilot Studio", "User.Read")}])
    assert {a.name: a.providers for a in inv.agents} == {
        "svc-claims": ["azure_ai"], "Copilot Studio": ["microsoft_copilot"]}


def test_okta_workload_consent_and_user_named_like_a_product(tmp_path):
    app = {"type": "PublicClientApp", "displayName": "svc-claims", "alternateId": "0oa1"}
    openai = [{"type": "AppInstance", "displayName": "OpenAI Enterprise"}]
    admin = {"type": "User", "alternateId": "admin@bank.eu"}
    inv = _scan(tmp_path, [
        _okta("app.oauth2.as.token.grant.access_token", app, openai, grantType="client_credentials"),
        _okta("app.oauth2.as.token.grant.access_token", app | {"displayName": "portal"}, openai, grantType="authorization_code"),
        _okta("app.oauth2.admin.consent.grant", admin, [{"type": "AppInstance", "displayName": "Claude"}],
              grantedScopes="okta.users.manage"),
        _okta("user.account.update_profile", admin, [{"type": "User", "displayName": "Claude Dupont"}]),
        _okta("user.authentication.sso", admin, [{"type": "AppInstance", "displayName": "Insurance Agent Portal"}]),
    ])
    assert {a.name for a in inv.agents} == {"svc-claims", "Claude"}
    assert summary(inv)["human_chat"] == 0


def test_hostile_and_broken_records_are_counted(tmp_path):
    bad = tmp_path / "bad.jsonl"
    rows = ["{broken", "[1]", '{"category": [], "properties": 1}', "[" * 60000,
            '{"eventType": 5, "published": [], "actor": [], "target": {"a": 1}, "debugContext": "x"}',
            '{"eventSource": [], "eventName": {}, "userIdentity": 3}',
            '{"eventSource": "bedrock.amazonaws.com", "eventName": "InvokeModel", "userIdentity": 3}',
            '{"activityDisplayName": "Consent to application", "targetResources": [1, {"type": [], "modifiedProperties": 7}]}']
    bad.write_text("\n".join(rows), encoding="utf-8")
    inv = build_inventory(saas_audits=[bad])
    assert (inv.coverage[0].records, inv.coverage[0].skipped) == (8, 4)
    assert [a.name for a in inv.agents] == ["unknown"]


def test_folder_of_gzipped_files(tmp_path, monkeypatch):
    for n in (1, 2):
        (tmp_path / f"d{n}").mkdir()
        (tmp_path / f"d{n}/a.json.gz").write_bytes(gzip.compress(json.dumps({"Records": [_aws("InvokeAgent", _role(str(n)))]}).encode()))
    inv = build_inventory(saas_audits=[tmp_path])
    assert inv.findings[0].events == 2 and len(inv.coverage) == 1
    (tmp_path / "d1/cut.json.gz").write_bytes(gzip.compress(b"x" * 9999)[:30])
    assert main(["--saas-audit", str(tmp_path)]) == 2
    (tmp_path / "d1/cut.json.gz").unlink()
    monkeypatch.setattr(saas_audit, "MAX_FILE", 100)  # a small archive must not unpack without limit
    assert main(["--saas-audit", str(tmp_path)]) == 2


def _signin(name: str) -> dict:
    return {"createdDateTime": "2026-12-01T10:00:00Z", "servicePrincipalId": "1", "servicePrincipalName": name, "resourceDisplayName": "Azure OpenAI"}


@pytest.mark.parametrize("key", [None, b"k"])
def test_one_account_in_two_exports_is_one_agent(tmp_path, key):
    inv = _scan(tmp_path, [_signin("SVC-Claims")], proxy_logs=[_proxy(tmp_path, "svc-claims")], pseudonym_key=key)
    (agent,) = inv.agents
    assert len(inv.findings) == 2 and agent.sources == ["proxy_log", "saas_audit"]
    assert (agent.first_seen.day, agent.last_seen.day) == (1, 3)
    # Two independent sources agree, so the agent scores a little above its best finding.
    assert agent.confidence == round(max(f.confidence for f in inv.findings) + 0.1, 2)
    assert "seen independently in 2 kinds of source" in agent.reasons
    assert ("claims" in inv.model_dump_json().lower()) == (key is None)


def test_code_and_account_are_joined_only_through_the_registry(tmp_path):
    (tmp_path / "x/claims").mkdir(parents=True)
    (tmp_path / "x/claims/a.py").write_text("import crewai\n", encoding="utf-8")
    args = {"proxy_logs": [_proxy(tmp_path, "claims")], "code_dirs": [tmp_path / "x"]}
    assert len(build_inventory(**args).agents) == 2
    registry = [RegisteredAgent(name="Claims assistant", owner="claims-team", identities=["Claims", "x/claims"])]
    inv = build_inventory(**args, registry=registry)
    (agent,) = inv.agents
    assert agent.name == "Claims assistant" and agent.identities == ["claims", "x/claims"]
    assert agent.registry_status == RegistryStatus.REGISTERED and summary(inv)["unregistered"] == 0


def test_projects_with_the_same_path_stay_separate(tmp_path):
    for side in ("a", "b"):
        (tmp_path / side / "src/bot").mkdir(parents=True)
        (tmp_path / side / "src/bot/m.py").write_text("import crewai\n", encoding="utf-8")
    assert len(build_inventory(code_dirs=[tmp_path / "a/src", tmp_path / "b/src"]).agents) == 2


def test_priority_separates_agents_and_names_its_reasons(tmp_path):
    inv = _scan(tmp_path, [_consent("ChatGPT", "Files.ReadWrite.All"), _signin("svc-new"), _signin("svc-known"), _signin("svc-orphan")],
                registry=[RegisteredAgent(name="Known", owner="team", identities=["svc-known"]),
                          RegisteredAgent(name="Orphan", identities=["svc-orphan"])])
    assert [(a.name, a.priority) for a in inv.agents] == [
        ("ChatGPT", Priority.HIGH), ("Orphan", Priority.MEDIUM), ("svc-new", Priority.MEDIUM), ("Known", Priority.LOW)]
    assert inv.agents[0].priority_reasons[:2] == ["not in the registry", "has broad access to company data"]
    assert summary(inv)["high_priority"] == 1
    assert "high: not in the registry" in to_markdown(inv)
