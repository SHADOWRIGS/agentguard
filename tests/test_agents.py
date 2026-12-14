"""Tests for the Agent Factory and all 7 agents."""
import pytest

from agentguard.agents import (
    AgentFactory,
    BuilderAgent,
    TesterAgent,
    ReviewerAgent,
    DocsAgent,
    SalesAgent,
    SupportAgent,
    OpsAgent,
)
from agentguard.agents.base import AgentRole, AgentResult


# --- Factory tests ---

def test_factory_creates_all_agents():
    factory = AgentFactory()
    assert len(factory.agents) == 7
    for role in AgentRole:
        assert role in factory.agents


def test_factory_get_agent():
    factory = AgentFactory()
    agent = factory.get_agent(AgentRole.BUILDER)
    assert isinstance(agent, BuilderAgent)


async def test_factory_route_builder():
    factory = AgentFactory()
    result = await factory.route("Build a new adapter for Slack")
    assert result.role == AgentRole.BUILDER
    assert result.success


async def test_factory_route_tester():
    factory = AgentFactory()
    result = await factory.route("Generate unit tests for evidence module")
    assert result.role == AgentRole.TESTER


async def test_factory_route_reviewer():
    factory = AgentFactory()
    result = await factory.route("Review the code for security issues")
    assert result.role == AgentRole.REVIEWER


async def test_factory_route_docs():
    factory = AgentFactory()
    result = await factory.route("Write a README for the project")
    assert result.role == AgentRole.DOCS


async def test_factory_route_sales():
    factory = AgentFactory()
    result = await factory.route("Write a marketing pitch for fintech")
    assert result.role == AgentRole.SALES


async def test_factory_route_support():
    factory = AgentFactory()
    result = await factory.route("Troubleshoot vault error")
    assert result.role == AgentRole.SUPPORT


async def test_factory_route_ops():
    factory = AgentFactory()
    result = await factory.route("Deploy to production")
    assert result.role == AgentRole.OPS


# --- Builder Agent tests ---

async def test_builder_adapter():
    agent = BuilderAgent()
    result = await agent.execute("Create a new adapter", {"tool_name": "slack_notify"})
    assert result.success
    assert result.output["type"] == "adapter"
    assert result.output["tool_name"] == "slack_notify"


async def test_builder_policy():
    agent = BuilderAgent()
    result = await agent.execute("Create a policy YAML", {"intent": "payment.approve"})
    assert result.output["type"] == "policy"
    assert "payment" in result.output["template"]["policy_id"].lower()


async def test_builder_endpoint():
    agent = BuilderAgent()
    result = await agent.execute("Create an API endpoint", {"path": "/api/webhooks", "method": "POST"})
    assert result.output["type"] == "endpoint"
    assert result.output["template"]["path"] == "/api/webhooks"


async def test_builder_model():
    agent = BuilderAgent()
    result = await agent.execute("Create a model schema", {"model_name": "WebhookEvent"})
    assert result.output["type"] == "model"
    assert result.output["template"]["class_name"] == "WebhookEvent"


async def test_builder_generic():
    agent = BuilderAgent()
    result = await agent.execute("Do something unspecified")
    assert result.output["type"] == "generic"


# --- Tester Agent tests ---

async def test_tester_unit():
    agent = TesterAgent()
    result = await agent.execute("Generate unit tests", {"module": "vault"})
    assert result.output["type"] == "unit_tests"
    assert result.output["module"] == "vault"
    assert len(result.output["test_cases"]) == 4


async def test_tester_integration():
    agent = TesterAgent()
    result = await agent.execute("Write integration tests for the pipeline")
    assert result.output["type"] == "integration_tests"


async def test_tester_plan():
    agent = TesterAgent()
    result = await agent.execute("Create a testing strategy")
    assert result.output["type"] == "test_plan"
    assert "models" in result.output["categories"]


# --- Reviewer Agent tests ---

async def test_reviewer_security():
    agent = ReviewerAgent()
    result = await agent.execute("Security review")
    assert result.output["type"] == "security_review"
    assert "input_validation" in result.output["checklist"]
    assert "safe_eval" in result.output["checklist"]


async def test_reviewer_architecture():
    agent = ReviewerAgent()
    result = await agent.execute("Review the architecture")
    assert result.output["type"] == "architecture_review"
    assert "gateway" in result.output["layers"]


async def test_reviewer_pr():
    agent = ReviewerAgent()
    result = await agent.execute("Review the PR diff", {"files": ["models.py"]})
    assert result.output["type"] == "pr_review"


# --- Docs Agent tests ---

async def test_docs_readme():
    agent = DocsAgent()
    result = await agent.execute("Generate a README")
    assert result.output["type"] == "readme"
    assert result.output["sections"]["title"] == "AgentGuard"


async def test_docs_api():
    agent = DocsAgent()
    result = await agent.execute("Generate API documentation")
    assert result.output["type"] == "api_docs"
    assert "POST /api/cases" in result.output["endpoints"]


async def test_docs_architecture():
    agent = DocsAgent()
    result = await agent.execute("Write architecture documentation")
    assert result.output["type"] == "architecture"
    assert "mermaid" in result.output["diagram"]


async def test_docs_runbook():
    agent = DocsAgent()
    result = await agent.execute("Create a deployment runbook")
    assert result.output["type"] == "runbook"


# --- Sales Agent tests ---

async def test_sales_pitch():
    agent = SalesAgent()
    result = await agent.execute("Create a pitch deck", {"audience": "CTO"})
    assert result.output["type"] == "pitch"
    assert result.output["audience"] == "CTO"
    assert len(result.output["slides"]) >= 4


async def test_sales_case_study():
    agent = SalesAgent()
    result = await agent.execute("Write a case study", {"industry": "banking"})
    assert result.output["type"] == "case_study"
    assert result.output["industry"] == "banking"


async def test_sales_competitive():
    agent = SalesAgent()
    result = await agent.execute("Competitive analysis")
    assert result.output["type"] == "competitive_analysis"
    assert "AgentGuard" in result.output["comparison"]


async def test_sales_landing():
    agent = SalesAgent()
    result = await agent.execute("Create landing page content")
    assert result.output["type"] == "landing_page"
    assert "hero" in result.output["sections"]


# --- Support Agent tests ---

async def test_support_troubleshoot():
    agent = SupportAgent()
    result = await agent.execute("Fix this error: vault chain broken")
    assert result.output["type"] == "troubleshooting"
    assert "vault_chain_broken" in result.output["common_issues"]


async def test_support_faq():
    agent = SupportAgent()
    result = await agent.execute("Generate FAQ")
    assert result.output["type"] == "faq"
    assert len(result.output["entries"]) >= 5


async def test_support_onboarding():
    agent = SupportAgent()
    result = await agent.execute("Create onboarding guide")
    assert result.output["type"] == "onboarding"
    assert len(result.output["steps"]) == 4


# --- Ops Agent tests ---

async def test_ops_deploy():
    agent = OpsAgent()
    result = await agent.execute("Deploy to production", {"environment": "production"})
    assert result.output["type"] == "deployment"
    assert result.output["environment"] == "production"


async def test_ops_monitor():
    agent = OpsAgent()
    result = await agent.execute("Set up monitoring")
    assert result.output["type"] == "monitoring"
    assert len(result.output["alerts"]) >= 3


async def test_ops_backup():
    agent = OpsAgent()
    result = await agent.execute("Create backup strategy")
    assert result.output["type"] == "backup"
    assert "vault_data" in result.output["strategy"]


async def test_ops_scale():
    agent = OpsAgent()
    result = await agent.execute("Scale the application for load")
    assert result.output["type"] == "scaling"
    assert len(result.output["scaling_path"]) == 3


# --- Agent history tracking ---

async def test_agent_history():
    agent = BuilderAgent()
    assert len(agent.history) == 0
    await agent.execute("Build something")
    assert len(agent.history) == 1
    await agent.execute("Build another thing")
    assert len(agent.history) == 2


def test_agent_result_fields():
    result = AgentResult(
        agent_id="test-123",
        role=AgentRole.BUILDER,
        task="test task",
        output={"key": "value"},
    )
    assert result.success
    assert result.error is None
    assert result.artifacts == []
    assert result.agent_id == "test-123"
