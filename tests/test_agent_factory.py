"""Tests for the Agent Factory."""

import asyncio

import pytest

from agent_factory.models import AgentRole, Task, TaskPriority, TaskStatus
from agent_factory.orchestrator import Orchestrator


@pytest.fixture
def orchestrator():
    return Orchestrator()


class TestOrchestrator:
    def test_all_agents_registered(self, orchestrator):
        assert len(orchestrator.agents) == 7
        for role in AgentRole:
            assert role in orchestrator.agents

    def test_agent_names(self, orchestrator):
        names = {a.name for a in orchestrator.agents.values()}
        assert names == {
            "Coordinator", "Generator", "Scout",
            "Monetizer", "Distributor", "Content", "Analyst",
        }

    def test_run_day_1(self, orchestrator):
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_day(1))
        assert result["day"] == 1
        assert result["tasks_run"] == 2
        assert result["completed"] == 2

    def test_run_day_3(self, orchestrator):
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_day(3))
        assert result["tasks_run"] == 2
        assert result["completed"] == 2

    def test_status(self, orchestrator):
        asyncio.get_event_loop().run_until_complete(orchestrator.run_day(1))
        status = orchestrator.status()
        assert status["total_tasks"] >= 2
        assert status["completed"] >= 2


class TestGenerator:
    def test_build_readiness_pack(self, orchestrator):
        task = Task(
            title="Build EU AI Act Readiness Pack",
            assigned_to=AgentRole.GENERATOR,
            priority=TaskPriority.CRITICAL,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert "product" in result.output
        assert "pack_content" in result.output


class TestScout:
    def test_scout_fintechs(self, orchestrator):
        task = Task(
            title="Scout 30 EU fintechs using AI agents",
            assigned_to=AgentRole.SCOUT,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert "search_criteria" in result.output
        assert "scoring_model" in result.output


class TestContent:
    def test_draft_emails(self, orchestrator):
        task = Task(
            title="Draft outreach emails",
            assigned_to=AgentRole.CONTENT,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert len(result.output["templates"]) == 3

    def test_linkedin_post(self, orchestrator):
        task = Task(
            title="Create LinkedIn post",
            assigned_to=AgentRole.CONTENT,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert "post" in result.output


class TestMonetizer:
    def test_gumroad_listing(self, orchestrator):
        task = Task(
            title="Create Gumroad product listing",
            assigned_to=AgentRole.MONETIZER,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert result.output["listing"]["price"] == "EUR 79"

    def test_pricing_tiers(self, orchestrator):
        task = Task(
            title="Define pricing tiers",
            assigned_to=AgentRole.MONETIZER,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert len(result.output["pricing_tiers"]) == 3


class TestAnalyst:
    def test_weekly_report(self, orchestrator):
        task = Task(
            title="Weekly report",
            assigned_to=AgentRole.ANALYST,
        )
        result = asyncio.get_event_loop().run_until_complete(orchestrator.run_task(task))
        assert result.status == TaskStatus.DONE
        assert "kpi_framework" in result.output
