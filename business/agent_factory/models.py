"""Data models for the Agent Factory."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AgentRole(str, Enum):
    COORDINATOR = "coordinator"
    GENERATOR = "generator"
    SCOUT = "scout"
    MONETIZER = "monetizer"
    DISTRIBUTOR = "distributor"
    CONTENT = "content"
    ANALYST = "analyst"


class TaskStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    DONE = "done"
    FAILED = "failed"


class TaskPriority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Task(BaseModel):
    task_id: str = Field(default_factory=lambda: f"task-{uuid.uuid4().hex[:8]}")
    title: str
    description: str = ""
    assigned_to: AgentRole
    created_by: AgentRole = AgentRole.COORDINATOR
    status: TaskStatus = TaskStatus.PENDING
    priority: TaskPriority = TaskPriority.MEDIUM
    depends_on: list[str] = Field(default_factory=list)
    output: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None


class Lead(BaseModel):
    lead_id: str = Field(default_factory=lambda: f"lead-{uuid.uuid4().hex[:8]}")
    company: str
    domain: str = ""
    country: str = ""
    contact_name: str = ""
    contact_email: str = ""
    contact_title: str = ""
    source: str = ""
    score: int = 0
    tags: list[str] = Field(default_factory=list)
    notes: str = ""
    status: str = "new"


class ContentPiece(BaseModel):
    content_id: str = Field(default_factory=lambda: f"content-{uuid.uuid4().hex[:8]}")
    content_type: str  # linkedin_post, email_template, blog_post, case_study
    title: str
    body: str
    target_audience: str = ""
    status: str = "draft"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Product(BaseModel):
    product_id: str = Field(default_factory=lambda: f"prod-{uuid.uuid4().hex[:8]}")
    name: str
    description: str
    price_eur: float
    product_type: str  # digital_pack, pilot, subscription
    deliverables: list[str] = Field(default_factory=list)
    status: str = "draft"


class DailyReport(BaseModel):
    date: str
    leads_generated: int = 0
    emails_sent: int = 0
    replies_received: int = 0
    calls_booked: int = 0
    pack_sales: int = 0
    revenue_eur: float = 0.0
    tasks_completed: list[str] = Field(default_factory=list)
    blockers: list[str] = Field(default_factory=list)
    next_actions: list[str] = Field(default_factory=list)
