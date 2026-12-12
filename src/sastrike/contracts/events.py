"""StateEvent — the ONE websocket state feed. Every dashboard front end
consumes exactly this. Every event is also appended to runs/<run_id>/events.jsonl for replay."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class EventKind(StrEnum):
    RUN_CREATED = "run.created"
    RUN_ESTIMATED = "run.estimated"  # payload: CostEstimate
    RUN_STARTED = "run.started"
    RUN_PAUSED = "run.paused"  # payload: {reason: 'budget'|'user'|'checkpoint', ...}
    RUN_RESUMED = "run.resumed"
    RUN_COMPLETED = "run.completed"
    RUN_FAILED = "run.failed"
    PHASE_STARTED = "phase.started"  # payload: {phase: 'analysis-set'|'redaction'|'engine'|'ai-sast'|...}
    PHASE_COMPLETED = "phase.completed"
    AGENT_SPAWNED = "agent.spawned"  # payload: {agent, role, model}
    AGENT_STATUS = "agent.status"  # payload: {agent, status: idle|working|waiting|paused|done, task?}
    AGENT_DONE = "agent.done"
    TASK_CREATED = "task.created"  # payload: Task
    TASK_ASSIGNED = "task.assigned"
    TASK_COMPLETED = "task.completed"
    TASK_FAILED = "task.failed"
    FINDING_EMITTED = "finding.emitted"  # payload: Finding (candidate)
    FINDING_UPDATED = "finding.updated"  # payload: Finding (status change)
    APPROVAL_REQUESTED = "approval.requested"  # payload: {approval_id, kind: audit|pt-test|budget, ...}
    APPROVAL_RESOLVED = "approval.resolved"
    COST_CHARGED = "cost.charged"  # payload: {agent, phase, model, input_tokens, output_tokens, usd}
    BUDGET_WARNING = "budget.warning"
    LOG = "log"  # payload: {level, message, ...}
    NOTIFICATION = "notification"  # mirrored macOS notification


class StateEvent(BaseModel):
    schema_version: str = "1"
    seq: int = Field(ge=0, description="Monotonic per run; replay orders by this")
    run_id: str
    kind: EventKind
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    agent: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
