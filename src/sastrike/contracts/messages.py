"""AgentMessage — the agent-to-agent envelope. Strict JSON; no free-text scraping anywhere.

`content` is always a typed pydantic model serialized by the sender; `content_type` names it so the
receiver can re-validate. Analyzed material NEVER travels in this envelope as instructions — it is
carried inside `content` as data fields, and every agent's system prompt says so."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class MessageKind(StrEnum):
    TASK = "task"  # orchestrator → agent
    RESULT = "result"  # agent → orchestrator
    QUERY = "query"  # agent → tool/service (KB, Researcher, index)
    ANSWER = "answer"
    APPROVAL_REQUEST = "approval-request"  # agent → human (via orchestrator)
    APPROVAL_RESPONSE = "approval-response"
    ERROR = "error"


class AgentMessage(BaseModel):
    schema_version: str = "1"
    id: str
    run_id: str
    kind: MessageKind
    sender: str
    recipient: str
    in_reply_to: str | None = None
    content_type: str = Field(description="Fully-qualified pydantic model name of `content`")
    content: dict[str, Any]
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
