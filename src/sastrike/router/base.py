"""MODEL-ROUTER seam (frozen). Agents never import a provider SDK; they call `ModelRouter.complete()`.

Structured output is mandatory: every call passes a pydantic `response_model`, the backend uses the
provider's strict tool-calling / JSON-schema mechanism, and returns a parsed instance. Free text is
never parsed out of prose."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)

Role = Literal["system", "user", "assistant", "tool"]


@dataclass(frozen=True)
class ChatMessage:
    role: Role
    content: str
    # Analyzed material is wrapped by the caller as DATA (see agents/base.py) before it gets here.
    name: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    """OpenAI-function-shaped tool. MCP tool schemas translate to this 1:1."""

    name: str
    description: str
    parameters: dict[str, Any]  # JSON schema


@dataclass(frozen=True)
class Usage:
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int = 0
    reasoning_tokens: int = 0
    cache_write_tokens: int = 0
    # What the service says it charged for this call, in US dollars. None: it did not say, and the
    # cost is counted from the tokens and the price.
    cost_usd: float | None = None


@dataclass(frozen=True)
class AgentModelConfig:
    provider: str
    model: str
    temperature: float | None = None
    reasoning_effort: str | None = None
    max_output_tokens: int = 8000
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class CompletionResult[T: BaseModel]:
    parsed: T
    usage: Usage
    model: str
    raw: Any = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


class ModelBackend(Protocol):
    """One per provider. Must be side-effect free apart from the network call."""

    name: str

    async def complete(
        self,
        *,
        config: AgentModelConfig,
        messages: list[ChatMessage],
        response_model: type[T],
        tools: list[ToolSpec] | None = None,
        seed: int | None = None,
    ) -> CompletionResult[T]: ...

    async def list_models(self) -> list[str]: ...
