"""Base Agent: every concrete agent's system prompt embeds BOUNDARY_CLAUSE, every status/lifecycle
change is mirrored onto the EventBus so the dashboard can render it."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from sastrike.agents.boundary import BOUNDARY_CLAUSE, wrap_untrusted
from sastrike.contracts.events import EventKind
from sastrike.logging import get_logger

log = get_logger(__name__)


class Agent(ABC):
    """Common agent lifecycle. `router` is optional (None) for agents that never call a model, e.g.
    the NoopAgent — in that case `model` reports as 'none'."""

    def __init__(self, name: str, role: str, *, bus: Any, router: Any = None) -> None:
        self.name = name
        self.role = role
        self.bus = bus
        self.router = router
        self.model = router.config_for(name).model if router is not None else "none"

    @abstractmethod
    def system_prompt(self) -> str:
        """Full system prompt for this agent. MUST include BOUNDARY_CLAUSE — use compose_system_prompt."""

    def compose_system_prompt(self, role_text: str) -> str:
        """Always prepend the untrusted-input boundary clause before the agent's role-specific text."""
        return f"{BOUNDARY_CLAUSE}\n\n{role_text}"

    def as_untrusted(self, content: str, *, source: str) -> str:
        return wrap_untrusted(content, source=source)

    def set_status(self, status: str, task: str | None = None) -> None:
        kwargs: dict[str, Any] = {"status": status}
        if task is not None:
            kwargs["task"] = task
        self.bus.emit(EventKind.AGENT_STATUS, agent=self.name, **kwargs)

    def spawn(self) -> None:
        self.bus.emit(EventKind.AGENT_SPAWNED, agent=self.name, role=self.role, model=self.model)

    def done(self) -> None:
        self.bus.emit(EventKind.AGENT_DONE, agent=self.name)
