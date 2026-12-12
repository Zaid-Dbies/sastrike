"""Stub agent: no model calls, just a visible status/task hand-off for the dashboard.
sast -> auditor -> report run sequentially so the dashboard shows the hand-off happening."""

from __future__ import annotations

import asyncio

from sastrike.agents.base import Agent
from sastrike.contracts.events import EventKind
from sastrike.logging import get_logger

log = get_logger(__name__)


class NoopAgent(Agent):
    """Cycles working -> waiting -> working -> done around a short sleep. Makes no model calls."""

    def system_prompt(self) -> str:
        return self.compose_system_prompt(
            f"You are the {self.role} agent. This is a no-op stub: you perform no analysis "
            "and make no model calls; you only demonstrate the task lifecycle."
        )

    async def run(self, task_id: str) -> None:
        self.spawn()
        self.bus.emit(EventKind.TASK_CREATED, agent=self.name, task_id=task_id, role=self.role)
        self.set_status("working", task=task_id)
        self.bus.emit(EventKind.TASK_ASSIGNED, agent=self.name, task_id=task_id)
        await asyncio.sleep(0.4)
        self.set_status("waiting", task=task_id)
        await asyncio.sleep(0.1)
        self.set_status("working", task=task_id)
        await asyncio.sleep(0.1)
        self.bus.emit(EventKind.TASK_COMPLETED, agent=self.name, task_id=task_id)
        self.set_status("done", task=task_id)
        self.done()
