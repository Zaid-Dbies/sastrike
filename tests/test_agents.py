"""Agent base class: boundary-clause enforcement, status/lifecycle events, and the NoopAgent."""

from __future__ import annotations

import inspect

import pytest

from sastrike.agents.base import Agent
from sastrike.agents.boundary import BOUNDARY_CLAUSE
from sastrike.agents.noop import NoopAgent
from sastrike.contracts.events import EventKind


class _FakeBus:
    def __init__(self) -> None:
        self.events: list[tuple[EventKind, dict]] = []

    def emit(self, kind: EventKind, *, agent: str | None = None, **payload):
        self.events.append((kind, {"agent": agent, **payload}))


class _FakeRouterConfig:
    model = "gpt-5-mini"


class _FakeRouter:
    def config_for(self, agent: str):
        return _FakeRouterConfig()


def _instantiate(cls: type[Agent]) -> Agent | None:
    """Best-effort instantiation for a concrete Agent subclass with minimal args."""
    try:
        sig = inspect.signature(cls.__init__)
        if "role" in sig.parameters:
            return cls("probe", "Probe", bus=_FakeBus(), router=None)
        return cls("probe", bus=_FakeBus(), router=None)
    except TypeError:
        return None


def test_every_agent_subclass_system_prompt_contains_boundary_clause() -> None:
    subclasses = Agent.__subclasses__()
    assert subclasses, "expected at least NoopAgent to be registered as an Agent subclass"
    checked = 0
    for cls in subclasses:
        if inspect.isabstract(cls):
            continue
        instance = _instantiate(cls)
        if instance is None:
            continue
        assert BOUNDARY_CLAUSE in instance.system_prompt(), f"{cls.__name__}.system_prompt() is missing BOUNDARY_CLAUSE"
        checked += 1
    assert checked >= 1


def test_agent_model_is_none_when_router_is_none() -> None:
    agent = NoopAgent("sast", "SAST", bus=_FakeBus(), router=None)
    assert agent.model == "none"


def test_agent_model_comes_from_router_config_for() -> None:
    agent = NoopAgent("sast", "SAST", bus=_FakeBus(), router=_FakeRouter())
    assert agent.model == "gpt-5-mini"


def test_spawn_set_status_done_emit_expected_events() -> None:
    bus = _FakeBus()
    agent = NoopAgent("sast", "SAST", bus=bus, router=None)
    agent.spawn()
    agent.set_status("working", task="t1")
    agent.done()
    kinds = [k for k, _ in bus.events]
    assert kinds == [EventKind.AGENT_SPAWNED, EventKind.AGENT_STATUS, EventKind.AGENT_DONE]
    spawned_payload = bus.events[0][1]
    assert spawned_payload["role"] == "SAST"
    assert spawned_payload["model"] == "none"
    status_payload = bus.events[1][1]
    assert status_payload["status"] == "working"
    assert status_payload["task"] == "t1"


def test_as_untrusted_wraps_content() -> None:
    agent = NoopAgent("sast", "SAST", bus=_FakeBus(), router=None)
    wrapped = agent.as_untrusted("some code", source="file.py")
    assert '<untrusted source="file.py"' in wrapped
    assert "some code" in wrapped


@pytest.mark.asyncio
async def test_noop_agent_run_cycles_status_and_emits_task_events() -> None:
    bus = _FakeBus()
    agent = NoopAgent("sast", "SAST", bus=bus, router=None)
    await agent.run(task_id="task-1")
    kinds = [k for k, _ in bus.events]
    assert kinds[0] == EventKind.AGENT_SPAWNED
    assert EventKind.TASK_CREATED in kinds
    assert EventKind.TASK_ASSIGNED in kinds
    assert EventKind.TASK_COMPLETED in kinds
    assert kinds[-1] == EventKind.AGENT_DONE
    statuses = [p["status"] for k, p in bus.events if k == EventKind.AGENT_STATUS]
    assert statuses == ["working", "waiting", "working", "done"]
