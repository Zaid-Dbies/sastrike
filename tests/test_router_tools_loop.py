"""Tests for `ModelRouter.complete_with_tools` (the tool-calling loop) — router/router.py +
router/openai_backend.py `complete_with_tools` + router/tools.py argument validation.

No network: `AsyncOpenAI.responses.parse` is mocked directly, exactly like tests/test_openai_backend.py."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from sastrike.agents.boundary import BOUNDARY_CLAUSE
from sastrike.config import AgentModelEntry, EstimatorConfig, ModelsConfig, PriceEntry, Settings
from sastrike.governor.budget import BudgetGovernor
from sastrike.governor.telemetry import Telemetry
from sastrike.orchestrator.bus import EventBus
from sastrike.router.base import ChatMessage, ToolSpec
from sastrike.router.router import ModelRouter
from sastrike.router.tools import ToolHandler


class Verdict(BaseModel):
    ok: bool
    note: str



def _msgs() -> list[ChatMessage]:
    """Every request must carry BOUNDARY_CLAUSE in its system prompt (router contract)."""
    return [ChatMessage(role="system", content=BOUNDARY_CLAUSE), ChatMessage(role="user", content="hi")]

def _models_cfg() -> ModelsConfig:
    return ModelsConfig(
        agents={"sast": AgentModelEntry(provider="openai", model="gpt-5", temperature=0, max_output_tokens=1000)},
        prices={"gpt-5": PriceEntry(input=1.25, cached_input=0.125, output=10.0)},
        reasoning_model_prefixes=["gpt-5"],
        temperature_unsupported_prefixes=["gpt-5"],
        estimator=EstimatorConfig(passes={}),
    )


def _settings() -> Settings:
    return Settings(_env_file=None, openai_api_key="sk-test")


def _bus(tmp_path: Path) -> EventBus:
    return EventBus(run_id="test-run", run_dir=tmp_path / "run")


def _governor(tmp_path: Path, budget: float = 10.0) -> BudgetGovernor:
    return BudgetGovernor(budget_usd=budget, warn_at=0.8, bus=_bus(tmp_path), run_id="test-run")


def _telemetry(tmp_path: Path) -> Telemetry:
    return Telemetry(tmp_path / "run")


def _usage(*, input_tokens=100, output_tokens=20, cached=0, reasoning=0) -> SimpleNamespace:
    return SimpleNamespace(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        input_tokens_details=SimpleNamespace(cached_tokens=cached),
        output_tokens_details=SimpleNamespace(reasoning_tokens=reasoning),
    )


def _call_turn(name: str, arguments: str, call_id: str = "c1", model: str = "gpt-5") -> SimpleNamespace:
    return SimpleNamespace(
        output=[SimpleNamespace(type="function_call", name=name, arguments=arguments, call_id=call_id)],
        output_parsed=None,
        usage=_usage(),
        model=model,
    )


def _final_turn(parsed: BaseModel, model: str = "gpt-5") -> SimpleNamespace:
    return SimpleNamespace(output=[], output_parsed=parsed, usage=_usage(), model=model)


READ_FILE_SPEC = ToolSpec(
    name="read_file",
    description="test tool: reads a file",
    parameters={
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
        "additionalProperties": False,
    },
)


def _router_and_backend(tmp_path, monkeypatch, *, budget: float = 10.0):
    governor = _governor(tmp_path, budget=budget)
    telemetry = _telemetry(tmp_path)
    router = ModelRouter(_models_cfg(), _settings(), telemetry, governor)
    backend = router._backend_for(router.config_for("sast"))
    mock_parse = AsyncMock()
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)
    return router, backend, mock_parse, governor, telemetry


@pytest.mark.asyncio
async def test_dispatches_tool_call_then_returns_parsed(tmp_path, monkeypatch):
    router, _backend, mock_parse, _governor, _telemetry = _router_and_backend(tmp_path, monkeypatch)

    seen_args: list[dict] = []

    async def read_file(args: dict) -> str:
        seen_args.append(args)
        return f"contents of {args['path']}"

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]

    mock_parse.side_effect = [
        _call_turn("read_file", '{"path": "a.php"}'),
        _final_turn(Verdict(ok=True, note="fine")),
    ]

    result = await router.complete_with_tools(
        agent="sast",
        phase="ai-sast",
        messages=_msgs(),
        response_model=Verdict,
        tools=tools,
    )

    assert result.parsed == Verdict(ok=True, note="fine")
    assert seen_args == [{"path": "a.php"}]
    assert mock_parse.await_count == 2

    second_kwargs = mock_parse.await_args_list[1].kwargs
    function_call_outputs = [
        item for item in second_kwargs["input"] if isinstance(item, dict) and item.get("type") == "function_call_output"
    ]
    assert len(function_call_outputs) == 1
    assert function_call_outputs[0]["call_id"] == "c1"
    assert function_call_outputs[0]["output"] == "contents of a.php"

    assert len(result.tool_calls) == 1
    assert result.tool_calls[0]["name"] == "read_file"
    assert result.tool_calls[0]["arguments"] == {"path": "a.php"}
    assert result.tool_calls[0]["result_chars"] == len("contents of a.php")
    assert result.tool_calls[0]["ms"] >= 0

    # accumulated usage across both turns
    assert result.usage.input_tokens == 200
    assert result.usage.output_tokens == 40


@pytest.mark.asyncio
async def test_budget_charged_once_per_turn(tmp_path, monkeypatch):
    router, _backend, mock_parse, governor, telemetry = _router_and_backend(tmp_path, monkeypatch)

    async def read_file(args: dict) -> str:
        return "ok"

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]
    mock_parse.side_effect = [
        _call_turn("read_file", '{"path": "a.php"}'),
        _final_turn(Verdict(ok=True, note="fine")),
    ]

    await router.complete_with_tools(
        agent="sast",
        phase="ai-sast",
        messages=_msgs(),
        response_model=Verdict,
        tools=tools,
    )

    records = telemetry._read_all()
    assert len(records) == 2
    assert governor.reserved_usd == pytest.approx(0.0)
    assert governor.spent_usd == pytest.approx(sum(r.usd for r in records))
    assert governor.spent_usd > 0


@pytest.mark.asyncio
async def test_max_turns_cutoff_forces_tool_choice_none(tmp_path, monkeypatch):
    router, _backend, mock_parse, _governor, _telemetry = _router_and_backend(tmp_path, monkeypatch)

    calls = 0

    async def read_file(args: dict) -> str:
        nonlocal calls
        calls += 1
        return "ok"

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]
    # Turn 1 (not forced): the model keeps calling the tool. Turn 2 is forced (max_turns=1) and
    # returns the structured answer once tool_choice="none" rules out another function call.
    mock_parse.side_effect = [
        _call_turn("read_file", '{"path": "a.php"}'),
        _final_turn(Verdict(ok=True, note="fine")),
    ]

    result = await router.complete_with_tools(
        agent="sast",
        phase="ai-sast",
        messages=_msgs(),
        response_model=Verdict,
        tools=tools,
        max_turns=1,
    )

    assert result.parsed == Verdict(ok=True, note="fine")
    assert calls == 1
    first_kwargs = mock_parse.await_args_list[0].kwargs
    second_kwargs = mock_parse.await_args_list[1].kwargs
    assert "tool_choice" not in first_kwargs
    assert second_kwargs["tool_choice"] == "none"


@pytest.mark.asyncio
async def test_invalid_arguments_skip_handler_and_return_error(tmp_path, monkeypatch):
    router, _backend, mock_parse, _governor, _telemetry = _router_and_backend(tmp_path, monkeypatch)

    handler_called = False

    async def read_file(args: dict) -> str:
        nonlocal handler_called
        handler_called = True
        return "ok"

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]
    # missing the required "path" argument -> fails jsonschema validation
    mock_parse.side_effect = [
        _call_turn("read_file", "{}"),
        _final_turn(Verdict(ok=True, note="fine")),
    ]

    result = await router.complete_with_tools(
        agent="sast",
        phase="ai-sast",
        messages=_msgs(),
        response_model=Verdict,
        tools=tools,
    )

    assert handler_called is False
    assert result.parsed == Verdict(ok=True, note="fine")

    second_kwargs = mock_parse.await_args_list[1].kwargs
    function_call_outputs = [
        item for item in second_kwargs["input"] if isinstance(item, dict) and item.get("type") == "function_call_output"
    ]
    assert len(function_call_outputs) == 1
    payload = json.loads(function_call_outputs[0]["output"])
    assert "error" in payload
    assert "invalid arguments" in payload["error"]


@pytest.mark.asyncio
async def test_handler_exception_becomes_error_result(tmp_path, monkeypatch):
    router, _backend, mock_parse, _governor, _telemetry = _router_and_backend(tmp_path, monkeypatch)

    async def read_file(args: dict) -> str:
        raise RuntimeError("boom")

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]
    mock_parse.side_effect = [
        _call_turn("read_file", '{"path": "a.php"}'),
        _final_turn(Verdict(ok=True, note="fine")),
    ]

    result = await router.complete_with_tools(
        agent="sast",
        phase="ai-sast",
        messages=_msgs(),
        response_model=Verdict,
        tools=tools,
    )

    assert result.parsed == Verdict(ok=True, note="fine")
    second_kwargs = mock_parse.await_args_list[1].kwargs
    function_call_outputs = [
        item for item in second_kwargs["input"] if isinstance(item, dict) and item.get("type") == "function_call_output"
    ]
    payload = json.loads(function_call_outputs[0]["output"])
    assert payload == {"error": "boom"}


@pytest.mark.asyncio
async def test_budget_paused_propagates_without_calling_backend(tmp_path, monkeypatch):
    router, _backend, mock_parse, _governor, _telemetry = _router_and_backend(tmp_path, monkeypatch, budget=0.0000001)

    async def read_file(args: dict) -> str:
        return "ok"

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]

    from sastrike.governor.budget import BudgetPaused

    with pytest.raises(BudgetPaused):
        await router.complete_with_tools(
            agent="sast",
            phase="ai-sast",
            messages=_msgs(),
            response_model=Verdict,
            tools=tools,
        )
    mock_parse.assert_not_awaited()


@pytest.mark.asyncio
async def test_cache_key_forwarded_to_backend_and_recorded(tmp_path, monkeypatch):
    # This file's "fake backend" is a real OpenAIBackend with `_client.responses.parse` mocked
    # directly (see `_router_and_backend` above) - there is no separate fake ModelBackend class here.
    router, _backend, mock_parse, _governor, telemetry = _router_and_backend(tmp_path, monkeypatch)

    async def read_file(args: dict) -> str:
        return "ok"

    tools = [ToolHandler(spec=READ_FILE_SPEC, fn=read_file)]
    mock_parse.side_effect = [
        _call_turn("read_file", '{"path": "a.php"}'),
        _final_turn(Verdict(ok=True, note="fine")),
    ]

    await router.complete_with_tools(
        agent="sast",
        phase="ai-sast",
        messages=_msgs(),
        response_model=Verdict,
        tools=tools,
        cache_key="sastrike:r:sast",
    )

    for call in mock_parse.await_args_list:
        assert call.kwargs["prompt_cache_key"] == "sastrike:r:sast"

    records = telemetry._read_all()
    assert len(records) == 2
    for rec in records:
        assert rec.cache_key == "sastrike:r:sast"
        assert rec.latency_ms >= 0
