"""The Claude backend and the Chat Completions backend (Gemini and the rest), with the network faked
at the library boundary, plus the router's real tool loop driving each of them."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import anthropic
import httpx2
import openai
import pytest
from pydantic import BaseModel, Field

from sastrike.agents.boundary import BOUNDARY_CLAUSE
from sastrike.config import AgentModelEntry, EstimatorConfig, ModelsConfig, PriceEntry, Settings
from sastrike.governor.budget import BudgetGovernor
from sastrike.governor.telemetry import Telemetry
from sastrike.orchestrator.bus import EventBus
from sastrike.router.anthropic_backend import FALLBACK_BETA, AnthropicBackend
from sastrike.router.base import AgentModelConfig, ChatMessage, ToolSpec
from sastrike.router.chat_backend import SUBMIT_TOOL, ChatBackend
from sastrike.router.common import ModelRefusedError, portable_schema
from sastrike.router.openai_backend import ConfigError
from sastrike.router.router import ModelRouter
from sastrike.router.tools import ToolHandler


class Inner(BaseModel):
    line: int = Field(ge=1)


class Verdict(BaseModel):
    ok: bool
    note: str = Field(max_length=20)
    where: Inner | None = None


READ = ToolSpec(
    name="read_file",
    description="reads a file",
    parameters={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": False},
)


def _models_cfg(provider: str, model: str) -> ModelsConfig:
    return ModelsConfig(
        agents={"sast": AgentModelEntry(provider=provider, model=model, temperature=0, reasoning_effort="high", max_output_tokens=1000)},
        prices={model: PriceEntry(input=4.0, cached_input=0.2, output=20.0, cache_write=5.0)},
        estimator=EstimatorConfig(passes={}),
    )


def _msgs() -> list[ChatMessage]:
    return [ChatMessage(role="system", content=BOUNDARY_CLAUSE), ChatMessage(role="user", content="hi")]


def _router(tmp_path: Path, provider: str, model: str, **keys) -> ModelRouter:
    bus = EventBus(run_id="t", run_dir=tmp_path / "run")
    return ModelRouter(
        _models_cfg(provider, model),
        Settings(_env_file=None, **keys),
        Telemetry(tmp_path / "run"),
        BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=bus, run_id="t"),
        bus=bus,
    )


def _read_handler(seen: list[dict]) -> ToolHandler:
    async def fn(args: dict) -> str:
        seen.append(args)
        return "file contents"

    return ToolHandler(spec=READ, fn=fn)


# ------------------------------------------------------------------------------------ schema helper


def test_portable_schema_writes_references_out_and_drops_what_some_services_reject():
    schema = portable_schema(Verdict.model_json_schema())
    text = json.dumps(schema)
    for banned in ("$ref", "$defs", "maxLength", "minimum", "title", "additionalProperties"):
        assert banned not in text
    inner = next(s for s in schema["properties"]["where"]["anyOf"] if s.get("type") == "object")
    assert inner["properties"]["line"] == {"type": "integer"}
    assert schema["required"] == ["ok", "note"]


def test_portable_schema_keeps_a_property_that_shares_a_name_with_a_dropped_keyword():
    schema = portable_schema({"type": "object", "properties": {"title": {"type": "string", "title": "T"}, "format": {"type": "string"}}})
    assert schema["properties"] == {"title": {"type": "string"}, "format": {"type": "string"}}


# ------------------------------------------------------------------------------------------ Claude


def _claude_usage(plain=100, out=20, read=0, written=0):
    return SimpleNamespace(input_tokens=plain, output_tokens=out, cache_read_input_tokens=read, cache_creation_input_tokens=written)


def _claude_text(text: str, stop="end_turn", **usage):
    return SimpleNamespace(content=[SimpleNamespace(type="text", text=text)], stop_reason=stop, usage=_claude_usage(**usage), model="claude-opus-5-5", stop_details=None)


def _claude_tool(name: str, args: dict, call_id="tu_1"):
    blocks = [SimpleNamespace(type="thinking", thinking="", signature="s"), SimpleNamespace(type="tool_use", name=name, input=args, id=call_id)]
    return SimpleNamespace(content=blocks, stop_reason="tool_use", usage=_claude_usage(), model="claude-opus-5-5", stop_details=None)


def _claude(monkeypatch, replies) -> tuple[AnthropicBackend, AsyncMock]:
    backend = AnthropicBackend(models_cfg=_models_cfg("anthropic", "claude-opus-5-5"), api_key="sk-ant-test")
    send = AsyncMock(side_effect=replies)
    monkeypatch.setattr(backend, "_send", send)
    return backend, send


def _cfg(model="claude-opus-5-5", **kw) -> AgentModelConfig:
    return AgentModelConfig(provider="x", model=model, temperature=0, reasoning_effort="high", max_output_tokens=1000, **kw)


def test_claude_needs_its_own_key():
    with pytest.raises(ConfigError, match="ANTHROPIC_API_KEY"):
        AnthropicBackend(models_cfg=_models_cfg("anthropic", "claude-opus-5-5"), api_key=None)


@pytest.mark.asyncio
async def test_claude_request_follows_the_current_models_rules(monkeypatch):
    backend, send = _claude(monkeypatch, [_claude_text('{"ok": true, "note": "fine"}', read=40, written=10)])
    result = await backend.complete(config=_cfg(), messages=_msgs(), response_model=Verdict)

    kwargs = send.await_args.args[0]
    assert kwargs["model"] == "claude-opus-5-5"
    assert kwargs["system"] == BOUNDARY_CLAUSE
    assert kwargs["messages"] == [{"role": "user", "content": "hi"}]
    assert kwargs["max_tokens"] == 16000  # the agent's 1000, raised so thinking cannot use it all up
    # these models reject temperature, a thinking budget and forced tool use: none may be sent
    assert "temperature" not in kwargs and "thinking" not in kwargs and "tool_choice" not in kwargs
    assert kwargs["output_config"]["effort"] == "high"
    fmt = kwargs["output_config"]["format"]
    # limits the API does not take are left to our own validation, not sent as schema keywords
    assert fmt["type"] == "json_schema" and "maxLength" not in fmt["schema"]["properties"]["note"]
    assert fmt["schema"]["additionalProperties"] is False
    assert kwargs["cache_control"] == {"type": "ephemeral"}
    assert kwargs["betas"] == [FALLBACK_BETA] and kwargs["fallbacks"] == "default"
    assert send.await_args.kwargs == {"beta": True}

    assert result.parsed == Verdict(ok=True, note="fine")
    # Claude reports cached text apart from input_tokens; the router wants the total
    assert (result.usage.input_tokens, result.usage.cached_input_tokens, result.usage.cache_write_tokens) == (150, 40, 10)


@pytest.mark.asyncio
async def test_claude_fallback_is_not_asked_for_on_models_without_it_or_when_switched_off(monkeypatch):
    backend, send = _claude(monkeypatch, [_claude_text('{"ok": true, "note": "a"}'), _claude_text('{"ok": true, "note": "a"}')])
    await backend.complete(config=_cfg(model="claude-haiku-5-5"), messages=_msgs(), response_model=Verdict)
    assert "fallbacks" not in send.await_args.args[0] and send.await_args.kwargs == {"beta": False}
    await backend.complete(config=_cfg(extra={"fallbacks": False}), messages=_msgs(), response_model=Verdict)
    assert "fallbacks" not in send.await_args.args[0] and send.await_args.kwargs == {"beta": False}


@pytest.mark.asyncio
async def test_claude_answer_that_breaks_a_limit_is_sent_back_once_for_correction(monkeypatch):
    too_long = json.dumps({"ok": True, "note": "x" * 50})
    backend, send = _claude(monkeypatch, [_claude_text(too_long), _claude_text('{"ok": false, "note": "short"}')])
    result = await backend.complete(config=_cfg(), messages=_msgs(), response_model=Verdict)
    assert result.parsed.note == "short"
    assert result.usage.input_tokens == 200  # both tries are counted
    second = send.await_args_list[1].args[0]["messages"]
    assert second[1]["role"] == "assistant" and second[2]["role"] == "user"
    assert "not accepted" in second[2]["content"] and "note" in second[2]["content"]


@pytest.mark.asyncio
async def test_claude_gives_up_after_two_bad_answers(monkeypatch):
    backend, _ = _claude(monkeypatch, [_claude_text("nope"), _claude_text("still nope")])
    with pytest.raises(RuntimeError, match="required format"):
        await backend.complete(config=_cfg(), messages=_msgs(), response_model=Verdict)


@pytest.mark.asyncio
async def test_claude_refusal_is_reported_as_a_refusal(monkeypatch):
    refused = SimpleNamespace(content=[], stop_reason="refusal", usage=_claude_usage(), model="claude-opus-5-5", stop_details=SimpleNamespace(category="cyber"))
    backend, _ = _claude(monkeypatch, [refused])
    with pytest.raises(ModelRefusedError, match="cyber"):
        await backend.complete(config=_cfg(), messages=_msgs(), response_model=Verdict)


@pytest.mark.asyncio
async def test_router_tool_loop_runs_on_claude(monkeypatch, tmp_path):
    router = _router(tmp_path, "anthropic", "claude-opus-5-5", anthropic_api_key="sk-ant-test")
    backend = router._backend_for(router.config_for("sast"))
    assert isinstance(backend, AnthropicBackend)
    first = _claude_tool("read_file", {"path": "a.py"})
    send = AsyncMock(side_effect=[first, _claude_text('{"ok": true, "note": "done"}')])
    monkeypatch.setattr(backend, "_send", send)
    seen: list[dict] = []

    result = await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler(seen)])

    assert result.parsed == Verdict(ok=True, note="done")
    assert seen == [{"path": "a.py"}]
    assert [c["name"] for c in result.tool_calls] == ["read_file"]
    first_req, second_req = (c.args[0] for c in send.await_args_list)
    assert first_req["tools"] == [{"name": "read_file", "description": "reads a file", "input_schema": READ.parameters}]
    # the model's own turn goes back unchanged (its thinking block included), then the result
    assert second_req["messages"][1] == {"role": "assistant", "content": first.content}
    assert second_req["messages"][2] == {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "file contents"}]}
    assert result.usage.input_tokens == 200


@pytest.mark.asyncio
async def test_router_last_turn_on_claude_switches_tools_off_without_forcing_one(monkeypatch, tmp_path):
    router = _router(tmp_path, "anthropic", "claude-opus-5-5", anthropic_api_key="sk-ant-test")
    backend = router._backend_for(router.config_for("sast"))
    send = AsyncMock(side_effect=[_claude_tool("read_file", {"path": "a.py"}), _claude_text('{"ok": true, "note": "done"}')])
    monkeypatch.setattr(backend, "_send", send)
    await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler([])], max_turns=1)
    assert "tool_choice" not in send.await_args_list[0].args[0]
    assert send.await_args_list[1].args[0]["tool_choice"] == {"type": "none"}


# ------------------------------------------------------------------------- Chat Completions services


def _chat_usage(prompt=100, completion=20, cached=0):
    return SimpleNamespace(prompt_tokens=prompt, completion_tokens=completion, prompt_tokens_details=SimpleNamespace(cached_tokens=cached), completion_tokens_details=SimpleNamespace(reasoning_tokens=5))


def _call(name: str, arguments: str, call_id: str, extra: dict | None = None):
    raw = {"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}, **(extra or {})}
    return SimpleNamespace(model_dump=lambda exclude_none=True: json.loads(json.dumps(raw)))


def _chat_reply(*, calls=(), content=None, finish="stop", model="gemini-4-carbon"):
    message = SimpleNamespace(content=content, tool_calls=list(calls) or None)
    return SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason=finish)], usage=_chat_usage(), model=model)


def _chat(monkeypatch, replies, name="gemini") -> tuple[ChatBackend, AsyncMock]:
    backend = ChatBackend(models_cfg=_models_cfg(name, "gemini-4-carbon"), api_key="k", base_url="https://example.test/v1", name=name, key_env="GEMINI_API_KEY")
    create = AsyncMock(side_effect=replies)
    monkeypatch.setattr(backend._client.chat.completions, "create", create)
    return backend, create


def test_chat_backend_needs_a_key_and_an_address():
    with pytest.raises(ConfigError, match="GROQ_API_KEY"):
        ChatBackend(models_cfg=_models_cfg("groq", "m"), api_key=None, base_url="https://x.test", name="groq", key_env="GROQ_API_KEY")
    with pytest.raises(ConfigError, match="OPENAI_BASE_URL"):
        ChatBackend(models_cfg=_models_cfg("custom", "m"), api_key="k", base_url=None, name="custom")


@pytest.mark.asyncio
async def test_chat_single_call_asks_for_the_answer_as_a_tool_call(monkeypatch):
    backend, create = _chat(monkeypatch, [_chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "fine"}', "c1")])])
    result = await backend.complete(config=_cfg(model="gemini-4-carbon"), messages=_msgs(), response_model=Verdict)

    kwargs = create.await_args.kwargs
    assert [t["function"]["name"] for t in kwargs["tools"]] == [SUBMIT_TOOL]
    assert kwargs["tool_choice"] == {"type": "function", "function": {"name": SUBMIT_TOOL}}
    assert "$ref" not in json.dumps(kwargs["tools"])
    assert kwargs["messages"][0]["role"] == "system" and kwargs["messages"][0]["content"].startswith(BOUNDARY_CLAUSE)
    assert SUBMIT_TOOL in kwargs["messages"][0]["content"]
    assert kwargs["max_tokens"] == 16000 and kwargs["temperature"] == 0 and kwargs["reasoning_effort"] == "high"
    assert result.parsed == Verdict(ok=True, note="fine")
    assert (result.usage.input_tokens, result.usage.output_tokens, result.usage.reasoning_tokens) == (100, 20, 5)


@pytest.mark.asyncio
async def test_chat_reasoning_effort_is_only_sent_where_it_is_known_to_work(monkeypatch):
    backend, create = _chat(monkeypatch, [_chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "a"}', "c1")])], name="groq")
    await backend.complete(config=_cfg(model="m"), messages=_msgs(), response_model=Verdict)
    assert "reasoning_effort" not in create.await_args.kwargs


@pytest.mark.asyncio
async def test_chat_plain_json_answer_is_accepted_too(monkeypatch):
    backend, _ = _chat(monkeypatch, [_chat_reply(content='```json\n{"ok": false, "note": "plain"}\n```')])
    result = await backend.complete(config=_cfg(model="m"), messages=_msgs(), response_model=Verdict)
    assert result.parsed == Verdict(ok=False, note="plain")


@pytest.mark.asyncio
async def test_chat_bad_answer_is_handed_back_with_the_reason(monkeypatch):
    bad = _chat_reply(calls=[_call(SUBMIT_TOOL, json.dumps({"ok": True, "note": "x" * 50}), "c1")])
    good = _chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "ok"}', "c2")])
    backend, create = _chat(monkeypatch, [bad, good])
    result = await backend.complete(config=_cfg(model="m"), messages=_msgs(), response_model=Verdict)
    assert result.parsed.note == "ok"
    retry = create.await_args_list[1].kwargs["messages"]
    assert retry[-2]["role"] == "assistant" and retry[-2]["tool_calls"][0]["id"] == "c1"
    assert retry[-1]["role"] == "tool" and retry[-1]["tool_call_id"] == "c1" and "not accepted" in retry[-1]["content"]


@pytest.mark.asyncio
async def test_chat_content_filter_is_reported_as_a_refusal(monkeypatch):
    backend, _ = _chat(monkeypatch, [_chat_reply(content="", finish="content_filter")])
    with pytest.raises(ModelRefusedError):
        await backend.complete(config=_cfg(model="m"), messages=_msgs(), response_model=Verdict)


@pytest.mark.asyncio
async def test_router_tool_loop_runs_on_a_chat_service_and_keeps_provider_extras(monkeypatch, tmp_path):
    router = _router(tmp_path, "gemini", "gemini-4-carbon", gemini_api_key="k")
    backend = router._backend_for(router.config_for("sast"))
    assert isinstance(backend, ChatBackend) and backend.name == "gemini"
    assert str(backend._client.base_url).startswith("https://generativelanguage.googleapis.com/v1beta/openai")
    signature = {"extra_content": {"google": {"thought_signature": "sig"}}}
    create = AsyncMock(side_effect=[
        _chat_reply(calls=[_call("read_file", '{"path": "a.py"}', "c1", signature), _call(SUBMIT_TOOL, '{"ok": true, "note": "early"}', "c2")]),
        _chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "done"}', "c3")]),
    ])
    monkeypatch.setattr(backend._client.chat.completions, "create", create)
    seen: list[dict] = []

    result = await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler(seen)])

    assert result.parsed == Verdict(ok=True, note="done")  # the early answer, sent with a tool call, did not count
    assert seen == [{"path": "a.py"}]
    first, second = (c.kwargs for c in create.await_args_list)
    assert [t["function"]["name"] for t in first["tools"]] == ["read_file", SUBMIT_TOOL] and first["tool_choice"] == "auto"
    assistant = second["messages"][2]
    assert assistant["role"] == "assistant" and assistant["tool_calls"][0]["extra_content"] == signature["extra_content"]
    # every tool call of that turn has an answer, or the next request would be rejected
    answered = {m["tool_call_id"]: m["content"] for m in second["messages"] if m["role"] == "tool"}
    assert answered["c1"] == "file contents" and "Not accepted yet" in answered["c2"]


@pytest.mark.asyncio
async def test_router_last_turn_on_a_chat_service_offers_only_the_answer_tool(monkeypatch, tmp_path):
    router = _router(tmp_path, "gemini", "gemini-4-carbon", gemini_api_key="k")
    backend = router._backend_for(router.config_for("sast"))
    create = AsyncMock(side_effect=[
        _chat_reply(calls=[_call("read_file", '{"path": "a.py"}', "c1")]),
        _chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "done"}', "c3")]),
    ])
    monkeypatch.setattr(backend._client.chat.completions, "create", create)
    await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler([])], max_turns=1)
    last = create.await_args_list[1].kwargs
    assert [t["function"]["name"] for t in last["tools"]] == [SUBMIT_TOOL]
    assert last["tool_choice"]["function"]["name"] == SUBMIT_TOOL


# --------------------------------------------------------------------------------- router wiring


def test_router_refuses_a_provider_that_still_needs_a_model(tmp_path):
    from sastrike.router.providers import MODEL_NOT_SET

    router = _router(tmp_path, "groq", MODEL_NOT_SET, groq_api_key="k")
    with pytest.raises(ConfigError, match="model name"):
        router._backend_for(router.config_for("sast"))


def test_router_names_the_missing_key_for_the_chosen_provider(tmp_path):
    router = _router(tmp_path, "gemini", "gemini-4-carbon", openai_api_key="sk-only-openai")
    with pytest.raises(ConfigError, match="GEMINI_API_KEY"):
        router._backend_for(router.config_for("sast"))


# ------------------------------------------------------------------ found in review: regressions


def test_claude_address_is_fixed_and_ignores_the_environment(monkeypatch, tmp_path):
    """The consent screen says api.anthropic.com, so nothing in the environment may send it elsewhere."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://proxy.example")
    router = _router(tmp_path, "anthropic", "claude-opus-5-5", anthropic_api_key="sk-ant-test")
    backend = router._backend_for(router.config_for("sast"))
    assert str(backend._client.base_url).rstrip("/") == "https://api.anthropic.com"


def test_claude_request_uses_only_parameters_the_library_has(monkeypatch):
    import inspect

    backend = AnthropicBackend(models_cfg=_models_cfg("anthropic", "claude-opus-5-5"), api_key="sk-ant-test")
    items = [backend._to_input_item(m) for m in _msgs()]
    for model, api in (("claude-opus-5-5", backend._client.beta.messages), ("claude-haiku-5-5", backend._client.messages)):
        kwargs, beta = backend._build_kwargs(_cfg(model=model), items, Verdict, [READ], "none")
        assert beta is (api is backend._client.beta.messages)
        inspect.signature(api.stream).bind(**kwargs)  # raises on an unknown parameter name


def test_thinking_models_get_room_to_think_before_the_answer(monkeypatch):
    """Thinking counts against the output limit on Claude and Gemini; a small limit would end the turn
    with no answer at all."""
    backend = AnthropicBackend(models_cfg=_models_cfg("anthropic", "claude-opus-5-5"), api_key="sk-ant-test")
    kwargs, _ = backend._build_kwargs(_cfg(), [], Verdict, [], None)
    assert kwargs["max_tokens"] == 16000
    gemini = ChatBackend(models_cfg=_models_cfg("gemini", "m"), api_key="k", base_url="https://x.test/v1", name="gemini")
    assert gemini._build_kwargs(_cfg(model="m"), [], Verdict, [], final=True)["max_tokens"] == 16000
    groq = ChatBackend(models_cfg=_models_cfg("groq", "m"), api_key="k", base_url="https://x.test/v1", name="groq")
    assert groq._build_kwargs(_cfg(model="m"), [], Verdict, [], final=True)["max_tokens"] == 1000


@pytest.mark.asyncio
async def test_router_loop_recovers_from_a_bad_answer_on_claude(monkeypatch, tmp_path):
    router = _router(tmp_path, "anthropic", "claude-opus-5-5", anthropic_api_key="sk-ant-test")
    backend = router._backend_for(router.config_for("sast"))
    send = AsyncMock(side_effect=[_claude_text("not json"), _claude_text('{"ok": true, "note": "done"}')])
    monkeypatch.setattr(backend, "_send", send)
    result = await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler([])])
    assert result.parsed.note == "done"
    first, second = (c.args[0]["messages"] for c in send.await_args_list)
    assert len(second) == len(first) + 2 and "not accepted" in second[-1]["content"]  # not the same request again


@pytest.mark.asyncio
async def test_router_loop_recovers_from_a_plain_text_answer_on_a_chat_service(monkeypatch, tmp_path):
    router = _router(tmp_path, "gemini", "gemini-4-carbon", gemini_api_key="k")
    backend = router._backend_for(router.config_for("sast"))
    create = AsyncMock(side_effect=[_chat_reply(content="I think it is fine."), _chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "done"}', "c1")])])
    monkeypatch.setattr(backend._client.chat.completions, "create", create)
    result = await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler([])])
    assert result.parsed.note == "done"
    second = create.await_args_list[1].kwargs["messages"]
    assert second[-2] == {"role": "assistant", "content": "I think it is fine."} and SUBMIT_TOOL in second[-1]["content"]


# ------------------------------------------------------------------------------ too many requests


def _too_many_requests(error: type[Exception]) -> Exception:
    response = httpx2.Response(429, request=httpx2.Request("POST", "https://example.test/v1"))
    return error("too many requests", response=response, body=None)


def _chat_answer():
    return _chat_reply(calls=[_call(SUBMIT_TOOL, '{"ok": true, "note": "fine"}', "c1")])


@pytest.mark.asyncio
async def test_chat_call_refused_for_too_many_requests_is_waited_out(monkeypatch):
    """Gemini's free plan refused most of a scan's requests; three quick retries could not outlast a
    per-minute limit (see tests/test_rate_limit_wait.py for the waiting itself)."""
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", AsyncMock())
    refusals = [_too_many_requests(openai.RateLimitError) for _ in range(5)]
    backend, create = _chat(monkeypatch, [*refusals, _chat_answer()])

    result = await backend.complete(config=_cfg(model="gemini-4-carbon"), messages=_msgs(), response_model=Verdict)

    assert result.parsed == Verdict(ok=True, note="fine")
    assert create.await_count == 6


@pytest.mark.asyncio
async def test_chat_refusal_on_one_call_holds_back_the_next_call_on_the_backend(monkeypatch):
    sleep = AsyncMock()  # no time really passes, so the pause is still on when the second call starts
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", sleep)
    backend, _ = _chat(monkeypatch, [_too_many_requests(openai.RateLimitError), _chat_answer(), _chat_answer()])

    for _ in range(2):
        await backend.complete(config=_cfg(model="gemini-4-carbon"), messages=_msgs(), response_model=Verdict)

    assert sleep.await_count == 2  # the second call was never refused itself, and still waited


@pytest.mark.asyncio
async def test_claude_call_refused_for_too_many_requests_is_waited_out(monkeypatch):
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", AsyncMock())
    refusals = [_too_many_requests(anthropic.RateLimitError) for _ in range(5)]
    backend, send = _claude(monkeypatch, [*refusals, _claude_text('{"ok": true, "note": "fine"}')])

    result = await backend.complete(config=_cfg(), messages=_msgs(), response_model=Verdict)

    assert result.parsed == Verdict(ok=True, note="fine")
    assert send.await_count == 6


@pytest.mark.asyncio
async def test_claude_refusal_on_one_call_holds_back_the_next_call_on_the_backend(monkeypatch):
    sleep = AsyncMock()  # no time really passes, so the pause is still on when the second call starts
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", sleep)
    answer = _claude_text('{"ok": true, "note": "fine"}')
    backend, _ = _claude(monkeypatch, [_too_many_requests(anthropic.RateLimitError), answer, answer])

    for _ in range(2):
        await backend.complete(config=_cfg(), messages=_msgs(), response_model=Verdict)

    assert sleep.await_count == 2  # the second call was never refused itself, and still waited
