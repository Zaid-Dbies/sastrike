"""The model check on Setup failed with "Unsupported parameter: 'temperature' is not supported with
this model". Some models (OpenAI's reasoning models, mainly) refuse the setting, and Sastrike sent it
all the same:

- only the OpenAI connection looked at the list of such models; the connection used for every other
  service (OpenRouter, Groq, a custom address ...) always sent it;
- the list is matched from the start of the name, so "openai/gpt-5.5", as OpenRouter names the model,
  did not match "gpt-5";
- a model that is on no list at all had no way through: the same request was simply refused."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from openai import BadRequestError
from test_other_backends import Verdict, _call, _chat_reply, _models_cfg

from sastrike.config import DEFAULT_CONFIG_DIR, load_models_config
from sastrike.router.base import ChatMessage
from sastrike.router.chat_backend import SUBMIT_TOOL, ChatBackend
from sastrike.router.openai_backend import OpenAIBackend

GOOD = '{"ok": true, "note": "done"}'
URL = "https://example.test/v1/chat/completions"


def _refused(message: str, *, param: str | None = None, code: str = "unsupported_parameter") -> BadRequestError:
    body = {"error": {"message": message, "type": "invalid_request_error", "param": param, "code": code}}
    response = httpx.Response(400, json=body, request=httpx.Request("POST", URL))
    return BadRequestError(message, response=response, body=body["error"])


NO_TEMPERATURE = _refused("Unsupported parameter: 'temperature' is not supported with this model.", param="temperature")


def _backend(monkeypatch, model: str, replies, *, refused_prefixes: tuple[str, ...] = ()) -> tuple[ChatBackend, AsyncMock]:
    models = _models_cfg("openrouter", model).model_copy(update={"temperature_unsupported_prefixes": list(refused_prefixes)})
    backend = ChatBackend(models_cfg=models, api_key="k", base_url="https://example.test/v1", name="openrouter", key_env="OPENROUTER_API_KEY")
    create = AsyncMock(side_effect=replies)
    monkeypatch.setattr(backend._client.chat.completions, "create", create)
    return backend, create


async def _ask(backend: ChatBackend, model: str):
    config = backend._models_cfg.agents["sast"].model_copy(update={"model": model})
    return await backend.complete_with_tools(
        config=config, input_items=[{"role": "user", "content": "hi"}], response_model=Verdict, tools=[]
    )


def _answer():
    return _chat_reply(calls=[_call(SUBMIT_TOOL, GOOD, "c1")])


# ------------------------------------------------------------------------------- the list


@pytest.mark.parametrize("model", ["gpt-5.5", "openai/gpt-5.5", "openai/o3-mini", "o4-mini"])
def test_a_model_of_the_list_is_known_by_its_name_with_or_without_the_vendor(model: str) -> None:
    assert load_models_config(DEFAULT_CONFIG_DIR).supports_temperature(model) is False


@pytest.mark.parametrize("model", ["deepseek/deepseek-v4.1-flash-1214", "vendor/some-o3-clone", "llama-70b"])
def test_other_models_still_get_the_setting(model: str) -> None:
    assert load_models_config(DEFAULT_CONFIG_DIR).supports_temperature(model) is True


async def test_the_setting_is_not_sent_to_a_model_of_the_list_through_another_service(monkeypatch) -> None:
    backend, create = _backend(monkeypatch, "openai/gpt-5.5", [_answer()], refused_prefixes=("gpt-5",))

    assert (await _ask(backend, "openai/gpt-5.5")).output_parsed.ok is True
    assert "temperature" not in create.await_args.kwargs


async def test_a_model_that_accepts_the_setting_still_gets_it(monkeypatch) -> None:
    backend, create = _backend(monkeypatch, "vendor/plain", [_answer()], refused_prefixes=("gpt-5",))

    await _ask(backend, "vendor/plain")
    assert create.await_args.kwargs["temperature"] == 0


# ------------------------------------------------------------------------------- a model on no list


async def test_a_model_that_refuses_the_setting_is_asked_again_without_it(monkeypatch) -> None:
    backend, create = _backend(monkeypatch, "vendor/new-thinker", [NO_TEMPERATURE, _answer()])

    assert (await _ask(backend, "vendor/new-thinker")).output_parsed.ok is True

    first, second = (call.kwargs for call in create.await_args_list)
    assert first["temperature"] == 0 and "temperature" not in second
    assert {k: v for k, v in first.items() if k != "temperature"} == second  # nothing else changed


async def test_the_refusal_is_remembered_for_that_model_only(monkeypatch) -> None:
    backend, create = _backend(monkeypatch, "vendor/new-thinker", [NO_TEMPERATURE, _answer(), _answer(), _answer()])
    await _ask(backend, "vendor/new-thinker")

    await _ask(backend, "vendor/new-thinker")
    assert "temperature" not in create.await_args.kwargs and create.await_count == 3  # not refused twice

    await _ask(backend, "vendor/plain")
    assert create.await_args.kwargs["temperature"] == 0


async def test_the_other_wording_of_the_refusal_is_understood_too(monkeypatch) -> None:
    """Some models accept only the default: "Unsupported value: 'temperature' does not support 0"."""
    wording = _refused(
        "Unsupported value: 'temperature' does not support 0 with this model. Only the default (1) value is supported.",
        param="temperature", code="unsupported_value",
    )
    backend, create = _backend(monkeypatch, "vendor/new-thinker", [wording, _answer()])

    assert (await _ask(backend, "vendor/new-thinker")).output_parsed.ok is True
    assert create.await_count == 2


async def test_a_refusal_passed_on_by_a_reseller_is_understood(monkeypatch) -> None:
    """A service in between (OpenRouter) wraps the maker's message and gives no `param`."""
    wrapped = _refused('Provider returned error: {"error": {"message": "Unsupported parameter: \'temperature\'"}}', code="400")
    backend, create = _backend(monkeypatch, "vendor/new-thinker", [wrapped, _answer()])

    assert (await _ask(backend, "vendor/new-thinker")).output_parsed.ok is True
    assert create.await_count == 2


async def test_a_refusal_about_something_else_is_not_hidden(monkeypatch) -> None:
    other = _refused("Invalid schema for function 'submit_result'.", param="tools", code="invalid_function_parameters")
    backend, create = _backend(monkeypatch, "vendor/new-thinker", [other, _answer()])

    with pytest.raises(BadRequestError, match="Invalid schema"):
        await _ask(backend, "vendor/new-thinker")
    assert create.await_count == 1


async def test_a_second_refusal_is_not_asked_a_third_time(monkeypatch) -> None:
    backend, create = _backend(monkeypatch, "vendor/new-thinker", [NO_TEMPERATURE, NO_TEMPERATURE, _answer()])

    with pytest.raises(BadRequestError):
        await _ask(backend, "vendor/new-thinker")
    assert create.await_count == 2


# ------------------------------------------------------------------------------- OpenAI itself


def _openai(monkeypatch, replies) -> tuple[OpenAIBackend, AsyncMock]:
    """A model OpenAI serves that is on no list of ours (a new family, say)."""
    backend = OpenAIBackend(models_cfg=_models_cfg("openai", "new-thinker"), api_key="k")
    parse = AsyncMock(side_effect=replies)
    monkeypatch.setattr(backend._client.responses, "parse", parse)
    return backend, parse


def _parsed():
    return SimpleNamespace(output_parsed=Verdict(ok=True, note="done"), usage=None, model="new-thinker", output=[])


async def test_openai_itself_is_asked_again_without_the_setting(monkeypatch) -> None:
    """The model check on Setup takes this path (`complete`)."""
    backend, parse = _openai(monkeypatch, [NO_TEMPERATURE, _parsed(), _parsed()])
    config = backend._models_cfg.agents["sast"]

    result = await backend.complete(config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict)

    assert result.parsed.ok is True
    first, second = (call.kwargs for call in parse.await_args_list)
    assert first["temperature"] == 0 and "temperature" not in second

    await backend.complete(config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict)
    assert "temperature" not in parse.await_args.kwargs and parse.await_count == 3  # remembered


async def test_openai_itself_is_asked_again_in_a_tool_turn(monkeypatch) -> None:
    backend, parse = _openai(monkeypatch, [NO_TEMPERATURE, _parsed()])

    turn = await backend.complete_with_tools(
        config=backend._models_cfg.agents["sast"], input_items=[{"role": "user", "content": "hi"}], response_model=Verdict, tools=[]
    )

    assert turn.output_parsed.ok is True and parse.await_count == 2
    assert "temperature" not in parse.await_args.kwargs


async def test_openai_itself_does_not_hide_another_refusal(monkeypatch) -> None:
    other = _refused("Invalid schema for response_format 'Verdict'.", param="text.format.schema", code="invalid_json_schema")
    backend, parse = _openai(monkeypatch, [other, _parsed()])

    with pytest.raises(BadRequestError, match="Invalid schema"):
        await backend.complete(
            config=backend._models_cfg.agents["sast"], messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
        )
    assert parse.await_count == 1
