from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx2
import pytest
from openai import APIConnectionError, APIStatusError, RateLimitError
from pydantic import BaseModel

from sastrike.config import EstimatorConfig, EstimatorPass, ModelsConfig, PriceEntry
from sastrike.router.base import AgentModelConfig, ChatMessage
from sastrike.router.openai_backend import ConfigError, OpenAIBackend


class Verdict(BaseModel):
    ok: bool
    note: str


def _models_cfg() -> ModelsConfig:
    return ModelsConfig(
        agents={},
        prices={"gpt-5": PriceEntry(input=1.25, cached_input=0.125, output=10.0)},
        reasoning_model_prefixes=["gpt-5"],
        temperature_unsupported_prefixes=["gpt-5"],
        estimator=EstimatorConfig(passes={"sast": EstimatorPass(input_multiplier=1.0, output_ratio=0.1)}),
    )


def _fake_response(*, model="gpt-5", input_tokens=100, output_tokens=20, cached=0, reasoning=0):
    usage = SimpleNamespace(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        input_tokens_details=SimpleNamespace(cached_tokens=cached),
        output_tokens_details=SimpleNamespace(reasoning_tokens=reasoning),
    )
    return SimpleNamespace(
        output_parsed=Verdict(ok=True, note="fine"),
        usage=usage,
        model=model,
    )


def test_construction_requires_api_key():
    with pytest.raises(ConfigError, match="OPENAI_API_KEY"):
        OpenAIBackend(models_cfg=_models_cfg(), api_key=None)


@pytest.mark.asyncio
async def test_gpt5_omits_temperature_and_sends_reasoning(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test")
    mock_parse = AsyncMock(return_value=_fake_response())
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)

    config = AgentModelConfig(
        provider="openai", model="gpt-5", temperature=0, reasoning_effort="high", max_output_tokens=16000
    )
    messages = [ChatMessage(role="system", content="sys"), ChatMessage(role="user", content="hi")]

    result = await backend.complete(config=config, messages=messages, response_model=Verdict)

    assert result.parsed == Verdict(ok=True, note="fine")
    mock_parse.assert_awaited_once()
    kwargs = mock_parse.await_args.kwargs
    assert "temperature" not in kwargs
    assert kwargs["reasoning"] == {"effort": "high"}
    assert kwargs["model"] == "gpt-5"
    assert kwargs["text_format"] is Verdict
    assert kwargs["max_output_tokens"] == 16000
    assert kwargs["input"] == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hi"},
    ]


@pytest.mark.asyncio
async def test_gpt41_sends_temperature_and_omits_reasoning(monkeypatch):
    models_cfg = ModelsConfig(
        agents={},
        prices={"gpt-4.1": PriceEntry(input=2.0, cached_input=0.5, output=8.0)},
        reasoning_model_prefixes=["gpt-5", "o1", "o3"],
        temperature_unsupported_prefixes=["gpt-5", "o1", "o3"],
        estimator=EstimatorConfig(passes={}),
    )
    backend = OpenAIBackend(models_cfg=models_cfg, api_key="sk-test")
    mock_parse = AsyncMock(return_value=_fake_response(model="gpt-4.1"))
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)

    config = AgentModelConfig(provider="openai", model="gpt-4.1", temperature=0.2, max_output_tokens=8000)
    messages = [ChatMessage(role="user", content="hi")]

    await backend.complete(config=config, messages=messages, response_model=Verdict)

    kwargs = mock_parse.await_args.kwargs
    assert kwargs["temperature"] == 0.2
    assert "reasoning" not in kwargs


@pytest.mark.asyncio
async def test_usage_captured_including_cached_and_reasoning(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test")
    mock_parse = AsyncMock(
        return_value=_fake_response(input_tokens=1000, output_tokens=300, cached=400, reasoning=120)
    )
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    result = await backend.complete(
        config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
    )

    assert result.usage.input_tokens == 1000
    assert result.usage.output_tokens == 300
    assert result.usage.cached_input_tokens == 400
    assert result.usage.reasoning_tokens == 120


@pytest.mark.asyncio
async def test_usage_tolerates_missing_detail_fields(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test")
    usage = SimpleNamespace(input_tokens=50, output_tokens=10, input_tokens_details=None, output_tokens_details=None)
    response = SimpleNamespace(output_parsed=Verdict(ok=True, note="x"), usage=usage, model="gpt-5")
    mock_parse = AsyncMock(return_value=response)
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    result = await backend.complete(
        config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
    )
    assert result.usage.cached_input_tokens == 0
    assert result.usage.reasoning_tokens == 0


def _rate_limit_error() -> RateLimitError:
    req = httpx2.Request("POST", "https://api.openai.com/v1/responses")
    resp = httpx2.Response(429, request=req)
    return RateLimitError("rate limited", response=resp, body=None)


def _server_error(status: int = 503) -> APIStatusError:
    req = httpx2.Request("POST", "https://api.openai.com/v1/responses")
    resp = httpx2.Response(status, request=req)
    return APIStatusError(f"server error {status}", response=resp, body=None)


@pytest.mark.asyncio
async def test_retries_on_rate_limit_then_succeeds(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test", max_retries=3)
    mock_parse = AsyncMock(side_effect=[_rate_limit_error(), _rate_limit_error(), _fake_response()])
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)

    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", fake_sleep)

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    result = await backend.complete(
        config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
    )

    assert result.parsed == Verdict(ok=True, note="fine")
    assert mock_parse.await_count == 3
    assert len(sleeps) == 2


@pytest.mark.asyncio
async def test_retries_on_5xx_then_succeeds(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test", max_retries=3)
    mock_parse = AsyncMock(side_effect=[_server_error(503), _fake_response()])
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", AsyncMock())

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    result = await backend.complete(
        config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
    )
    assert result.parsed == Verdict(ok=True, note="fine")
    assert mock_parse.await_count == 2


@pytest.mark.asyncio
async def test_no_retry_on_4xx(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test", max_retries=3)
    error = _server_error(400)
    mock_parse = AsyncMock(side_effect=[error])
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)
    sleep_mock = AsyncMock()
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", sleep_mock)

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    with pytest.raises(APIStatusError):
        await backend.complete(
            config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
        )
    assert mock_parse.await_count == 1
    sleep_mock.assert_not_awaited()


def _connection_error() -> APIConnectionError:
    return APIConnectionError(request=httpx2.Request("POST", "https://api.openai.com/v1/responses"))


@pytest.mark.asyncio
async def test_gives_up_after_max_retries(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test", max_retries=2)
    mock_parse = AsyncMock(side_effect=[_connection_error(), _connection_error(), _connection_error()])
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", AsyncMock())

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    with pytest.raises(APIConnectionError):
        await backend.complete(
            config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
        )
    assert mock_parse.await_count == 3  # 1 initial + 2 retries


@pytest.mark.asyncio
async def test_a_rate_limit_is_waited_out_past_max_retries(monkeypatch):
    """A per-minute limit takes up to a minute to reset: it has its own, longer patience (see
    tests/test_rate_limit_wait.py), and does not use up the few quick retries meant for a dropped
    connection."""
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test", max_retries=2)
    mock_parse = AsyncMock(side_effect=[*[_rate_limit_error() for _ in range(5)], _fake_response()])
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", AsyncMock())

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    result = await backend.complete(
        config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict
    )
    assert result.parsed == Verdict(ok=True, note="fine")
    assert mock_parse.await_count == 6


@pytest.mark.asyncio
async def test_a_rate_limit_on_one_call_holds_back_the_next_call_on_the_backend(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test")
    mock_parse = AsyncMock(side_effect=[_rate_limit_error(), _fake_response(), _fake_response()])
    monkeypatch.setattr(backend._client.responses, "parse", mock_parse)
    sleep_mock = AsyncMock()  # no time really passes, so the pause is still on when the second call starts
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", sleep_mock)

    config = AgentModelConfig(provider="openai", model="gpt-5", max_output_tokens=8000)
    for _ in range(2):
        await backend.complete(config=config, messages=[ChatMessage(role="user", content="hi")], response_model=Verdict)

    assert sleep_mock.await_count == 2  # the second call was never refused itself, and still waited


@pytest.mark.asyncio
async def test_list_models(monkeypatch):
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test")

    async def fake_list():
        for item in [SimpleNamespace(id="gpt-5"), SimpleNamespace(id="gpt-5-mini")]:
            yield item

    monkeypatch.setattr(backend._client.models, "list", lambda: fake_list())
    models = await backend.list_models()
    assert models == ["gpt-5", "gpt-5-mini"]


def test_usage_reads_cache_write_tokens_when_present() -> None:
    resp = SimpleNamespace(usage=SimpleNamespace(
        input_tokens=1000, output_tokens=50,
        input_tokens_details=SimpleNamespace(cached_tokens=600, cache_write_tokens=300),
        output_tokens_details=SimpleNamespace(reasoning_tokens=10),
    ))
    u = OpenAIBackend.usage_from_response(resp)
    assert (u.cached_input_tokens, u.cache_write_tokens, u.reasoning_tokens) == (600, 300, 10)


def test_usage_cache_write_defaults_to_zero_when_absent() -> None:
    resp = SimpleNamespace(usage=SimpleNamespace(
        input_tokens=10, output_tokens=1, input_tokens_details=SimpleNamespace(cached_tokens=0),
        output_tokens_details=None,
    ))
    assert OpenAIBackend.usage_from_response(resp).cache_write_tokens == 0


def test_one_retry_layer_and_a_timeout_long_enough_for_a_reasoning_model() -> None:
    """A high-effort reasoning call can take several minutes. With a 120 s timeout and the SDK's own
    retries stacked under ours, one slow call was retried 12 times over 24 minutes while the scan sat
    still (and the provider may have billed each abandoned attempt)."""
    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test")
    assert backend._client.max_retries == 0  # retries happen in one place: _with_retries
    assert backend._client.timeout == 600.0


@pytest.mark.asyncio
async def test_a_timed_out_call_is_retried_once_only(monkeypatch) -> None:
    import httpx
    from openai import APITimeoutError

    backend = OpenAIBackend(models_cfg=_models_cfg(), api_key="sk-test", max_retries=3)
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", AsyncMock())
    calls = 0

    async def slow():
        nonlocal calls
        calls += 1
        raise APITimeoutError(request=httpx.Request("POST", "https://api.example.test/v1/responses"))

    with pytest.raises(APITimeoutError):
        await backend._with_retries(slow)
    assert calls == 2
