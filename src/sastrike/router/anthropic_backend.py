"""Claude backend: Anthropic's Messages API through the official `anthropic` library.

The answer's shape is fixed with `output_config.format` (structured outputs), not a forced tool call:
the current Claude models reject forced tool use. Thinking is left to the model (adaptive is its
default; these models also reject `temperature`, so it is never sent), and its depth follows the
agent's `reasoning_effort`. The whole conversation is re-sent every turn of a tool loop, so prompt
caching is switched on for every request.

A scanner shows the model vulnerable code, which Claude's safety filters can decline. Where the model
supports it, the request asks the API to hand a declined request to a fallback model in the same
call (`fallbacks: "default"`); set `extra: {fallbacks: false}` on an agent in models.yaml to turn that
off. A refusal that still comes back is raised as `ModelRefusedError`.
"""

from __future__ import annotations

from typing import Any, TypeVar

import anthropic
from pydantic import BaseModel

from sastrike.config import ModelsConfig
from sastrike.router.base import AgentModelConfig, ChatMessage, CompletionResult, ToolSpec, Usage
from sastrike.router.common import (
    ANSWER_ATTEMPTS,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_S,
    THINKING_MIN_OUTPUT_TOKENS,
    AssistantTurn,
    FunctionCall,
    ModelRefusedError,
    NoAnswerError,
    RateLimitGate,
    TurnResponse,
    add_usage,
    parse_answer,
    tool_arguments_json,
    with_retries,
)
from sastrike.router.openai_backend import ConfigError

T = TypeVar("T", bound=BaseModel)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Models that accept the server-side `fallbacks` parameter.
FALLBACK_MODELS = frozenset({"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"})
# Older models that do not take `output_config.effort`.
_NO_EFFORT_PREFIXES = ("claude-haiku-4-5", "claude-sonnet-4-5", "claude-3")
_EFFORTS = {"minimal": "low", "low": "low", "medium": "medium", "high": "high", "xhigh": "xhigh", "max": "max"}


class AnthropicBackend:
    name = "anthropic"

    def __init__(
        self,
        *,
        models_cfg: ModelsConfig,
        api_key: str | None,
        base_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        if not api_key:
            raise ConfigError(
                "ANTHROPIC_API_KEY is not set. Add your Claude key in Setup, or put ANTHROPIC_API_KEY in .env."
            )
        self._models_cfg = models_cfg
        self._max_retries = max_retries
        self._gate = RateLimitGate()
        # max_retries=0: retries happen in one place (with_retries), as in the OpenAI backend.
        self._client = anthropic.AsyncAnthropic(api_key=api_key, base_url=base_url, timeout=timeout, max_retries=0)

    # -- the two entry points the router uses ------------------------------------------------------

    async def complete(
        self,
        *,
        config: AgentModelConfig,
        messages: list[ChatMessage],
        response_model: type[T],
        tools: list[ToolSpec] | None = None,
        seed: int | None = None,
        cache_key: str | None = None,
    ) -> CompletionResult[T]:
        del seed, tools, cache_key  # no seed in the Messages API; a single-shot call takes no tools
        items: list[Any] = [self._to_input_item(m) for m in messages]
        usage = Usage(input_tokens=0, output_tokens=0)
        why = ""
        for _ in range(ANSWER_ATTEMPTS):
            turn = await self.complete_with_tools(config=config, input_items=items, response_model=response_model, tools=[])
            usage = add_usage(usage, turn.usage)
            if turn.output_parsed is not None:
                return CompletionResult(parsed=turn.output_parsed, usage=usage, model=turn.model, raw=turn.raw)
            items.extend(turn.output)
            why = _last_text(turn.output)
        raise NoAnswerError(f"Claude did not return an answer in the required format. {why}".strip())

    async def complete_with_tools(
        self,
        *,
        config: AgentModelConfig,
        input_items: list[Any],
        response_model: type[T],
        tools: list[ToolSpec],
        tool_choice: str | None = None,
        cache_key: str | None = None,
    ) -> TurnResponse:
        """One turn. `input_items` is the whole conversation so far (see router/common.py)."""
        del cache_key  # caching here is by content, not by key
        kwargs, beta = self._build_kwargs(config, input_items, response_model, tools, tool_choice)

        async def _call() -> Any:
            return await self._send(kwargs, beta=beta)

        message = await with_retries(
            _call,
            timeout_error=anthropic.APITimeoutError,
            retryable=(anthropic.RateLimitError, anthropic.APIConnectionError),
            status_error=anthropic.APIStatusError,
            max_retries=self._max_retries,
            gate=self._gate,
            name="anthropic_backend",
        )
        return self._read(message, config, response_model)

    async def list_models(self) -> list[str]:
        return [m.id async for m in self._client.models.list()]

    @staticmethod
    def _to_input_item(message: ChatMessage) -> dict[str, Any]:
        if message.role == "tool":
            return {"role": "user", "content": f"[tool result: {message.name or 'tool'}]\n{message.content}"}
        return {"role": message.role, "content": message.content}

    @staticmethod
    def usage_from_response(response: Any) -> Usage:
        return response.usage

    # -- request ----------------------------------------------------------------------------------

    async def _send(self, kwargs: dict[str, Any], *, beta: bool) -> Any:
        """Streamed, so a long answer cannot hit an idle timeout; the caller only wants the whole message."""
        api = self._client.beta.messages if beta else self._client.messages
        async with api.stream(**kwargs) as stream:
            return await stream.get_final_message()

    def _build_kwargs(
        self,
        config: AgentModelConfig,
        input_items: list[Any],
        response_model: type,
        tools: list[ToolSpec],
        tool_choice: str | None,
    ) -> tuple[dict[str, Any], bool]:
        system, messages = _conversation(input_items)
        output_config: dict[str, Any] = {
            "format": {"type": "json_schema", "schema": anthropic.transform_schema(response_model)}
        }
        effort = _EFFORTS.get((config.reasoning_effort or "").lower())
        if effort and not config.model.startswith(_NO_EFFORT_PREFIXES):
            output_config["effort"] = effort
        kwargs: dict[str, Any] = {
            "model": config.model,
            "max_tokens": max(config.max_output_tokens, THINKING_MIN_OUTPUT_TOKENS),
            "messages": messages,
            "output_config": output_config,
            "cache_control": {"type": "ephemeral"},
        }
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools
            ]
            if tool_choice == "none":
                kwargs["tool_choice"] = {"type": "none"}
        beta = config.model in FALLBACK_MODELS and config.extra.get("fallbacks", True) is not False
        if beta:
            kwargs["betas"] = [FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
        return kwargs, beta

    # -- response ---------------------------------------------------------------------------------

    def _read(self, message: Any, config: AgentModelConfig, response_model: type[T]) -> TurnResponse:
        content = list(getattr(message, "content", None) or [])
        stop_reason = getattr(message, "stop_reason", None)
        usage = _usage(getattr(message, "usage", None))
        model = getattr(message, "model", None) or config.model
        if stop_reason == "refusal":
            details = getattr(message, "stop_details", None)
            category = getattr(details, "category", None)
            raise ModelRefusedError(
                "Claude declined this request" + (f" (category: {category})" if category else "") + "."
            )

        output: list[Any] = [AssistantTurn(payload=content)] if content else []
        calls = [b for b in content if getattr(b, "type", None) == "tool_use"]
        if calls:
            output.extend(
                FunctionCall(name=b.name, arguments=tool_arguments_json(b.input), call_id=b.id) for b in calls
            )
            return TurnResponse(output=output, output_parsed=None, usage=usage, model=model, raw=message)

        text = "".join(getattr(b, "text", "") or "" for b in content if getattr(b, "type", None) == "text")
        parsed, why = parse_answer(text, response_model)
        if parsed is None:
            if stop_reason == "max_tokens":
                why = "the answer was cut off before it finished; send a shorter one"
            output.append({"role": "user", "content": f"That answer was not accepted: {why}. Send the corrected answer."})
        return TurnResponse(output=output, output_parsed=parsed, usage=usage, model=model, raw=message)


def _usage(usage: Any) -> Usage:
    """Claude counts cached and newly cached text apart from `input_tokens`; the router's `Usage`
    wants the total, with the cached part as a subset (see router/pricing.py)."""
    plain = getattr(usage, "input_tokens", 0) or 0
    read = getattr(usage, "cache_read_input_tokens", 0) or 0
    written = getattr(usage, "cache_creation_input_tokens", 0) or 0
    return Usage(
        input_tokens=plain + read + written,
        output_tokens=getattr(usage, "output_tokens", 0) or 0,
        cached_input_tokens=read,
        cache_write_tokens=written,
    )


def _conversation(input_items: list[Any]) -> tuple[str, list[dict[str, Any]]]:
    """The router's item list as (system text, Messages API messages). Tool results that follow one
    assistant turn go back together in a single user message, as the API expects."""
    system: list[str] = []
    messages: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    def flush() -> None:
        if results:
            messages.append({"role": "user", "content": list(results)})
            results.clear()

    for item in input_items:
        if isinstance(item, AssistantTurn):
            flush()
            messages.append({"role": "assistant", "content": item.payload})
        elif isinstance(item, FunctionCall):
            continue  # already inside the assistant turn it came with
        elif isinstance(item, dict) and item.get("type") == "function_call_output":
            results.append({"type": "tool_result", "tool_use_id": item.get("call_id", ""), "content": str(item.get("output", ""))})
        elif isinstance(item, dict) and "role" in item:
            content = str(item.get("content", ""))
            if item["role"] == "system" and not messages and not results:
                system.append(content)
                continue
            flush()
            messages.append({"role": "assistant" if item["role"] == "assistant" else "user", "content": content})
    flush()
    if not messages:
        messages.append({"role": "user", "content": "Begin."})
    return "\n\n".join(system), messages


def _last_text(output: list[Any]) -> str:
    for item in reversed(output):
        if isinstance(item, dict) and item.get("role") == "user":
            return str(item.get("content", ""))
    return ""
