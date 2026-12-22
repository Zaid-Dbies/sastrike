"""Backend for every service that speaks the Chat Completions format: Gemini (through Google's
OpenAI-compatible address), OpenRouter, Groq, DeepSeek, Mistral, xAI, and any other compatible server
or local model.

These services differ in how well they can force an answer into a JSON shape, but nearly all of them
can call tools. So the answer is asked for as a call to one extra tool, `submit_result`, whose
arguments are the answer; it is then validated here. An answer that fails validation is handed back
to the model with the reason, and it tries again on the next turn.
"""

from __future__ import annotations

import math
from typing import Any, TypeVar

from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    BadRequestError,
    RateLimitError,
)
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
    last_note,
    parse_answer,
    portable_schema,
    send_dropping_temperature,
    tool_arguments_json,
    with_retries,
)
from sastrike.router.openai_backend import ConfigError

T = TypeVar("T", bound=BaseModel)

SUBMIT_TOOL = "submit_result"
SUBMIT_NUDGE = (
    f"\n\nWhen you have your final answer, call the `{SUBMIT_TOOL}` tool exactly once with it. "
    "Do not write the final answer as plain text."
)
# Services known to take `reasoning_effort` on this endpoint.
_REASONING_EFFORT_PROVIDERS = frozenset({"gemini"})
# Services whose current models always think, with thinking counted against the output limit.
_THINKING_PROVIDERS = frozenset({"gemini"})
# Services that say in every answer what the call cost. A `cost` field from any other service is not
# read: nothing says it means the same.
_COST_REPORTING_PROVIDERS = frozenset({"openrouter"})


class ChatBackend:
    def __init__(
        self,
        *,
        models_cfg: ModelsConfig,
        api_key: str | None,
        base_url: str | None,
        name: str,
        key_env: str = "the API key",
        timeout: float = DEFAULT_TIMEOUT_S,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        if not api_key:
            raise ConfigError(f"{key_env} is not set. Add the key in Setup, or put {key_env} in .env.")
        if not base_url:
            raise ConfigError(
                f"the {name!r} provider needs an address: set OPENAI_BASE_URL in .env to the service's "
                "OpenAI-compatible address (for example http://localhost:11434/v1)."
            )
        self.name = name
        self._models_cfg = models_cfg
        self._max_retries = max_retries
        self._gate = RateLimitGate()
        # Models that turned out to refuse `temperature`: it is not sent to them again.
        self._no_temperature: set[str] = set()
        self._client = AsyncOpenAI(api_key=api_key, base_url=base_url, timeout=timeout, max_retries=0)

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
        del seed, tools, cache_key
        items: list[Any] = [self._to_input_item(m) for m in messages]
        usage = Usage(input_tokens=0, output_tokens=0)
        why = ""
        for _ in range(ANSWER_ATTEMPTS):
            turn = await self.complete_with_tools(
                config=config, input_items=items, response_model=response_model, tools=[], tool_choice="none"
            )
            usage = add_usage(usage, turn.usage)
            if turn.output_parsed is not None:
                return CompletionResult(parsed=turn.output_parsed, usage=usage, model=turn.model, raw=turn.raw)
            items.extend(turn.output)
            why = last_note(turn.output)
        raise NoAnswerError(f"the model did not return an answer in the required format. {why}".strip())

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
        """One turn. `tool_choice="none"` is the router's "no more tools, answer now": only
        `submit_result` is offered and the model is told to call it."""
        del cache_key
        kwargs = self._build_kwargs(config, input_items, response_model, tools, final=tool_choice == "none")
        response = await send_dropping_temperature(
            self._send, kwargs, refusing=self._no_temperature, bad_request=BadRequestError, name="chat_backend"
        )
        return self._read(response, config, response_model)

    async def _send(self, kwargs: dict[str, Any]) -> Any:
        async def _call() -> Any:
            return await self._client.chat.completions.create(**kwargs)

        return await with_retries(
            _call,
            timeout_error=APITimeoutError,
            retryable=(RateLimitError, APIConnectionError),
            status_error=APIStatusError,
            max_retries=self._max_retries,
            gate=self._gate,
            name="chat_backend",
        )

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

    def _build_kwargs(
        self,
        config: AgentModelConfig,
        input_items: list[Any],
        response_model: type,
        tools: list[ToolSpec],
        *,
        final: bool,
    ) -> dict[str, Any]:
        submit = _function_tool(
            SUBMIT_TOOL,
            "Give your final answer. Call this exactly once, when you are done.",
            portable_schema(response_model.model_json_schema()),
        )
        offered = [] if final else [_function_tool(t.name, t.description, portable_schema(t.parameters)) for t in tools]
        kwargs: dict[str, Any] = {
            "model": config.model,
            "messages": _conversation(input_items),
            "tools": [*offered, submit],
            "tool_choice": {"type": "function", "function": {"name": SUBMIT_TOOL}} if final else "auto",
            "max_tokens": max(config.max_output_tokens, THINKING_MIN_OUTPUT_TOKENS) if self.name in _THINKING_PROVIDERS else config.max_output_tokens,
        }
        if (
            config.temperature is not None
            and self._models_cfg.supports_temperature(config.model)
            and config.model not in self._no_temperature
        ):
            kwargs["temperature"] = config.temperature
        if config.reasoning_effort and self.name in _REASONING_EFFORT_PROVIDERS:
            kwargs["reasoning_effort"] = config.reasoning_effort
        return kwargs

    # -- response ---------------------------------------------------------------------------------

    def _read(self, response: Any, config: AgentModelConfig, response_model: type[T]) -> TurnResponse:
        usage = _usage(getattr(response, "usage", None), reports_cost=self.name in _COST_REPORTING_PROVIDERS)
        model = getattr(response, "model", None) or config.model
        choices = getattr(response, "choices", None) or []
        if not choices:
            raise NoAnswerError("the model service returned no answer")
        choice = choices[0]
        if getattr(choice, "finish_reason", None) == "content_filter":
            raise ModelRefusedError("The model service declined this request (content filter).")
        message = choice.message
        calls = list(getattr(message, "tool_calls", None) or [])
        text = getattr(message, "content", None)
        text = text if isinstance(text, str) else ""

        turn_calls: list[dict[str, Any]] = []
        for i, call in enumerate(calls):
            raw = call.model_dump(exclude_none=True) if hasattr(call, "model_dump") else dict(call)
            raw.setdefault("type", "function")
            raw["id"] = raw.get("id") or f"call_{i}"
            fn = raw.setdefault("function", {})
            fn["arguments"] = tool_arguments_json(fn.get("arguments"))
            turn_calls.append(raw)
        payload: dict[str, Any] = {"role": "assistant"}
        if turn_calls:
            payload["tool_calls"] = turn_calls
            if text:
                payload["content"] = text
        else:
            payload["content"] = text
        output: list[Any] = [AssistantTurn(payload=payload)]

        submits = [c for c in turn_calls if c["function"].get("name") == SUBMIT_TOOL]
        others = [c for c in turn_calls if c["function"].get("name") != SUBMIT_TOOL]
        parsed: T | None = None
        if others:
            output.extend(
                FunctionCall(name=c["function"].get("name", ""), arguments=c["function"]["arguments"], call_id=c["id"])
                for c in others
            )
            output.extend(
                _tool_reply(c["id"], f"Not accepted yet: wait for your other tool calls, then call {SUBMIT_TOOL} again.")
                for c in submits
            )
        elif submits:
            parsed, why = parse_answer(submits[0]["function"]["arguments"], response_model)
            note = "accepted" if parsed is not None else f"That answer was not accepted: {why}. Call {SUBMIT_TOOL} again with the corrected answer."
            output.extend(_tool_reply(c["id"], note if i == 0 else "ignored: one answer only") for i, c in enumerate(submits))
        else:
            parsed, why = parse_answer(text, response_model)
            if parsed is None:
                if getattr(choice, "finish_reason", None) == "length":
                    why = "the answer was cut off before it finished"
                output.append({"role": "user", "content": f"Call the `{SUBMIT_TOOL}` tool with your final answer ({why})."})
        return TurnResponse(output=output, output_parsed=parsed, usage=usage, model=model, raw=response)


def _function_tool(name: str, description: str, parameters: dict[str, Any]) -> dict[str, Any]:
    return {"type": "function", "function": {"name": name, "description": description, "parameters": parameters}}


def _tool_reply(call_id: str, text: str) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call_id, "output": text}


def _amount(value: Any) -> float | None:
    """A reported cost as dollars, or None when it is not a plain amount."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if math.isfinite(value) and value >= 0 else None


def _reported_cost(usage: Any) -> float | None:
    """What OpenRouter says the call cost: `usage.cost`, the amount taken from the account (its
    credits are US dollars). With the user's own provider key that amount is only OpenRouter's fee,
    and the provider's charge is reported next to it as `cost_details.upstream_inference_cost`."""
    cost = _amount(getattr(usage, "cost", None))
    if cost is None:
        return None
    # A field the library has no type for arrives as a plain dict.
    details = getattr(usage, "cost_details", None)
    raw = details.get("upstream_inference_cost") if isinstance(details, dict) else getattr(details, "upstream_inference_cost", None)
    return cost + (_amount(raw) or 0.0)


def _usage(usage: Any, *, reports_cost: bool = False) -> Usage:
    details_in = getattr(usage, "prompt_tokens_details", None)
    details_out = getattr(usage, "completion_tokens_details", None)
    return Usage(
        input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
        output_tokens=getattr(usage, "completion_tokens", 0) or 0,
        cached_input_tokens=getattr(details_in, "cached_tokens", 0) or 0,
        reasoning_tokens=getattr(details_out, "reasoning_tokens", 0) or 0,
        cost_usd=_reported_cost(usage) if reports_cost else None,
    )


def _conversation(input_items: list[Any]) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    nudged = False
    for item in input_items:
        if isinstance(item, AssistantTurn):
            messages.append(item.payload)
        elif isinstance(item, FunctionCall):
            continue
        elif isinstance(item, dict) and item.get("type") == "function_call_output":
            messages.append({"role": "tool", "tool_call_id": item.get("call_id", ""), "content": str(item.get("output", ""))})
        elif isinstance(item, dict) and "role" in item:
            content = str(item.get("content", ""))
            if item["role"] == "system" and not nudged:
                content += SUBMIT_NUDGE
                nudged = True
            messages.append({"role": item["role"], "content": content})
    if not nudged:
        messages.insert(0, {"role": "system", "content": SUBMIT_NUDGE.strip()})
    if not any(m["role"] == "user" for m in messages):
        messages.append({"role": "user", "content": "Begin."})
    return messages

