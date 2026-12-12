"""OpenAI backend for the ModelBackend protocol (router/base.py, frozen).

Uses the official `openai` AsyncOpenAI client and prefers the Responses API's structured-output
helper (`client.responses.parse(..., text_format=response_model)`), which — as of the installed SDK
(openai>=1.50, verified against 3.16.2 in this environment) — accepts a pydantic model directly for
`text_format` and returns a `ParsedResponse` with `.output_parsed` already validated. That is strictly
cleaner than the `chat.completions.parse` fallback (no manual tool-schema wrapping, native `reasoning=`
support), so no fallback path is implemented; if a future SDK version breaks `text_format`, switch to
`chat.completions.parse(..., response_format=response_model)` here.

`complete_with_tools` is the single-turn primitive for the tool-calling loop: one `responses.parse`
call given the CURRENT running `input` list (a mix of plain dicts and raw SDK output items — see
router.router.ModelRouter.complete_with_tools) and the tool specs, returning the raw response object
unmodified. The multi-turn loop itself — inspecting `.output` for `function_call` items, dispatching
ToolHandlers, appending `function_call_output` items, deciding when to stop, and the per-turn
governor/telemetry accounting — lives in ModelRouter.complete_with_tools, because only the router has
the BudgetGovernor and Telemetry instances; this backend stays a thin, governor-agnostic provider
adapter, consistent with `complete()`.
"""

from __future__ import annotations

import asyncio
import random
from typing import Any, TypeVar

from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    RateLimitError,
)
from pydantic import BaseModel

from sastrike.config import ModelsConfig
from sastrike.logging import get_logger
from sastrike.router.base import (
    AgentModelConfig,
    ChatMessage,
    CompletionResult,
    ToolSpec,
    Usage,
)

T = TypeVar("T", bound=BaseModel)

logger = get_logger(__name__)

# A high-effort reasoning call over a large slice can take several minutes before the first byte comes
# back. A short timeout abandons a call the provider may still finish (and bill) and starts it again.
DEFAULT_TIMEOUT_S = 600.0
DEFAULT_MAX_RETRIES = 3
# A call that timed out once will most likely time out again; one more try, then report the failure.
MAX_TIMEOUT_RETRIES = 1


class ConfigError(Exception):
    """Raised when the backend cannot be constructed because required configuration is missing."""


class OpenAIBackend:
    """One instance per (provider, base_url). Also used for the 'local' provider (OpenAI-compatible
    server, e.g. Ollama/vLLM) — same adapter, different base_url."""

    def __init__(
        self,
        *,
        models_cfg: ModelsConfig,
        api_key: str | None,
        base_url: str | None = None,
        name: str = "openai",
        timeout: float = DEFAULT_TIMEOUT_S,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        if not api_key:
            raise ConfigError(
                "OPENAI_API_KEY is not set. Set it in your shell environment, or copy "
                ".env.example to .env and fill in OPENAI_API_KEY."
            )
        self.name = name
        self._models_cfg = models_cfg
        self._max_retries = max_retries
        # max_retries=0: retries happen in one place (_with_retries). The SDK's own default of two
        # more tries per call would multiply with ours.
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
        # NOTE: the Responses API's `parse()` has no `seed` parameter (unlike chat.completions), so a
        # caller-supplied seed cannot be forwarded here. Determinism instead comes from temperature=0.
        del seed
        kwargs = self._build_kwargs(config, messages, response_model, tools)
        if cache_key:
            kwargs["prompt_cache_key"] = cache_key

        async def _call() -> Any:
            return await self._client.responses.parse(**kwargs)

        response = await self._with_retries(_call)

        return CompletionResult(
            parsed=response.output_parsed,
            usage=self.usage_from_response(response),
            model=getattr(response, "model", config.model),
            raw=response,
        )

    async def list_models(self) -> list[str]:
        models: list[str] = []
        async for m in self._client.models.list():
            models.append(m.id)
        return models

    async def complete_with_tools(
        self,
        *,
        config: AgentModelConfig,
        input_items: list[Any],
        response_model: type[T],
        tools: list[ToolSpec],
        tool_choice: str | None = None,
        cache_key: str | None = None,
    ) -> Any:
        """One Responses API turn for the tool-calling loop. `input_items` is the FULL running input
        (already includes prior turns' output items and `function_call_output`s — the caller owns
        that state). Returns the raw `ParsedResponse`; the caller reads `.output`, `.output_parsed`
        and `.usage` (see `usage_from_response` for the latter)."""
        kwargs = self._build_common_kwargs(config, response_model)
        kwargs["input"] = input_items
        kwargs["tools"] = [self._to_tool(t) for t in tools]
        if tool_choice is not None:
            kwargs["tool_choice"] = tool_choice
        if cache_key:
            kwargs["prompt_cache_key"] = cache_key

        async def _call() -> Any:
            return await self._client.responses.parse(**kwargs)

        return await self._with_retries(_call)

    @staticmethod
    def usage_from_response(response: Any) -> Usage:
        usage = getattr(response, "usage", None)
        input_tokens = getattr(usage, "input_tokens", 0) or 0
        output_tokens = getattr(usage, "output_tokens", 0) or 0
        cached_input_tokens = 0
        cache_write_tokens = 0
        reasoning_tokens = 0
        details_in = getattr(usage, "input_tokens_details", None)
        if details_in is not None:
            cached_input_tokens = getattr(details_in, "cached_tokens", 0) or 0
            # Diagnostic only (gpt-5.5 has no write surcharge). Absent on SDKs/models that don't report it.
            cache_write_tokens = getattr(details_in, "cache_write_tokens", 0) or 0
        details_out = getattr(usage, "output_tokens_details", None)
        if details_out is not None:
            reasoning_tokens = getattr(details_out, "reasoning_tokens", 0) or 0
        return Usage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_input_tokens=cached_input_tokens,
            reasoning_tokens=reasoning_tokens,
            cache_write_tokens=cache_write_tokens,
        )

    # -- kwargs construction --------------------------------------------------------------------

    def _build_common_kwargs(self, config: AgentModelConfig, response_model: type) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": config.model,
            "text_format": response_model,
            "max_output_tokens": config.max_output_tokens,
        }
        if self._models_cfg.supports_temperature(config.model) and config.temperature is not None:
            kwargs["temperature"] = config.temperature
        if self._models_cfg.is_reasoning(config.model) and config.reasoning_effort:
            kwargs["reasoning"] = {"effort": config.reasoning_effort}
        return kwargs

    def _build_kwargs(
        self,
        config: AgentModelConfig,
        messages: list[ChatMessage],
        response_model: type,
        tools: list[ToolSpec] | None,
    ) -> dict[str, Any]:
        kwargs = self._build_common_kwargs(config, response_model)
        kwargs["input"] = [self._to_input_item(m) for m in messages]
        if tools:
            kwargs["tools"] = [self._to_tool(t) for t in tools]
        return kwargs

    @staticmethod
    def _to_input_item(message: ChatMessage) -> dict[str, Any]:
        if message.role == "tool":
            # The Responses API's easy-input role literal has no generic 'tool' role; no agent
            # sends tool-role messages yet (NoopAgents make no model calls), so this is a pragmatic
            # fallback rather than a full function_call_output round-trip.
            label = message.name or "tool"
            return {"role": "user", "content": f"[tool result: {label}]\n{message.content}"}
        return {"role": message.role, "content": message.content}

    @staticmethod
    def _to_tool(tool: ToolSpec) -> dict[str, Any]:
        return {
            "type": "function",
            "name": tool.name,
            "description": tool.description,
            "parameters": tool.parameters,
            "strict": True,
        }

    # -- retries ---------------------------------------------------------------------------------

    async def _with_retries(self, fn: Any) -> Any:
        attempt = 0
        timeouts = 0
        while True:
            try:
                return await fn()
            except APITimeoutError as exc:
                timeouts += 1
                if timeouts > MAX_TIMEOUT_RETRIES:
                    raise
                retryable_exc: Exception = exc
            except (RateLimitError, APIConnectionError) as exc:
                retryable_exc = exc
            except APIStatusError as exc:
                if exc.status_code < 500:
                    raise
                retryable_exc = exc
            attempt += 1
            if attempt > self._max_retries:
                raise retryable_exc
            delay = min(8.0, 0.5 * (2 ** (attempt - 1))) + random.uniform(0, 0.25)
            logger.warning("openai_backend.retry", attempt=attempt, delay=round(delay, 3))
            await asyncio.sleep(delay)
