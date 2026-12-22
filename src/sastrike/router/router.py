"""ModelRouter — the only way agents reach a provider. See router/base.py for the frozen Protocol.

It is also the last wall before the network: every outgoing message and tool result goes
through `Redactor.redact_text` once more (the egress guard — it only re-checks what the redacted view
already produced; a hit means something upstream leaked, so the value is replaced AND counted in
telemetry and a `log` event), and every request must carry BOUNDARY_CLAUSE in its system prompt.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import time
from collections import Counter
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, TypeVar

from pydantic import BaseModel

from sastrike.agents.boundary import BOUNDARY_CLAUSE
from sastrike.config import ModelsConfig, RedactionConfig, Settings
from sastrike.contracts.events import EventKind
from sastrike.logging import get_logger
from sastrike.redaction.redactor import Redactor
from sastrike.router.base import (
    AgentModelConfig,
    ChatMessage,
    CompletionResult,
    ModelBackend,
    ToolSpec,
    Usage,
)
from sastrike.router.common import ANSWER_ATTEMPTS, NoAnswerError, add_usage, last_note
from sastrike.router.openai_backend import ConfigError, OpenAIBackend
from sastrike.router.pricing import charged_usd, usd_for
from sastrike.router.providers import ANTHROPIC_BASE_URL, UnknownProviderError, get_provider
from sastrike.router.tools import (
    ToolArgumentError,
    ToolHandler,
    parse_tool_arguments,
    validate_tool_arguments,
)

if TYPE_CHECKING:
    from sastrike.governor.budget import BudgetGovernor
    from sastrike.governor.telemetry import Telemetry
    from sastrike.orchestrator.bus import EventBus

logger = get_logger(__name__)

T = TypeVar("T", bound=BaseModel)

_ANSWER_NOW = "Your answer could not be read. Give your final answer now, in the required format, and nothing else."
_TOOLS_CLOSED = "The tools are closed: this call was not run. Give your final answer now."

CHARS_PER_TOKEN = 3.5
TOOL_CONCURRENCY = 4

BackendFactory = Callable[[str, dict], ModelBackend]


class RouterContractError(RuntimeError):
    """A request broke the router's contract: its system prompt does not carry BOUNDARY_CLAUSE."""


class ModelRouter:
    """Builds backends per provider, estimates+reserves+charges through the governor, and records
    telemetry for every call. Backends are cached per (provider, base_url) pair. `backend_factory`
    (provider, extra) -> backend replaces the real provider backends (egress preview, tests)."""

    def __init__(
        self,
        models_cfg: ModelsConfig,
        settings: Settings,
        telemetry: Telemetry,
        governor: BudgetGovernor,
        *,
        bus: EventBus | None = None,
        redaction_cfg: RedactionConfig | None = None,
        backend_factory: BackendFactory | None = None,
    ) -> None:
        self._models_cfg = models_cfg
        self._settings = settings
        self._telemetry = telemetry
        self._governor = governor
        self._bus = bus
        self._egress_redactor = Redactor(redaction_cfg or RedactionConfig())
        self._backend_factory = backend_factory
        self._backends: dict[str, ModelBackend] = {}
        self.egress_redactions_total = 0

    # -- egress guard -----------------------------------------------------------------------------

    @staticmethod
    def _check_contract(agent: str, messages: list[ChatMessage]) -> None:
        if not any(m.role == "system" and BOUNDARY_CLAUSE in m.content for m in messages):
            raise RouterContractError(
                f"agent {agent!r}: the system prompt must include BOUNDARY_CLAUSE (use compose_system_prompt)"
            )

    def _guard_text(self, text: str, kinds: Counter[str]) -> str:
        result = self._egress_redactor.redact_text(text)
        kinds.update(r.kind for r in result.redactions)
        return result.redacted_text

    def _guard_messages(self, messages: list[ChatMessage], kinds: Counter[str]) -> list[ChatMessage]:
        guarded = []
        for m in messages:
            content = self._guard_text(m.content, kinds)
            guarded.append(m if content == m.content else dataclasses.replace(m, content=content))
        return guarded

    def _report_egress(self, *, agent: str, phase: str, kinds: Counter[str]) -> dict[str, Any]:
        """Count this call's egress redactions; a non-zero count means an upstream leak — log it and
        emit a `log` event (kinds only, never values). Returns the SpendRecord.extra fields."""
        n = sum(kinds.values())
        self.egress_redactions_total += n
        kind_names = sorted(kinds)
        if n:
            logger.warning("router.egress_redactions", agent=agent, phase=phase, count=n, kinds=kind_names)
            if self._bus is not None:
                self._bus.emit(
                    EventKind.LOG, agent=agent, level="warning", event="egress.redaction", phase=phase,
                    message=f"egress guard redacted {n} value(s) the redacted view had not",
                    egress_redactions=n, kinds=kind_names,
                )
        return {"egress_redactions": n, "egress_kinds": kind_names}

    def config_for(self, agent: str) -> AgentModelConfig:
        entry = self._models_cfg.agents.get(agent)
        if entry is None:
            raise ConfigError(f"no model configured for agent {agent!r} in config/models.yaml")
        return entry.to_agent_config()

    async def complete(
        self,
        *,
        agent: str,
        phase: str,
        messages: list[ChatMessage],
        response_model: type[T],
        tools: list[ToolSpec] | None = None,
        seed: int | None = 0,
        cache_key: str | None = None,
    ) -> CompletionResult[T]:
        from sastrike.governor.telemetry import SpendRecord  # local import: avoid a hard import-time
        # dependency from router -> governor at module load (governor imports router.base only).

        self._check_contract(agent, messages)
        config = self.config_for(agent)
        backend = self._backend_for(config)
        price = self._models_cfg.price_of(config.model)
        kinds: Counter[str] = Counter()
        messages = self._guard_messages(messages, kinds)

        prompt_chars = sum(len(m.content) for m in messages)
        est_input_tokens = int(prompt_chars / CHARS_PER_TOKEN)
        est_usd = usd_for(
            Usage(input_tokens=est_input_tokens, output_tokens=config.max_output_tokens),
            price,
        )

        # BudgetPaused propagates from here untouched: the backend has not been called yet.
        reservation_id = self._governor.reserve(agent=agent, phase=phase, est_usd=est_usd)
        egress = self._report_egress(agent=agent, phase=phase, kinds=kinds)

        t0 = time.monotonic()
        try:
            result = await backend.complete(
                config=config,
                messages=messages,
                response_model=response_model,
                tools=tools,
                seed=seed,
                cache_key=cache_key,
            )
        except Exception:
            self._governor.release(reservation_id)
            raise
        latency_ms = int((time.monotonic() - t0) * 1000)

        actual_usd = charged_usd(result.usage, price)
        self._telemetry.record(
            SpendRecord(
                run_id=self._governor_run_id(),
                agent=agent,
                phase=phase,
                model=result.model,
                input_tokens=result.usage.input_tokens,
                cached_input_tokens=result.usage.cached_input_tokens,
                output_tokens=result.usage.output_tokens,
                reasoning_tokens=result.usage.reasoning_tokens,
                cache_write_tokens=result.usage.cache_write_tokens,
                usd=actual_usd,
                usd_source="service" if result.usage.cost_usd is not None else "price",
                price_snapshot=price,
                latency_ms=latency_ms,
                cache_key=cache_key,
                extra=egress,
            )
        )
        self._governor.charge(reservation_id, actual_usd=actual_usd, usage=result.usage, model=result.model)
        return result

    async def complete_with_tools(
        self,
        *,
        agent: str,
        phase: str,
        messages: list[ChatMessage],
        response_model: type[T],
        tools: list[ToolHandler],
        max_turns: int = 12,
        seed: int | None = 0,
        cache_key: str | None = None,
    ) -> CompletionResult[T]:
        """Tool-calling loop (Responses API function-calling). Every backend call — including the
        forced final one at `max_turns` — is a "turn": estimate -> governor.reserve -> backend call ->
        telemetry.record -> governor.charge, exactly like `complete()`. `tools` is dispatched by name;
        arguments are JSON-schema-validated against each ToolSpec before the handler runs; handler
        exceptions and invalid arguments both become a `{"error": ...}` tool result rather than
        aborting the loop.

        Once the turns are used up the tools are closed and the model has to answer. An answer that
        breaks the required shape goes back to it with the reason, `ANSWER_ATTEMPTS` times in all,
        as in `complete()`: before, one malformed last answer lost the whole unit of work.

        State carries forward as a single growing `input` list (raw SDK output items appended
        verbatim, plus our own `function_call_output` dicts) that is re-sent whole on every turn,
        rather than `previous_response_id` — simpler to unit test (no server-side state to fake) and
        keeps the whole turn history visible to BudgetPaused/telemetry inspection.
        """
        from sastrike.governor.telemetry import SpendRecord  # local import: see complete() above.

        del seed  # see complete(): the Responses API's parse() has no seed parameter.

        self._check_contract(agent, messages)
        config = self.config_for(agent)
        backend = self._backend_for(config)
        price = self._models_cfg.price_of(config.model)
        tool_specs = [t.spec for t in tools]
        handlers_by_name = {t.spec.name: t for t in tools}

        kinds: Counter[str] = Counter()  # egress redactions in what is new since the previous turn
        input_items: list[Any] = [backend._to_input_item(m) for m in self._guard_messages(messages, kinds)]
        total_usage = Usage(
            input_tokens=0, output_tokens=0, cached_input_tokens=0, reasoning_tokens=0, cache_write_tokens=0
        )
        tool_call_log: list[dict[str, Any]] = []

        turn = 0
        answers_refused = 0  # answers given after the tools were closed that could not be read
        while True:
            turn += 1
            forced_final = turn > max_turns
            tool_choice = "none" if forced_final else None

            prompt_chars = sum(len(json.dumps(item, default=str)) for item in input_items)
            est_input_tokens = int(prompt_chars / CHARS_PER_TOKEN)
            est_usd = usd_for(
                Usage(input_tokens=est_input_tokens, output_tokens=config.max_output_tokens), price
            )

            # BudgetPaused propagates from here untouched: the backend has not been called yet.
            reservation_id = self._governor.reserve(agent=agent, phase=phase, est_usd=est_usd)
            egress = self._report_egress(agent=agent, phase=phase, kinds=kinds)
            kinds = Counter()

            t0 = time.monotonic()
            try:
                response = await backend.complete_with_tools(
                    config=config,
                    input_items=input_items,
                    response_model=response_model,
                    tools=tool_specs,
                    tool_choice=tool_choice,
                    cache_key=cache_key,
                )
            except Exception:
                self._governor.release(reservation_id)
                raise
            latency_ms = int((time.monotonic() - t0) * 1000)

            usage = backend.usage_from_response(response)
            model_name = getattr(response, "model", config.model)
            actual_usd = charged_usd(usage, price)
            self._telemetry.record(
                SpendRecord(
                    run_id=self._governor_run_id(),
                    agent=agent,
                    phase=phase,
                    model=model_name,
                    input_tokens=usage.input_tokens,
                    cached_input_tokens=usage.cached_input_tokens,
                    output_tokens=usage.output_tokens,
                    reasoning_tokens=usage.reasoning_tokens,
                    cache_write_tokens=usage.cache_write_tokens,
                    usd=actual_usd,
                    usd_source="service" if usage.cost_usd is not None else "price",
                    price_snapshot=price,
                    latency_ms=latency_ms,
                    cache_key=cache_key,
                    extra=egress,
                )
            )
            self._governor.charge(reservation_id, actual_usd=actual_usd, usage=usage, model=model_name)
            total_usage = add_usage(total_usage, usage)

            output_items = list(getattr(response, "output", None) or [])
            input_items.extend(output_items)
            function_calls = [item for item in output_items if getattr(item, "type", None) == "function_call"]
            parsed = getattr(response, "output_parsed", None)

            if parsed is not None and not function_calls:
                return CompletionResult(
                    parsed=parsed, usage=total_usage, model=model_name, raw=response, tool_calls=tool_call_log
                )

            if forced_final:
                # The tools are closed, so this turn could only be the answer, and it could not be read.
                answers_refused += 1
                why = last_note(output_items)
                if answers_refused >= ANSWER_ATTEMPTS:
                    raise NoAnswerError(
                        f"agent {agent!r} did not return structured output after {max_turns} turns and "
                        f"{answers_refused} answers with the tools closed. Last answer: {why or 'could not be read'}"
                    )
                # A tool asked for although the tools are closed still needs its reply: a call left
                # without one makes the next request a conversation strict services refuse.
                replied = {item.get("call_id") for item in output_items if isinstance(item, dict)}
                input_items.extend(
                    {"type": "function_call_output", "call_id": call.call_id, "output": _TOOLS_CLOSED}
                    for call in function_calls
                    if call.call_id not in replied
                )
                if not why:
                    # This backend wrote nothing back: say it here, so the next try is not the same request.
                    input_items.append({"role": "user", "content": _ANSWER_NOW})
                continue

            if not function_calls:
                # No tool calls and no parsed output yet (a turn that produced plain text, say) -
                # keep looping; the turn counter still advances toward the forced-final call.
                continue

            results = await self._run_tool_calls(function_calls, handlers_by_name, tool_call_log)
            for call_id, result_str in results:
                output = self._guard_text(result_str, kinds)
                input_items.append({"type": "function_call_output", "call_id": call_id, "output": output})

    @staticmethod
    async def _run_tool_calls(
        function_calls: list[Any],
        handlers_by_name: dict[str, ToolHandler],
        tool_call_log: list[dict[str, Any]],
    ) -> list[tuple[str, str]]:
        semaphore = asyncio.Semaphore(TOOL_CONCURRENCY)

        async def _run_one(call: Any) -> tuple[str, str]:
            name = getattr(call, "name", "")
            call_id = getattr(call, "call_id", "")
            raw_arguments = getattr(call, "arguments", "{}")
            start = time.monotonic()
            logged_arguments: Any = raw_arguments

            async with semaphore:
                handler = handlers_by_name.get(name)
                if handler is None:
                    result_str = json.dumps({"error": f"unknown tool {name!r}"})
                else:
                    try:
                        args = parse_tool_arguments(raw_arguments)
                        validate_tool_arguments(handler.spec, args)
                    except ToolArgumentError as exc:
                        result_str = json.dumps({"error": f"invalid arguments: {exc}"})
                    else:
                        logged_arguments = args
                        try:
                            result_str = await handler.fn(args)
                        except Exception as exc:  # noqa: BLE001 - a handler crash must not crash the loop
                            result_str = json.dumps({"error": str(exc)})

            tool_call_log.append(
                {
                    "name": name,
                    "arguments": logged_arguments,
                    "result_chars": len(result_str),
                    "ms": (time.monotonic() - start) * 1000,
                }
            )
            return call_id, result_str

        return await asyncio.gather(*(_run_one(call) for call in function_calls))

    async def list_models(self, provider: str | None = None) -> list[str]:
        backend = self._build_backend_for_provider(provider or self._settings.provider_name(), extra={})
        return await backend.list_models()

    # -- backend construction ---------------------------------------------------------------------

    def _backend_for(self, config: AgentModelConfig) -> ModelBackend:
        base_url = config.extra.get("base_url") if config.provider == "local" else None
        cache_key = f"{config.provider}:{base_url or ''}"
        backend = self._backends.get(cache_key)
        if backend is None:
            backend = self._build_backend_for_provider(config.provider, extra=config.extra)
            self._backends[cache_key] = backend
        return backend

    def _build_backend_for_provider(self, provider: str, *, extra: dict) -> ModelBackend:
        if self._backend_factory is not None:
            return self._backend_factory(provider, extra)
        if provider == "local":
            base_url = extra.get("base_url") or self._settings.openai_base_url
            if not base_url:
                raise ConfigError(
                    "the 'local' backend requires a base_url: set it in config/models.yaml under "
                    "agents.<agent>.extra.base_url, or set OPENAI_BASE_URL in the environment/.env."
                )
            return OpenAIBackend(
                models_cfg=self._models_cfg,
                api_key=self._settings.openai_api_key or "local",
                base_url=base_url,
                name="local",
            )
        try:
            info = get_provider(provider)
        except UnknownProviderError as exc:
            raise ConfigError(str(exc)) from exc
        problem = self._models_cfg.model_problem()
        if problem:
            raise ConfigError(problem)
        api_key = self._settings.api_key_for(info.name)
        base_url = self._settings.base_url_for(info.name)
        if info.kind == "responses":
            return OpenAIBackend(models_cfg=self._models_cfg, api_key=api_key, base_url=base_url, name=info.name)
        if info.kind == "anthropic":
            from sastrike.router.anthropic_backend import AnthropicBackend

            # The address is stated outright: left out, the library would take one from the
            # ANTHROPIC_BASE_URL environment variable, and the consent screen would be wrong.
            return AnthropicBackend(models_cfg=self._models_cfg, api_key=api_key, base_url=ANTHROPIC_BASE_URL)
        from sastrike.router.chat_backend import ChatBackend

        return ChatBackend(
            models_cfg=self._models_cfg, api_key=api_key, base_url=base_url, name=info.name, key_env=info.key_env
        )

    def _governor_run_id(self) -> str:
        return getattr(self._governor, "run_id", "") or ""
