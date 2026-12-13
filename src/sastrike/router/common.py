"""Shared pieces for the backends that are not OpenAI's Responses API (Claude, and the Chat
Completions services).

`ModelRouter.complete_with_tools` keeps one growing list of conversation items and re-sends it every
turn. It only looks at four things on what a backend returns: `.output` (items it appends to that list
as they are), which of those have `type == "function_call"` (it runs them and appends a
`{"type": "function_call_output", "call_id", "output"}` dict for each), `.output_parsed` and `.model`.
So a backend is free to put its own item types in `.output`, and to add a ready-made reply of its own
(a correction for the model) after them: the router carries all of it into the next turn untouched.
"""

from __future__ import annotations

import asyncio
import copy
import json
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from sastrike.logging import get_logger
from sastrike.router.base import Usage

T = TypeVar("T", bound=BaseModel)

logger = get_logger(__name__)

DEFAULT_TIMEOUT_S = 600.0
DEFAULT_MAX_RETRIES = 3
MAX_TIMEOUT_RETRIES = 1
# A single-shot call (`complete`) gets this many tries to produce an answer that passes validation.
ANSWER_ATTEMPTS = 2
# On models that think before answering, thinking counts against the output limit. A small limit
# (an agent that only needs a short answer) could be used up before any answer is written, so these
# models never get less than this. It is a ceiling, not a spend: only tokens produced are billed.
THINKING_MIN_OUTPUT_TOKENS = 16000


class ModelRefusedError(RuntimeError):
    """The provider declined to answer (a safety filter). `str(exc)` is safe to show the user."""


@dataclass(frozen=True)
class FunctionCall:
    """A tool the model asked for, in the shape the router's loop reads."""

    name: str
    arguments: str
    call_id: str
    type: str = "function_call"


@dataclass(frozen=True)
class AssistantTurn:
    """What the model said in one turn, kept exactly as the provider needs it sent back."""

    payload: Any
    type: str = "assistant_turn"


@dataclass
class TurnResponse:
    output: list[Any]
    output_parsed: Any
    usage: Usage
    model: str
    raw: Any = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


def add_usage(a: Usage, b: Usage) -> Usage:
    return Usage(
        input_tokens=a.input_tokens + b.input_tokens,
        output_tokens=a.output_tokens + b.output_tokens,
        cached_input_tokens=a.cached_input_tokens + b.cached_input_tokens,
        reasoning_tokens=a.reasoning_tokens + b.reasoning_tokens,
        cache_write_tokens=a.cache_write_tokens + b.cache_write_tokens,
    )


_DROPPED_KEYS = frozenset({
    "title", "default", "examples", "additionalProperties", "minLength", "maxLength", "pattern", "format",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minItems", "maxItems",
    "uniqueItems", "$defs", "definitions", "$schema",
})


def portable_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """A JSON schema cut down to what every provider's tool calling accepts: references are written
    out in place and the keywords some services reject are dropped. The limits that are dropped here
    (lengths, ranges) are still enforced, by validating the answer after it arrives."""
    defs = {**schema.get("definitions", {}), **schema.get("$defs", {})}

    def walk(node: Any, seen: tuple[str, ...]) -> Any:
        if isinstance(node, list):
            return [walk(n, seen) for n in node]
        if not isinstance(node, dict):
            return node
        ref = node.get("$ref")
        if isinstance(ref, str):
            name = ref.rsplit("/", 1)[-1]
            if name in seen or name not in defs:
                return {"type": "object"}  # a schema that refers to itself cannot be written out
            merged = {**copy.deepcopy(defs[name]), **{k: v for k, v in node.items() if k != "$ref"}}
            return walk(merged, (*seen, name))
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key == "properties" and isinstance(value, dict):
                out[key] = {name: walk(sub, seen) for name, sub in value.items()}
            elif key not in _DROPPED_KEYS:
                out[key] = walk(value, seen)
        return out

    return walk(schema, ())


def parse_answer[A: BaseModel](text: str, response_model: type[A]) -> tuple[A | None, str]:
    """(answer, "") when `text` is JSON that passes the model's validation, else (None, why)."""
    body = (text or "").strip()
    if body.startswith("```"):
        body = body.split("\n", 1)[1] if "\n" in body else ""
        body = body.rsplit("```", 1)[0].strip()
    if not body:
        return None, "the answer was empty"
    try:
        return response_model.model_validate_json(body), ""
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or '(root)'}: {err['msg']}" for err in exc.errors()[:8]
        )
        return None, problems or "the answer did not match the required format"


def tool_arguments_json(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value if value is not None else {})


async def with_retries(
    fn: Callable[[], Awaitable[Any]],
    *,
    timeout_error: type[Exception],
    retryable: tuple[type[Exception], ...],
    status_error: type[Exception],
    max_retries: int = DEFAULT_MAX_RETRIES,
    name: str = "backend",
) -> Any:
    """Same policy as the OpenAI backend: a timeout is tried once more, rate limits / dropped
    connections / server errors are retried with a growing pause, anything else is raised at once."""
    attempt = 0
    timeouts = 0
    while True:
        try:
            return await fn()
        except timeout_error as exc:
            timeouts += 1
            if timeouts > MAX_TIMEOUT_RETRIES:
                raise
            retryable_exc: Exception = exc
        except retryable as exc:
            retryable_exc = exc
        except status_error as exc:
            if getattr(exc, "status_code", 0) < 500:
                raise
            retryable_exc = exc
        attempt += 1
        if attempt > max_retries:
            raise retryable_exc
        delay = min(8.0, 0.5 * (2 ** (attempt - 1))) + random.uniform(0, 0.25)
        logger.warning(f"{name}.retry", attempt=attempt, delay=round(delay, 3))
        await asyncio.sleep(delay)
