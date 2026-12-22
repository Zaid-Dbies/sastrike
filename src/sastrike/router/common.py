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
import math
import random
import re
import time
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
# "Too many requests" (HTTP 429). A plan's limit is counted per minute, so a pause has to be able to
# reach a minute: the quick retries above (about four seconds in all) can never outlast it.
# When the service does not say how long to wait, the pauses grow 5, 10, 20, 40, 60, 60... seconds.
RATE_LIMIT_FIRST_WAIT_S = 5.0
RATE_LIMIT_BACKOFF_CAP_S = 60.0
# The longest single pause, also when the service asks for more.
RATE_LIMIT_MAX_WAIT_S = 90.0
# Refused for this long with no answer in between, waiting is not helping (a daily quota is used up,
# or the plan does not include the model): give up, so the scan can end and be resumed later.
RATE_LIMIT_GIVE_UP_S = 300.0
RATE_LIMIT_STATUS = 429
# A single-shot call (`complete`) gets this many tries to produce an answer that passes validation.
ANSWER_ATTEMPTS = 2
# On models that think before answering, thinking counts against the output limit. A small limit
# (an agent that only needs a short answer) could be used up before any answer is written, so these
# models never get less than this. It is a ceiling, not a spend: only tokens produced are billed.
THINKING_MIN_OUTPUT_TOKENS = 16000


class ModelRefusedError(RuntimeError):
    """The provider declined to answer (a safety filter). `str(exc)` is safe to show the user."""


class NoAnswerError(RuntimeError):
    """The model did not give an answer in the required shape, after being told what was wrong with
    it. This is about one request: the unit of work that asked is lost, not the scan."""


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


def last_note(output: list[Any]) -> str:
    """What the backend wrote back to the model about its last answer ("" when it wrote nothing)."""
    for item in reversed(output):
        if isinstance(item, dict):
            return str(item.get("output") or item.get("content") or "")
    return ""


def _cost_of_both(a: Usage, b: Usage) -> float | None:
    """The reported cost of two usages together. When one of them used tokens and has no reported
    cost, the two have none: counting its share as nothing would show a call as cheaper than it
    was, so the caller counts the tokens at the price instead."""
    if a.cost_usd is not None and b.cost_usd is not None:
        return a.cost_usd + b.cost_usd
    for known, silent in ((a, b), (b, a)):
        if known.cost_usd is not None and not (silent.input_tokens or silent.output_tokens):
            return known.cost_usd
    return None


def add_usage(a: Usage, b: Usage) -> Usage:
    return Usage(
        input_tokens=a.input_tokens + b.input_tokens,
        output_tokens=a.output_tokens + b.output_tokens,
        cached_input_tokens=a.cached_input_tokens + b.cached_input_tokens,
        reasoning_tokens=a.reasoning_tokens + b.reasoning_tokens,
        cache_write_tokens=a.cache_write_tokens + b.cache_write_tokens,
        cost_usd=_cost_of_both(a, b),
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


class RateLimitGate:
    """One per backend, shared by every call it makes. When the service answers "too many requests",
    the gate closes for all of them: scan units running side by side would otherwise each keep
    sending into the same limit. It also knows how long the service has refused everything, which
    is what decides between waiting and giving up."""

    def __init__(
        self, *, give_up_after_s: float = RATE_LIMIT_GIVE_UP_S, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._give_up_after_s = give_up_after_s
        self._clock = clock
        self._open_at = 0.0
        self._refused_since: float | None = None  # the first refusal since the last answer

    async def wait(self) -> None:
        """Sleep until the gate opens. One sleep, not a loop: a call that wakes while another call
        has just closed the gate again is refused in its turn and comes back here."""
        delay = self._open_at - self._clock()
        if delay > 0:
            await asyncio.sleep(delay)

    def refused(self, wait_s: float) -> bool:
        """The service refused a call. Closes the gate for `wait_s` and returns True, or returns
        False when it has refused everything for too long to keep waiting."""
        now = self._clock()
        if self._refused_since is None:
            self._refused_since = now
        if now - self._refused_since >= self._give_up_after_s:
            return False
        self._open_at = max(self._open_at, now + wait_s)
        return True

    def answered(self) -> None:
        self._refused_since = None


_RETRY_DELAY = re.compile(r"^(\d+(?:\.\d+)?)s$")
_RETRY_DELAY_MAX_DEPTH = 6


def _seconds(text: object) -> float | None:
    if text is None:
        return None
    try:
        value = float(str(text))
    except ValueError:
        return None
    return value if math.isfinite(value) and value >= 0 else None


def _retry_delay(node: object, depth: int = 0) -> float | None:
    """Google's services state the wait in the error body: `"retryDelay": "34s"`, somewhere inside."""
    if depth > _RETRY_DELAY_MAX_DEPTH:
        return None
    if isinstance(node, dict):
        match = _RETRY_DELAY.match(str(node.get("retryDelay", "")).strip())
        if match:
            return float(match.group(1))
        children: list[object] = list(node.values())
    elif isinstance(node, list):
        children = node
    else:
        return None
    for child in children:
        found = _retry_delay(child, depth + 1)
        if found is not None:
            return found
    return None


def stated_wait_s(exc: BaseException) -> float | None:
    """How long the service asked us to wait before trying again, when it said."""
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is not None:
        millis = _seconds(headers.get("retry-after-ms"))
        if millis is not None:
            return millis / 1000.0
        seconds = _seconds(headers.get("retry-after"))
        if seconds is not None:
            return seconds
    return _retry_delay(getattr(exc, "body", None))


def _rate_limit_wait_s(exc: BaseException, refusals: int) -> float:
    stated = stated_wait_s(exc)
    if stated is None:
        stated = min(RATE_LIMIT_BACKOFF_CAP_S, RATE_LIMIT_FIRST_WAIT_S * (2 ** (refusals - 1)))
    # A little past the stated time, so the retry does not land on the limit's last instant.
    return min(RATE_LIMIT_MAX_WAIT_S, max(1.0, stated)) + random.uniform(0, 1.0)


def refuses_temperature(exc: Exception) -> bool:
    """Whether a "bad request" answer is the model refusing the `temperature` setting. The maker
    names the setting in `param`; a reseller in between passes the maker's message on as text."""
    return getattr(exc, "param", None) == "temperature" or "temperature" in str(exc).lower()


async def send_dropping_temperature(
    send: Callable[[dict[str, Any]], Awaitable[Any]],
    kwargs: dict[str, Any],
    *,
    refusing: set[str],
    bad_request: type[Exception],
    name: str,
) -> Any:
    """Send a request; when the model refuses the `temperature` setting, send it once more without.

    Some models (reasoning models, mainly) do not take the setting. The ones we know of are listed
    in `models.yaml` and never get it; this is for a model on no list. The model is added to
    `refusing`, which the caller keeps, so the rest of a scan does not pay for the refusal again."""
    try:
        return await send(kwargs)
    except bad_request as exc:
        if "temperature" not in kwargs or not refuses_temperature(exc):
            raise
        model = str(kwargs.get("model", ""))
        logger.info(f"{name}.temperature_not_accepted", model=model)
        refusing.add(model)
        return await send({k: v for k, v in kwargs.items() if k != "temperature"})


async def with_retries(
    fn: Callable[[], Awaitable[Any]],
    *,
    timeout_error: type[Exception],
    retryable: tuple[type[Exception], ...],
    status_error: type[Exception],
    max_retries: int = DEFAULT_MAX_RETRIES,
    gate: RateLimitGate | None = None,
    name: str = "backend",
) -> Any:
    """One policy for every backend: a timeout is tried once more; dropped connections and server
    errors are retried a few times with a short, growing pause; "too many requests" is waited out
    for as long as the service asks (see RateLimitGate), without using up those few retries;
    anything else is raised at once."""
    gate = gate or RateLimitGate()
    attempt = 0
    timeouts = 0
    refusals = 0
    while True:
        await gate.wait()
        try:
            result = await fn()
        except timeout_error as exc:
            timeouts += 1
            if timeouts > MAX_TIMEOUT_RETRIES:
                raise
            retryable_exc: Exception = exc
        except retryable as exc:
            retryable_exc = exc
        except status_error as exc:
            status = getattr(exc, "status_code", 0)
            if status < 500 and status != RATE_LIMIT_STATUS:
                raise
            retryable_exc = exc
        else:
            gate.answered()
            return result
        if getattr(retryable_exc, "status_code", None) == RATE_LIMIT_STATUS:
            refusals += 1
            wait_s = _rate_limit_wait_s(retryable_exc, refusals)
            if not gate.refused(wait_s):
                logger.warning(f"{name}.rate_limit_gave_up", refusals=refusals)
                raise retryable_exc
            logger.warning(f"{name}.rate_limited", refusals=refusals, wait_s=round(wait_s, 1))
            continue  # the pause itself is gate.wait(), at the top of the loop
        attempt += 1
        if attempt > max_retries:
            raise retryable_exc
        delay = min(8.0, 0.5 * (2 ** (attempt - 1))) + random.uniform(0, 0.25)
        logger.warning(f"{name}.retry", attempt=attempt, delay=round(delay, 3))
        await asyncio.sleep(delay)
