"""What a backend does when the model service answers "too many requests" (HTTP 429).

A free plan allows a set number of requests per minute. Retrying three times inside four seconds, as
the code once did, could never outlast that: nearly every AI-SAST unit of a 1,230-file scan failed and
the scan ended as failed. A refused call now waits as long as the service asks (or long enough for a
per-minute limit to reset), the other calls on the same backend wait with it, and it gives up only
when the service has refused everything for several minutes (a daily quota that waiting cannot fix).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import httpx2
import pytest
from openai import APIConnectionError, APIStatusError, APITimeoutError, RateLimitError

from sastrike.router.common import (
    RATE_LIMIT_GIVE_UP_S,
    RATE_LIMIT_MAX_WAIT_S,
    RateLimitGate,
    with_retries,
)

URL = "https://example.test/v1/chat/completions"


class FakeTime:
    """A clock that only moves when something sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.slept.append(delay)
        self.now += delay


class Service:
    """Stands in for one request to the model service: plays back its outcomes in order."""

    def __init__(self, outcomes: Sequence[Any], time: FakeTime) -> None:
        self._outcomes = list(outcomes)
        self._time = time
        self.called_at: list[float] = []

    async def __call__(self) -> Any:
        self.called_at.append(self._time.now)
        outcome = self._outcomes.pop(0) if len(self._outcomes) > 1 else self._outcomes[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def refusal(*, headers: dict[str, str] | None = None, body: object | None = None) -> RateLimitError:
    response = httpx2.Response(429, headers=headers or {}, request=httpx2.Request("POST", URL))
    return RateLimitError("too many requests", response=response, body=body)


@pytest.fixture
def fake_time(monkeypatch: pytest.MonkeyPatch) -> FakeTime:
    time = FakeTime()
    monkeypatch.setattr("sastrike.router.common.asyncio.sleep", time.sleep)
    return time


async def send(service: Service, gate: RateLimitGate) -> Any:
    return await with_retries(
        service,
        timeout_error=APITimeoutError,
        retryable=(RateLimitError, APIConnectionError),
        status_error=APIStatusError,
        gate=gate,
        name="test",
    )


async def test_a_refused_call_waits_as_long_as_the_service_asks(fake_time: FakeTime) -> None:
    service = Service([refusal(headers={"retry-after": "30"}), "answer"], fake_time)

    assert await send(service, RateLimitGate(clock=fake_time.clock)) == "answer"

    assert len(service.called_at) == 2
    assert 30.0 <= service.called_at[1] <= 32.0


async def test_the_wait_gemini_states_in_the_error_body_is_used(fake_time: FakeTime) -> None:
    body = [{"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "details": [
        {"@type": "type.googleapis.com/google.rpc.QuotaFailure"},
        {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "34.5s"},
    ]}}]
    service = Service([refusal(body=body), "answer"], fake_time)

    assert await send(service, RateLimitGate(clock=fake_time.clock)) == "answer"

    assert 34.5 <= service.called_at[1] <= 36.5


async def test_with_no_stated_wait_a_refused_call_outlasts_a_per_minute_limit(fake_time: FakeTime) -> None:
    service = Service([*[refusal() for _ in range(5)], "answer"], fake_time)

    assert await send(service, RateLimitGate(clock=fake_time.clock)) == "answer"

    assert len(service.called_at) == 6
    assert fake_time.now >= 60.0


async def test_a_wait_the_service_states_is_capped(fake_time: FakeTime) -> None:
    service = Service([refusal(headers={"retry-after": "3600"}), "answer"], fake_time)

    await send(service, RateLimitGate(clock=fake_time.clock))

    assert service.called_at[1] <= RATE_LIMIT_MAX_WAIT_S + 2.0


async def test_one_refusal_holds_back_the_other_calls_on_the_same_backend(fake_time: FakeTime) -> None:
    gate = RateLimitGate(clock=fake_time.clock)
    assert gate.refused(20.0) is True
    other = Service(["answer"], fake_time)

    assert await send(other, gate) == "answer"

    assert other.called_at == [20.0]


async def test_it_gives_up_when_the_service_has_refused_everything_for_too_long(fake_time: FakeTime) -> None:
    gate = RateLimitGate(clock=fake_time.clock)
    service = Service([refusal()], fake_time)

    with pytest.raises(RateLimitError):
        await send(service, gate)

    assert RATE_LIMIT_GIVE_UP_S <= fake_time.now <= RATE_LIMIT_GIVE_UP_S + RATE_LIMIT_MAX_WAIT_S


async def test_after_giving_up_the_next_call_fails_on_its_first_refusal_without_waiting(fake_time: FakeTime) -> None:
    gate = RateLimitGate(clock=fake_time.clock)
    with pytest.raises(RateLimitError):
        await send(Service([refusal()], fake_time), gate)
    gave_up_at = fake_time.now
    nxt = Service([refusal()], fake_time)

    with pytest.raises(RateLimitError):
        await send(nxt, gate)

    assert len(nxt.called_at) == 1
    assert fake_time.now == gave_up_at


async def test_an_answer_starts_the_give_up_clock_again(fake_time: FakeTime) -> None:
    gate = RateLimitGate(clock=fake_time.clock)
    with pytest.raises(RateLimitError):
        await send(Service([refusal()], fake_time), gate)
    assert await send(Service(["back"], fake_time), gate) == "back"
    service = Service([refusal(), refusal(), "answer"], fake_time)

    assert await send(service, gate) == "answer"

    assert len(service.called_at) == 3


async def test_other_client_errors_are_still_raised_at_once(fake_time: FakeTime) -> None:
    response = httpx2.Response(400, request=httpx2.Request("POST", URL))
    service = Service([APIStatusError("bad request", response=response, body=None)], fake_time)

    with pytest.raises(APIStatusError):
        await send(service, RateLimitGate(clock=fake_time.clock))

    assert len(service.called_at) == 1
    assert fake_time.slept == []
