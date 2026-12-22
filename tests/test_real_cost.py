"""A scan on an OpenRouter model that costs $0.034 per million tokens in and $0.46 out was estimated
at $60 and showed cents of real spend as dollars: Sastrike had no price for the model and counted a
made-up one ($5 in, $30 out). Nothing shown as money may be made up:

- the price of an OpenRouter model is the one OpenRouter publishes;
- what a call cost is what the service says it charged, when it says so;
- a model with no known price has no price, and a scan asks for it before it estimates;
- the estimate adds no margin and no step that the scan does not run, and says what it rests on."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from test_estimator import _aset
from test_other_backends import Verdict, _chat_reply, _msgs, _router

from sastrike.config import (
    DEFAULT_CONFIG_DIR,
    PriceEntry,
    Settings,
    load_config,
    load_models_config,
)
from sastrike.governor.calibration import CalibrationFactors, load_calibration
from sastrike.governor.estimator import estimate
from sastrike.router import published_prices
from sastrike.router.base import Usage
from sastrike.router.chat_backend import ChatBackend
from sastrike.router.pricing import UnknownModelPrice, charged_usd, price_for

MODEL = "deepseek/deepseek-v4.1-flash-1214"
# Two entries as https://openrouter.ai/api/v1/models returns them: prices are text, in dollars per token.
LISTING = {
    "data": [
        {"id": MODEL, "pricing": {"prompt": "0.000000034", "completion": "0.00000046", "input_cache_read": "0.000000009"}},
        {"id": "vendor/no-cache-price", "pricing": {"prompt": "0.000001", "completion": "0.000002"}},
        {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}},
        {"id": "vendor/broken", "pricing": {"prompt": "soon", "completion": None}},
        {"id": "vendor/no-pricing"},
    ]
}
REAL = PriceEntry(input=0.034, cached_input=0.009, output=0.46)


@pytest.fixture
def price_dir(tmp_path: Path, monkeypatch) -> Path:
    folder = tmp_path / "prices"
    monkeypatch.setattr(published_prices, "cache_dir", lambda: folder)
    return folder


def _fetcher(payload=LISTING, calls: list[str] | None = None):
    async def fetch(url: str) -> dict:
        if calls is not None:
            calls.append(url)
        if isinstance(payload, Exception):
            raise payload
        return payload

    return fetch


# ------------------------------------------------------------------------------- published prices


def test_openrouter_prices_are_read_as_dollars_per_million_tokens() -> None:
    prices = published_prices.parse_openrouter(LISTING)
    assert set(prices) == {MODEL, "vendor/no-cache-price"}  # no price, no entry
    assert prices[MODEL].input == pytest.approx(0.034)
    assert prices[MODEL].output == pytest.approx(0.46)
    assert prices[MODEL].cached_input == pytest.approx(0.009)
    # no cached price published: cached text is counted at the full input price
    assert prices["vendor/no-cache-price"].cached_input == pytest.approx(1.0)


async def test_the_list_is_fetched_once_and_kept_for_a_day(price_dir: Path) -> None:
    calls: list[str] = []
    first = await published_prices.refresh("openrouter", fetch=_fetcher(calls=calls))
    again = await published_prices.refresh("openrouter", fetch=_fetcher(calls=calls))

    assert calls == ["https://openrouter.ai/api/v1/models"]
    assert first.prices[MODEL].input == pytest.approx(0.034) and again.prices == first.prices
    assert first.fetched_at is not None and datetime.now(UTC) - first.fetched_at < timedelta(minutes=1)
    assert published_prices.load("openrouter").prices[MODEL].output == pytest.approx(0.46)  # from the file


async def test_an_old_list_is_fetched_again(price_dir: Path) -> None:
    await published_prices.refresh("openrouter", fetch=_fetcher())
    saved = json.loads(published_prices.cache_path("openrouter").read_text(encoding="utf-8"))
    saved["fetched_at"] = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    published_prices.cache_path("openrouter").write_text(json.dumps(saved), encoding="utf-8")
    calls: list[str] = []

    await published_prices.refresh("openrouter", fetch=_fetcher(calls=calls))

    assert len(calls) == 1


async def test_when_the_list_cannot_be_fetched_the_saved_one_is_kept(price_dir: Path) -> None:
    await published_prices.refresh("openrouter", fetch=_fetcher())
    calls: list[str] = []
    offline = _fetcher(httpx.ConnectError("offline"), calls)
    kept = await published_prices.refresh("openrouter", fetch=offline, max_age_s=0)
    assert kept.prices[MODEL].input == pytest.approx(0.034)
    # the next look does not wait for the same failure again
    await published_prices.refresh("openrouter", fetch=offline, max_age_s=0)
    assert len(calls) == 1


async def test_with_nothing_saved_and_no_network_there_are_no_prices_and_no_error(price_dir: Path) -> None:
    assert (await published_prices.refresh("openrouter", fetch=_fetcher(httpx.ConnectError("offline")))).prices == {}


async def test_an_estimate_reads_the_list_again_however_fresh_the_saved_one_is(price_dir: Path) -> None:
    calls: list[str] = []
    await published_prices.refresh("openrouter", fetch=_fetcher(calls=calls))
    dearer = {"data": [{"id": MODEL, "pricing": {"prompt": "0.000001", "completion": "0.000002"}}]}

    now = await published_prices.refresh("openrouter", fetch=_fetcher(dearer, calls), force=True)

    assert len(calls) == 2 and now.prices[MODEL].input == pytest.approx(1.0)  # today's price, not the saved one
    assert published_prices.load("openrouter").prices[MODEL].output == pytest.approx(2.0)


async def test_an_estimate_tries_again_right_after_a_failed_read(price_dir: Path) -> None:
    calls: list[str] = []
    await published_prices.refresh("openrouter", fetch=_fetcher(httpx.ConnectError("offline"), calls))
    got = await published_prices.refresh("openrouter", fetch=_fetcher(calls=calls), force=True)
    assert len(calls) == 2 and got.prices[MODEL].input == pytest.approx(0.034)


async def test_an_estimate_made_offline_uses_the_saved_list_and_says_when_it_was_read(price_dir: Path) -> None:
    read_at = datetime(2026, 12, 20, 8, 30, tzinfo=UTC)
    published_prices.save("openrouter", {MODEL: REAL}, fetched_at=read_at)
    kept = await published_prices.refresh("openrouter", fetch=_fetcher(httpx.ConnectError("offline")), force=True)
    assert kept.fetched_at == read_at
    models = _raw().for_provider("openrouter", MODEL, published=kept.prices, published_at=kept.fetched_at)
    basis = " ".join(estimate(_aset(100_000), models, 100.0, 1.0, CalibrationFactors()).basis)
    assert "read 2026-12-20 08:30 UTC" in basis


async def test_only_services_that_publish_prices_are_asked(price_dir: Path) -> None:
    calls: list[str] = []
    got = await published_prices.refresh("groq", fetch=_fetcher(calls=calls))
    assert calls == [] and got.prices == {} and published_prices.load("openai").prices == {}


# ----------------------------------------------------------------------------- prices in the config


def _raw():
    return load_models_config(DEFAULT_CONFIG_DIR)


def test_an_openrouter_model_is_counted_at_its_published_price() -> None:
    models = _raw().for_provider("openrouter", MODEL, published={MODEL: REAL})
    assert price_for(MODEL, models.prices) == REAL
    assert models.price_sources[MODEL] == "published"
    assert models.price_problem() is None and models.price_note == ""


def test_your_own_price_wins_over_the_published_one() -> None:
    mine = PriceEntry(input=1.0, cached_input=1.0, output=2.0)
    models = _raw().for_provider("openrouter", MODEL, prices={MODEL: mine}, published={MODEL: REAL})
    assert price_for(MODEL, models.prices) == mine and models.price_sources[MODEL] == "yours"


def test_a_model_with_no_known_price_gets_no_price_at_all() -> None:
    models = _raw().for_provider("groq", "vendor/unknown-model")
    with pytest.raises(UnknownModelPrice):
        price_for("vendor/unknown-model", models.prices)
    problem = models.price_problem()
    assert problem and "vendor/unknown-model" in problem and "Setup" in problem
    assert models.price_note == problem


def test_the_price_list_file_has_no_made_up_price() -> None:
    assert "fallback_price" not in (DEFAULT_CONFIG_DIR / "models.yaml").read_text(encoding="utf-8")


def test_models_from_the_price_list_need_nothing_else() -> None:
    assert _raw().price_problem() is None
    claude = _raw().for_provider("anthropic", None)
    assert claude.price_problem() is None
    assert {claude.price_source(e.model) for e in claude.agents.values()} == {"list"}


def test_settings_pick_up_the_saved_published_prices(price_dir: Path) -> None:
    price_dir.mkdir()
    published_prices.save("openrouter", {MODEL: REAL})
    settings = Settings(_env_file=None, sastrike_provider="openrouter", sastrike_model=MODEL)
    models = settings.chosen_models(_raw())
    assert price_for(MODEL, models.prices) == REAL and models.published_at is not None


# ------------------------------------------------------------------------- what a call really cost


def _openrouter_usage(cost, **more):
    return SimpleNamespace(
        prompt_tokens=1000, completion_tokens=200, cost=cost,
        prompt_tokens_details=SimpleNamespace(cached_tokens=0), completion_tokens_details=SimpleNamespace(reasoning_tokens=0), **more,
    )


def _backend(name: str) -> ChatBackend:
    from test_other_backends import _models_cfg

    return ChatBackend(models_cfg=_models_cfg(name, "m"), api_key="k", base_url="https://example.test/v1", name=name)


def _reply_with(usage):
    reply = _chat_reply(content='{"ok": true, "note": "done"}', model="m")
    reply.usage = usage
    return reply


def test_the_cost_openrouter_reports_is_kept_with_the_usage() -> None:
    backend = _backend("openrouter")
    cfg = SimpleNamespace(model="m")
    assert backend._read(_reply_with(_openrouter_usage(0.000126)), cfg, Verdict).usage.cost_usd == pytest.approx(0.000126)
    # with the user's own provider key, OpenRouter's fee and the provider's charge are reported apart
    own_key = _openrouter_usage(0.00001, cost_details=SimpleNamespace(upstream_inference_cost=0.0004))
    assert backend._read(_reply_with(own_key), cfg, Verdict).usage.cost_usd == pytest.approx(0.00041)


def test_the_cost_is_read_from_the_answer_as_the_library_really_gives_it() -> None:
    """The library has no type for OpenRouter's extra fields: `cost` is a number on the usage object
    and `cost_details` a plain dict."""
    from openai.types.chat import ChatCompletion

    answer = ChatCompletion.model_validate({
        "id": "x", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": '{"ok": true, "note": "done"}'}}],
        "usage": {
            "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200, "cost": 0.00001,
            "cost_details": {"upstream_inference_cost": 0.0004}, "prompt_tokens_details": {"cached_tokens": 300},
        },
    })
    usage = _backend("openrouter")._read(answer, SimpleNamespace(model="m"), Verdict).usage
    assert usage.cost_usd == pytest.approx(0.00041) and usage.cached_input_tokens == 300


@pytest.mark.parametrize("cost", [None, "0.1", -1.0, True])
def test_a_cost_that_is_not_a_plain_amount_is_not_used(cost) -> None:
    assert _backend("openrouter")._read(_reply_with(_openrouter_usage(cost)), SimpleNamespace(model="m"), Verdict).usage.cost_usd is None


def test_a_cost_field_from_another_service_is_not_trusted() -> None:
    assert _backend("groq")._read(_reply_with(_openrouter_usage(0.5)), SimpleNamespace(model="m"), Verdict).usage.cost_usd is None


def test_the_charged_amount_is_the_reported_cost_or_else_tokens_times_price() -> None:
    price = PriceEntry(input=1.0, cached_input=1.0, output=2.0)
    assert charged_usd(Usage(input_tokens=1000, output_tokens=200, cost_usd=0.000126), price) == pytest.approx(0.000126)
    assert charged_usd(Usage(input_tokens=1000, output_tokens=200), price) == pytest.approx(0.0014)


async def test_the_spend_record_holds_what_the_service_charged(monkeypatch, tmp_path: Path) -> None:
    router = _router(tmp_path, "openrouter", "gemini-4-carbon", openrouter_api_key="k")
    backend = router._backend_for(router.config_for("sast"))
    monkeypatch.setattr(backend._client.chat.completions, "create", AsyncMock(return_value=_reply_with(_openrouter_usage(0.000126))))

    await router.complete_with_tools(agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[])

    record = json.loads((tmp_path / "run" / "spend.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert record["usd"] == pytest.approx(0.000126) and record["usd_source"] == "service"
    assert router._governor.spent_usd == pytest.approx(0.000126)


# ------------------------------------------------------------------------------------ the estimate


def test_no_margin_is_added_to_an_estimate_by_default() -> None:
    cfg, _, _ = load_config()
    assert cfg.budget.estimator_safety_factor == 1.0


def test_a_scan_estimate_leaves_out_steps_the_scan_does_not_run() -> None:
    cfg, models, _ = load_config()
    result = estimate(_aset(100_000), models, 100.0, cfg.budget.estimator_safety_factor, CalibrationFactors())
    assert [row.agent for row in result.per_agent] == ["sast", "auditor", "report"]
    assert result.total_usd == pytest.approx(sum(row.usd for row in result.per_agent))


def test_the_estimate_says_what_it_rests_on(tmp_path: Path) -> None:
    read_at = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)
    models = _raw().for_provider("openrouter", MODEL, published={MODEL: REAL}, published_at=read_at)
    first = estimate(_aset(100_000), models, 100.0, 1.0, load_calibration(tmp_path))
    text = " ".join(first.basis)
    assert f"{MODEL}: $0.034 in, $0.46 out, $0.009 cached" in text
    assert "OpenRouter's published price, read 2026-12-22" in text
    assert "No scan has finished on this computer yet" in text

    (tmp_path / "calibration.json").write_text(json.dumps({"sast": {"history": [0.5, 0.7], "factor": 0.6}}), encoding="utf-8")
    later = " ".join(estimate(_aset(100_000), models, 100.0, 1.0, load_calibration(tmp_path)).basis)
    assert "the last 2 finished scans on this computer" in later and "No scan has finished" not in later


def test_an_estimate_is_refused_while_a_price_is_missing() -> None:
    models = _raw().for_provider("groq", "vendor/unknown-model")
    with pytest.raises(UnknownModelPrice) as caught:
        estimate(_aset(100_000), models, 100.0, 1.0, CalibrationFactors())
    assert "vendor/unknown-model" in str(caught.value) and "Setup" in str(caught.value)
