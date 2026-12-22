"""What a QA pass and a DevOps pass found in the real-price change, each as a test:

- a model with no price of its own took the price of another model in use whose name it starts with;
- the missing-price message named the main model's settings when the Auditor's model was the one;
- a scan that skips the audit was refused over the Auditor's price;
- a price list that was read but could not be saved was thrown away, and a list that could not be
  read at all was reported as "no price" with no word about the read;
- one slow answer from the price service could hold an estimate for as long as it liked;
- nonsense in the list or in its saved copy was taken as a price;
- an answer with no reported cost, summed with one that had it, was charged nothing."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from test_estimator import _aset
from test_real_cost import (  # noqa: F401  (price_dir is a fixture)
    LISTING,
    MODEL,
    REAL,
    _fetcher,
    _raw,
    price_dir,
)

from sastrike.config import PriceEntry, load_models_config
from sastrike.governor.calibration import CalibrationFactors
from sastrike.governor.estimator import estimate
from sastrike.router import published_prices
from sastrike.router.base import Usage
from sastrike.router.common import add_usage
from sastrike.router.pricing import UnknownModelPrice

TYPED = {"vendor/main": PriceEntry(input=3.0, cached_input=3.0, output=15.0)}


# ------------------------------------------------------------------- whose price a model is given


@pytest.mark.parametrize("given", ["published", "prices"])
def test_a_model_does_not_take_the_price_of_another_model_it_is_named_after(given: str) -> None:
    models = _raw().for_provider("openrouter", "vendor/main", auditor_model="vendor/main:fast", **{given: TYPED})

    assert models.price_of("vendor/main").input == 3.0
    with pytest.raises(UnknownModelPrice):
        models.price_of("vendor/main:fast")
    assert models.unpriced_models() == ["vendor/main:fast"]


def test_a_dated_name_still_gets_the_price_of_its_model_in_the_list() -> None:
    models = _raw()
    listed = next(iter(models.prices))
    assert models.price_of(f"{listed}-2026-12-01") == models.prices[listed]


def test_the_message_names_the_auditor_settings_when_its_model_is_the_one_without_a_price() -> None:
    models = _raw().for_provider("openrouter", MODEL, auditor_model="vendor/auditor", published={MODEL: REAL})
    problem = models.price_problem() or ""
    assert "vendor/auditor" in problem and "SASTRIKE_AUDITOR_PRICE_INPUT" in problem
    assert "SASTRIKE_PRICE_INPUT" not in problem  # that one would replace the main model's real price


def test_the_message_names_the_main_settings_for_the_main_model() -> None:
    problem = _raw().for_provider("groq", "vendor/main").price_problem() or ""
    assert "SASTRIKE_PRICE_INPUT" in problem and "AUDITOR" not in problem and "Setup" in problem


# ------------------------------------------------------------------- a scan that skips the audit


def test_a_scan_that_skips_the_audit_does_not_need_the_auditor_price() -> None:
    models = _raw().for_provider("openrouter", MODEL, auditor_model="vendor/auditor", published={MODEL: REAL})
    assert models.price_problem() and models.price_problem(no_audit=True) is None

    result = estimate(_aset(100_000), models, 100.0, 1.0, CalibrationFactors(), leave_out=frozenset({"auditor"}))

    assert [row.agent for row in result.per_agent] == ["sast", "report"]
    assert "vendor/auditor" not in " ".join(result.basis)
    assert result.total_usd == pytest.approx(sum(row.expected_usd or 0 for row in result.per_agent))


def test_a_scan_that_skips_the_audit_still_needs_the_other_prices() -> None:
    models = _raw().for_provider("groq", "vendor/main")
    assert "vendor/main" in (models.price_problem(no_audit=True) or "")


# ------------------------------------------------------------------- reading the published list


async def test_a_list_that_could_not_be_saved_is_still_used(price_dir: Path, monkeypatch) -> None:  # noqa: F811
    def full_disk(*args, **kwargs):
        raise OSError("No space left on device")

    monkeypatch.setattr(published_prices, "save", full_disk)
    got = await published_prices.refresh("openrouter", fetch=_fetcher(), force=True)

    assert got.prices[MODEL].input == pytest.approx(0.034)
    # the configuration reads through `load`, so that is where the prices have to be
    assert published_prices.load("openrouter").prices[MODEL].output == pytest.approx(0.46)


async def test_a_list_that_could_not_be_read_is_named_as_the_cause(price_dir: Path) -> None:  # noqa: F811
    await published_prices.refresh("openrouter", fetch=_fetcher(httpx.ConnectError("offline")), force=True)
    assert "OpenRouter" in published_prices.read_problem("openrouter")

    models = _raw().for_provider("openrouter", MODEL, published_problem=published_prices.read_problem("openrouter"))
    problem = models.price_problem() or ""
    assert MODEL in problem and "OpenRouter's price list could not be read" in problem

    await published_prices.refresh("openrouter", fetch=_fetcher(), force=True)
    assert published_prices.read_problem("openrouter") == ""  # read now: nothing to report


async def test_a_slow_price_service_does_not_hold_the_estimate(price_dir: Path, monkeypatch) -> None:  # noqa: F811
    async def never_answers(url: str) -> dict:
        await asyncio.sleep(30)
        return LISTING

    monkeypatch.setattr(published_prices, "FETCH_DEADLINE_S", 0.05)
    started = asyncio.get_running_loop().time()
    got = await published_prices.refresh("openrouter", fetch=never_answers, force=True)

    assert asyncio.get_running_loop().time() - started < 2
    assert got.prices == {} and published_prices.read_problem("openrouter")


def test_the_whole_read_fits_inside_the_time_the_server_waits_when_it_stops() -> None:
    assert published_prices.FETCH_DEADLINE_S < 5.0
    assert published_prices.CONNECT_TIMEOUT_S < published_prices.FETCH_DEADLINE_S


@pytest.mark.parametrize("text", ["1e305", "1_000", "inf", "nan", "-0.000001", "0x10", " ", "1,5"])
def test_nonsense_in_the_list_is_not_a_price(text: str) -> None:
    listing = {"data": [{"id": "vendor/odd", "pricing": {"prompt": text, "completion": "0.000001"}}]}
    assert published_prices.parse_openrouter(listing) == {}


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1.0])
def test_nonsense_in_the_saved_list_is_left_out(price_dir: Path, bad: float) -> None:  # noqa: F811
    published_prices.save("openrouter", {MODEL: REAL})
    path = published_prices.cache_path("openrouter")
    saved = json.loads(path.read_text(encoding="utf-8"))
    saved["prices"]["vendor/odd"] = {"input": bad, "cached_input": 1.0, "output": 1.0}
    path.write_text(json.dumps(saved), encoding="utf-8")

    assert set(published_prices.load("openrouter").prices) == {MODEL}


async def test_a_saved_list_dated_in_the_future_is_read_again(price_dir: Path) -> None:  # noqa: F811
    published_prices.save("openrouter", {MODEL: REAL}, fetched_at=datetime.now(UTC) + timedelta(days=30))
    calls: list[str] = []
    await published_prices.refresh("openrouter", fetch=_fetcher(calls=calls))
    assert len(calls) == 1


# ------------------------------------------------------------------- what a call cost


def test_an_answer_with_no_reported_cost_is_not_counted_as_free() -> None:
    reported = Usage(input_tokens=1000, output_tokens=100, cost_usd=0.0001)
    silent = Usage(input_tokens=2000, output_tokens=500)

    both = add_usage(reported, silent)

    # No figure for part of it: the sum has none, and the tokens at the price are charged instead.
    assert both.cost_usd is None and both.input_tokens == 3000


def test_adding_to_nothing_keeps_the_reported_cost() -> None:
    reported = Usage(input_tokens=1000, output_tokens=100, cost_usd=0.0001)
    assert add_usage(Usage(0, 0), reported).cost_usd == pytest.approx(0.0001)
    assert add_usage(reported, reported).cost_usd == pytest.approx(0.0002)
    assert add_usage(Usage(0, 0), Usage(input_tokens=5, output_tokens=0)).cost_usd is None


# ------------------------------------------------------------------- an old config file


def test_a_config_that_still_has_a_stand_in_price_says_it_is_ignored(tmp_path: Path, caplog) -> None:
    from sastrike.config import DEFAULT_CONFIG_DIR

    text = (DEFAULT_CONFIG_DIR / "models.yaml").read_text(encoding="utf-8")
    (tmp_path / "models.yaml").write_text(
        text + "\nfallback_price:\n  input: 5.0\n  cached_input: 5.0\n  output: 30.0\n", encoding="utf-8"
    )
    with caplog.at_level("WARNING"):
        models = load_models_config(tmp_path)

    assert not hasattr(models, "fallback_price")
    assert "fallback_price" in caplog.text


# ------------------------------------------------------------------- what the screens say

STATIC = Path(__file__).resolve().parents[1] / "src" / "sastrike" / "dashboard" / "static"


def test_setup_does_not_count_the_model_as_ready_while_its_price_is_missing() -> None:
    setup = (STATIC / "setup.js").read_text(encoding="utf-8")
    assert "const modelReady = hasKey && !state.model_problem && !state.price_problem;" in setup
    assert "const ready = [modelReady," in setup


def test_the_new_scan_screen_does_not_say_that_nothing_is_sent() -> None:
    """With OpenRouter the price list is read before the estimate, so only the code stays put."""
    new_scan = (STATIC / "new.js").read_text(encoding="utf-8")
    assert "Nothing is sent anywhere" not in new_scan and "Your code is not sent anywhere" in new_scan
    assert "state.price_problem" in new_scan


def test_an_estimate_from_before_does_not_claim_that_nothing_is_added() -> None:
    screen = (STATIC / "estimate.js").read_text(encoding="utf-8")
    assert "const fromBefore = rows.length > 0 && rows.every((a) => a.expected_usd == null);" in screen
    assert '${fromBefore ? "" : "Nothing is added on top of the calculation. "}' in screen
