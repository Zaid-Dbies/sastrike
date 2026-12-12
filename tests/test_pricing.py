from __future__ import annotations

import pytest

from sastrike.config import PriceEntry
from sastrike.router.base import Usage
from sastrike.router.pricing import UnknownModelPrice, price_for, usd_for

PRICES = {
    "gpt-5": PriceEntry(input=1.25, cached_input=0.125, output=10.00),
    "gpt-5-mini": PriceEntry(input=0.25, cached_input=0.025, output=2.00),
    "gpt-5-nano": PriceEntry(input=0.05, cached_input=0.005, output=0.40),
}


def test_price_for_exact_match():
    assert price_for("gpt-5-mini", PRICES) == PRICES["gpt-5-mini"]


def test_price_for_longest_prefix_match():
    # "gpt-5-mini-2025-01-01" is not an exact key but should match the longest prefix ("gpt-5-mini"),
    # not the shorter "gpt-5".
    assert price_for("gpt-5-mini-2025-01-01", PRICES) == PRICES["gpt-5-mini"]


def test_price_for_prefix_match_falls_back_to_shorter_prefix():
    assert price_for("gpt-5-turbo-preview", PRICES) == PRICES["gpt-5"]


def test_price_for_unknown_model_raises():
    with pytest.raises(UnknownModelPrice):
        price_for("claude-opus-4", PRICES)


def test_usd_for_no_cache():
    usage = Usage(input_tokens=1_000_000, output_tokens=1_000_000)
    price = PRICES["gpt-5"]
    usd = usd_for(usage, price)
    assert usd == pytest.approx(1.25 + 10.00)


def test_usd_for_with_cached_tokens():
    # 400k of the 1M input tokens were cache hits.
    usage = Usage(input_tokens=1_000_000, output_tokens=0, cached_input_tokens=400_000)
    price = PRICES["gpt-5"]
    usd = usd_for(usage, price)
    expected = (600_000 * 1.25 + 400_000 * 0.125) / 1_000_000
    assert usd == pytest.approx(expected)


def test_usd_for_reasoning_tokens_already_counted_in_output():
    # reasoning_tokens is informational (already included in output_tokens by the API); it must not be
    # billed a second time.
    usage = Usage(input_tokens=1000, output_tokens=500, reasoning_tokens=200)
    price = PRICES["gpt-5-nano"]
    usd = usd_for(usage, price)
    expected = (1000 * 0.05 + 500 * 0.40) / 1_000_000
    assert usd == pytest.approx(expected)


def test_usd_for_zero_usage():
    usage = Usage(input_tokens=0, output_tokens=0)
    assert usd_for(usage, PRICES["gpt-5"]) == 0.0
