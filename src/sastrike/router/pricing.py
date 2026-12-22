"""Price lookup and USD calculation for model usage. Exact match wins, else longest-prefix match
against `config/models.yaml`'s `prices` table."""

from __future__ import annotations

from collections.abc import Collection

from sastrike.config import PriceEntry
from sastrike.router.base import Usage


class UnknownModelPrice(Exception):
    """No price entry (exact or prefix) matches the given model id."""


MAIN_PRICE_SETTINGS = ("SASTRIKE_PRICE_INPUT", "SASTRIKE_PRICE_OUTPUT")
AUDITOR_PRICE_SETTINGS = ("SASTRIKE_AUDITOR_PRICE_INPUT", "SASTRIKE_AUDITOR_PRICE_OUTPUT")


def missing_price_message(models: list[str], settings: tuple[str, ...] = MAIN_PRICE_SETTINGS) -> str:
    """What to tell the user when `models` have no price. Sastrike never fills one in: a made-up
    price turned a scan that cost cents into an estimate of sixty dollars. `settings` are the names
    to set where there is no web UI: the Auditor's model has its own."""
    names = ", ".join(models)
    return (
        f"Sastrike has no price for {names}. Type what your service charges for a million tokens in "
        f"Setup (without the web UI: set {' and '.join(settings)} in the .env file Sastrike reads). "
        "A scan needs it to show the real cost and to keep your spending limit."
    )


def price_for(model: str, prices: dict[str, PriceEntry], *, exact_only: Collection[str] = ()) -> PriceEntry:
    """Exact match first, then the longest key that `model` starts with. Raises UnknownModelPrice.

    `exact_only` are the keys whose price was given for one model by name (typed by the user, or
    published by the service). Such a price is that model's alone: "vendor/model:fast" is another
    product than "vendor/model" and may cost something else, so it does not borrow the price.
    `ModelsConfig.price_of` passes them; use that for a model of the configuration in use."""
    exact = prices.get(model)
    if exact is not None:
        return exact
    best: PriceEntry | None = None
    best_len = -1
    for key, entry in prices.items():
        if key in exact_only:
            continue
        if model.startswith(key) and len(key) > best_len:
            best = entry
            best_len = len(key)
    if best is None:
        raise UnknownModelPrice(missing_price_message([model]))
    return best


def usd_for(usage: Usage, price: PriceEntry) -> float:
    """USD cost for a Usage at the given per-1M-token PriceEntry.

    `usage.input_tokens` is the TOTAL prompt tokens (OpenAI convention: cached tokens are a subset of
    it, not additional), so the non-cached portion is billed at `price.input` and the cached portion at
    `price.cached_input`. `reasoning_tokens` are already included in `output_tokens` by the API and are
    billed once at `price.output`.
    """
    cached = min(usage.cached_input_tokens, usage.input_tokens)
    # Only providers with a cache-write price charge for it; elsewhere the count is informational.
    written = min(usage.cache_write_tokens, usage.input_tokens - cached) if price.cache_write is not None else 0
    non_cached_input = usage.input_tokens - cached - written
    usd = (
        non_cached_input * price.input
        + cached * price.cached_input
        + written * (price.cache_write or 0.0)
        + usage.output_tokens * price.output
    ) / 1_000_000
    return usd


def charged_usd(usage: Usage, price: PriceEntry) -> float:
    """What a call cost: the amount the service says it charged when it says so, else the tokens it
    counted at `price`. The service's own figure is the one on the user's bill; it also covers what
    a price list cannot, such as which of several hosts served the call."""
    return usage.cost_usd if usage.cost_usd is not None else usd_for(usage, price)
