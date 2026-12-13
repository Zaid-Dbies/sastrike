"""Price lookup and USD calculation for model usage. Exact match wins, else longest-prefix match
against `config/models.yaml`'s `prices` table."""

from __future__ import annotations

from sastrike.config import PriceEntry
from sastrike.router.base import Usage


class UnknownModelPrice(Exception):
    """No price entry (exact or prefix) matches the given model id."""


def price_for(model: str, prices: dict[str, PriceEntry]) -> PriceEntry:
    """Exact match first, then the longest key that `model` starts with. Raises UnknownModelPrice."""
    exact = prices.get(model)
    if exact is not None:
        return exact
    best: PriceEntry | None = None
    best_len = -1
    for key, entry in prices.items():
        if model.startswith(key) and len(key) > best_len:
            best = entry
            best_len = len(key)
    if best is None:
        raise UnknownModelPrice(f"no price entry (exact or prefix) for model {model!r}")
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
