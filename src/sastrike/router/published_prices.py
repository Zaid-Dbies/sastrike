"""Prices a model service publishes itself, so that a model named by the user is counted at what
it really costs and not at a guess.

Only OpenRouter has such a list today: `GET https://openrouter.ai/api/v1/models` is public, needs no
key, and gives every model's price in dollars per token. The request carries nothing about the user
or the project.

The list is read again for every estimate (`refresh(force=True)`), so an estimate is made with the
price of that moment. Setup, which only shows the price, reads it at most once a day. The list is
saved in a file each time; when it cannot be fetched the saved copy stays in use, with the time it
was read shown next to the price, and with no copy there are simply no published prices
(`read_problem` then says why, so the user is not told only to type a price).

The whole read has a deadline shorter than the five seconds the web server waits for open requests
when it stops: an estimate waits for this read, and a service that accepts the connection and then
says nothing must not hold it.

`load` never touches the network: that is what the configuration uses."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from sastrike.config import PriceEntry, data_root
from sastrike.logging import get_logger

log = get_logger(__name__)

# provider name -> where its price list is, and how to read it
FEEDS: dict[str, str] = {"openrouter": "https://openrouter.ai/api/v1/models"}
# Who the price is from, as the user reads it.
PUBLISHERS: dict[str, str] = {"openrouter": "OpenRouter"}
MAX_AGE_S = 24 * 3600
# For the whole read, connection to last byte. Under the 5 s the server waits for requests on stop.
FETCH_DEADLINE_S = 4.0
CONNECT_TIMEOUT_S = 3.0
# After a fetch that failed, how long before the next try: without this every look at Setup while
# offline would wait for the request to time out again.
RETRY_AFTER_S = 600.0
_failed_at: dict[str, float] = {}
# Why the last read failed, as the user reads it ("" after a read that worked).
_read_problems: dict[str, str] = {}
# A list that was read but could not be written to its file (disk full, folder not writable): kept
# here so it is still used for as long as this process runs.
_unsaved: dict[str, PublishedPrices] = {}
TOKENS_PER_MILLION = 1_000_000
# A price as OpenRouter writes one: plain digits, with a fraction or an exponent. Python's float()
# also takes "1_000", "inf" and "nan", which are not prices.
_PRICE_TEXT = re.compile(r"(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?")

Fetch = Callable[[str], Awaitable[Any]]


@dataclass(frozen=True)
class PublishedPrices:
    """`prices` by model name, in dollars per million tokens, and when the list was read."""

    prices: dict[str, PriceEntry] = field(default_factory=dict)
    fetched_at: datetime | None = None


def cache_dir() -> Path:
    return data_root() / "prices"


def cache_path(provider: str) -> Path:
    return cache_dir() / f"{provider}.json"


def _per_million(value: object) -> float | None:
    """A per-token price (OpenRouter sends text) as dollars per million tokens. None when it is not a
    price: missing, not a number, or negative ("-1" marks a router with no price of its own)."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not _PRICE_TEXT.fullmatch(text):
        return None
    per_million = float(text) * TOKENS_PER_MILLION
    if not math.isfinite(per_million):
        return None
    # Rounded so "0.000000034" reads as 0.034 and not 0.033999999999999996.
    return round(per_million, 6)


def _is_a_price(entry: PriceEntry) -> bool:
    amounts = (entry.input, entry.cached_input, entry.output, entry.cache_write)
    return all(a is None or (math.isfinite(a) and a >= 0) for a in amounts)


def parse_openrouter(payload: Any) -> dict[str, PriceEntry]:
    """Every model of the list that has both an input and an output price. A model without a
    cached-input price is counted at the full input price for cached text: the careful side."""
    prices: dict[str, PriceEntry] = {}
    for item in (payload.get("data") if isinstance(payload, dict) else None) or []:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            continue
        pricing = item.get("pricing")
        if not isinstance(pricing, dict):
            continue
        price_in, price_out = _per_million(pricing.get("prompt")), _per_million(pricing.get("completion"))
        if price_in is None or price_out is None:
            continue
        cached = _per_million(pricing.get("input_cache_read"))
        prices[item["id"]] = PriceEntry(
            input=price_in,
            cached_input=price_in if cached is None else cached,
            output=price_out,
            cache_write=_per_million(pricing.get("input_cache_write")),
        )
    return prices


_PARSERS: dict[str, Callable[[Any], dict[str, PriceEntry]]] = {"openrouter": parse_openrouter}


def load(provider: str) -> PublishedPrices:
    """The list for `provider` as last read. Empty when the provider publishes none, or none was read
    yet. Normally the saved file; a newer list that could not be saved is used while it is in memory."""
    if provider not in FEEDS:
        return PublishedPrices()
    saved = _load_file(provider)
    unsaved = _unsaved.get(provider)
    newer = unsaved is not None and unsaved.fetched_at is not None and (
        saved.fetched_at is None or unsaved.fetched_at > saved.fetched_at
    )
    return unsaved if newer and unsaved is not None else saved


def _load_file(provider: str) -> PublishedPrices:
    try:
        raw = json.loads(cache_path(provider).read_text(encoding="utf-8"))
        fetched_at = datetime.fromisoformat(raw["fetched_at"])
        entries = {str(model): PriceEntry.model_validate(entry) for model, entry in raw["prices"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return PublishedPrices()
    if fetched_at.tzinfo is None:
        fetched_at = fetched_at.replace(tzinfo=UTC)
    # The file can be edited or damaged: a number that is not a price is no price.
    prices = {model: entry for model, entry in entries.items() if _is_a_price(entry)}
    return PublishedPrices(prices=prices, fetched_at=fetched_at)


def read_problem(provider: str) -> str:
    """Why the last read of `provider`'s list failed, as a sentence; "" when it worked, or when
    none was tried in this process."""
    return _read_problems.get(provider, "")


def _failed(provider: str, why: str) -> None:
    _failed_at[provider] = time.monotonic()
    publisher = PUBLISHERS.get(provider, provider)
    _read_problems[provider] = f"{publisher}'s price list could not be read just now ({why})."


def _why(exc: BaseException) -> str:
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return "it did not answer in time"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"it answered with error {exc.response.status_code}"
    if isinstance(exc, (httpx.HTTPError, OSError)):
        return "the connection failed"
    return "its answer could not be understood"


def save(provider: str, prices: dict[str, PriceEntry], *, fetched_at: datetime | None = None) -> PublishedPrices:
    stamped = PublishedPrices(prices=prices, fetched_at=fetched_at or datetime.now(UTC))
    path = cache_path(provider)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {
        "fetched_at": stamped.fetched_at.isoformat() if stamped.fetched_at else None,
        "source": FEEDS.get(provider, ""),
        "prices": {model: entry.model_dump(exclude_none=True) for model, entry in sorted(prices.items())},
    }
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(body, indent=1), encoding="utf-8")
    temporary.replace(path)
    return stamped


async def fetch_json(url: str) -> Any:
    limits = httpx.Timeout(FETCH_DEADLINE_S, connect=CONNECT_TIMEOUT_S)
    async with httpx.AsyncClient(timeout=limits, follow_redirects=False) as client:
        response = await client.get(url, headers={"Accept": "application/json"})
        response.raise_for_status()
        return response.json()


async def refresh(
    provider: str, *, max_age_s: float = MAX_AGE_S, force: bool = False, fetch: Fetch | None = None
) -> PublishedPrices:
    """The list for `provider`, fetched again when the saved one is older than `max_age_s`.
    `force` fetches it whatever its age, and even right after a failed try: an estimate is made with
    the price of the moment. Never raises for a failed fetch: the saved list is returned, and its
    `fetched_at` says how old it is."""
    if provider not in FEEDS:
        return PublishedPrices()
    saved = load(provider)
    if not force:
        # A date in the future is a wrong clock or an edited file, not a fresh list.
        age_s = (datetime.now(UTC) - saved.fetched_at).total_seconds() if saved.fetched_at is not None else None
        if age_s is not None and 0 <= age_s < max_age_s:
            return saved
        failed = _failed_at.get(provider)
        if failed is not None and time.monotonic() - failed < RETRY_AFTER_S:
            return saved
    try:
        # The httpx limits are per step (connect, each read); this one is for the whole read.
        async with asyncio.timeout(FETCH_DEADLINE_S):
            payload = await (fetch or fetch_json)(FEEDS[provider])
        prices = _PARSERS[provider](payload)
    except (httpx.HTTPError, OSError, ValueError, TypeError) as exc:
        log.warning("published_prices.fetch_failed", provider=provider, error=type(exc).__name__)
        _failed(provider, _why(exc))
        return saved
    if not prices:
        log.warning("published_prices.empty_list", provider=provider)
        _failed(provider, "it listed no prices")
        return saved
    _failed_at.pop(provider, None)
    _read_problems.pop(provider, None)
    try:
        stored = save(provider, prices)
    except OSError as exc:
        log.warning("published_prices.not_saved", provider=provider, error=type(exc).__name__)
        _unsaved[provider] = PublishedPrices(prices=prices, fetched_at=datetime.now(UTC))
        return _unsaved[provider]
    _unsaved.pop(provider, None)
    return stored
