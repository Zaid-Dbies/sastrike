"""Per-call spend records, appended to runs/<run_id>/spend.jsonl and aggregated for the dashboard."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sastrike.config import PriceEntry
from sastrike.logging import get_logger

logger = get_logger(__name__)


class SpendRecord(BaseModel):
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    run_id: str
    agent: str
    phase: str
    model: str
    input_tokens: int
    cached_input_tokens: int = 0
    output_tokens: int
    reasoning_tokens: int = 0
    cache_write_tokens: int = 0
    latency_ms: int = 0
    cache_key: str | None = None
    usd: float
    # Where `usd` is from: "service" (the amount the service said it charged) or "price" (the tokens
    # it counted, at `price_snapshot`).
    usd_source: str = "price"
    price_snapshot: PriceEntry
    extra: dict[str, Any] = Field(
        default_factory=dict, description="Per-call facts, e.g. the router's egress_redactions count"
    )


class Telemetry:
    """Appends SpendRecords to `run_dir/spend.jsonl` (flushed on every write) and aggregates totals."""

    def __init__(self, run_dir: Path) -> None:
        self._run_dir = Path(run_dir)
        self._run_dir.mkdir(parents=True, exist_ok=True)
        self._path = self._run_dir / "spend.jsonl"

    @property
    def path(self) -> Path:
        return self._path

    def record(self, rec: SpendRecord) -> None:
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(rec.model_dump_json() + "\n")
            fh.flush()
        logger.info("telemetry.recorded", agent=rec.agent, phase=rec.phase, model=rec.model, usd=rec.usd)

    def _read_all(self) -> list[SpendRecord]:
        """Tolerant read of spend.jsonl. `record()` writes with `fh.write(...); fh.flush()`
        -- no fsync before a possible `kill -9` -- so a crash mid-append can leave `spend.jsonl`
        ending in a truncated, unparseable line, and `Run.load()` -> `totals()` used to raise,
        meaning resume couldn't even start.

        Policy (matches `EventBus._seed_seq` in `src/sastrike/orchestrator/bus.py`, including
        for a corrupt line that is not the last one): ANY unparseable line is skipped (logged as a warning), not just
        a trailing one, and reading continues. This is not merely "the trailing line might be
        truncated" -- these are unfsynced appends, so on an unclean shutdown the filesystem gives no
        ordering guarantee that only the physically-last line can be the incompletely-persisted one
        (journaling/block-reordering can in principle leave an earlier line's bytes unflushed while
        a later append landed). Treating position as meaningful would be assuming a guarantee the
        write path doesn't provide. Skipping (rather than raising) does mean a corrupted *middle*
        line's spend is silently dropped from the total -- the same trade-off the bus already makes
        for `events.jsonl` -- but it keeps resume unblockable, which is the point; the
        `telemetry.corrupt_line_skipped` warning is what surfaces the anomaly for operators."""
        if not self._path.exists():
            return []
        records: list[SpendRecord] = []
        with self._path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(SpendRecord.model_validate_json(line))
                except ValueError:
                    logger.warning("telemetry.corrupt_line_skipped", path=str(self._path))
        return records

    def totals(self) -> dict:
        by_agent: dict[str, float] = {}
        by_phase: dict[str, float] = {}
        total_usd = 0.0
        total_tokens = 0
        for rec in self._read_all():
            by_agent[rec.agent] = by_agent.get(rec.agent, 0.0) + rec.usd
            by_phase[rec.phase] = by_phase.get(rec.phase, 0.0) + rec.usd
            total_usd += rec.usd
            total_tokens += rec.input_tokens + rec.output_tokens
        return {
            "by_agent": by_agent,
            "by_phase": by_phase,
            "total_usd": total_usd,
            "total_tokens": total_tokens,
        }


def summarize_spend(run_dir: Path) -> list[dict[str, Any]]:
    """Per (agent, phase) totals from run_dir/spend.jsonl — the per-phase spend table."""
    path = Path(run_dir) / "spend.jsonl"
    if not path.is_file():
        return []
    acc: dict[tuple[str, str], dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = SpendRecord.model_validate_json(line)
        row = acc.setdefault((r.agent, r.phase), {
            "agent": r.agent, "phase": r.phase, "calls": 0, "input_tokens": 0, "cached_tokens": 0,
            "cache_write_tokens": 0, "output_tokens": 0, "latency_ms_total": 0, "usd": 0.0,
        })
        row["calls"] += 1
        row["input_tokens"] += r.input_tokens
        row["cached_tokens"] += r.cached_input_tokens
        row["cache_write_tokens"] += r.cache_write_tokens
        row["output_tokens"] += r.output_tokens
        row["latency_ms_total"] += r.latency_ms
        row["usd"] = round(row["usd"] + r.usd, 6)
    for row in acc.values():
        row["cache_hit_rate"] = round(row["cached_tokens"] / row["input_tokens"], 4) if row["input_tokens"] else 0.0
    return list(acc.values())
