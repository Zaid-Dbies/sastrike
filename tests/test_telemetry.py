from __future__ import annotations

import json
from pathlib import Path

import pytest

from sastrike.config import PriceEntry
from sastrike.governor.telemetry import SpendRecord, Telemetry, summarize_spend

PRICE = PriceEntry(input=1.25, cached_input=0.125, output=10.0)


def _rec(agent: str, phase: str, usd: float, input_tokens=100, output_tokens=50) -> SpendRecord:
    return SpendRecord(
        run_id="run-1",
        agent=agent,
        phase=phase,
        model="gpt-5",
        input_tokens=input_tokens,
        cached_input_tokens=0,
        output_tokens=output_tokens,
        reasoning_tokens=0,
        usd=usd,
        price_snapshot=PRICE,
    )


def test_record_appends_jsonl_and_round_trips(tmp_path: Path):
    telemetry = Telemetry(tmp_path / "run")
    telemetry.record(_rec("sast", "ai-sast", 0.5))
    telemetry.record(_rec("auditor", "audit", 0.25))

    path = tmp_path / "run" / "spend.jsonl"
    assert path.exists()
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2

    round_tripped = [SpendRecord.model_validate_json(line) for line in lines]
    assert round_tripped[0].agent == "sast"
    assert round_tripped[0].usd == pytest.approx(0.5)
    assert round_tripped[1].agent == "auditor"
    assert round_tripped[1].price_snapshot == PRICE


def test_totals_aggregates_by_agent_and_phase(tmp_path: Path):
    telemetry = Telemetry(tmp_path / "run")
    telemetry.record(_rec("sast", "ai-sast", 0.5, input_tokens=100, output_tokens=50))
    telemetry.record(_rec("sast", "ai-sast", 0.3, input_tokens=80, output_tokens=20))
    telemetry.record(_rec("report", "report", 0.1, input_tokens=10, output_tokens=5))

    totals = telemetry.totals()
    assert totals["by_agent"]["sast"] == pytest.approx(0.8)
    assert totals["by_agent"]["report"] == pytest.approx(0.1)
    assert totals["by_phase"]["ai-sast"] == pytest.approx(0.8)
    assert totals["by_phase"]["report"] == pytest.approx(0.1)
    assert totals["total_usd"] == pytest.approx(0.9)
    assert totals["total_tokens"] == 100 + 50 + 80 + 20 + 10 + 5


def test_totals_on_empty_telemetry(tmp_path: Path):
    telemetry = Telemetry(tmp_path / "run")
    totals = telemetry.totals()
    assert totals == {"by_agent": {}, "by_phase": {}, "total_usd": 0.0, "total_tokens": 0}


def test_summarize_spend_groups_by_agent_phase(tmp_path: Path) -> None:
    price = {"input": 1.0, "cached_input": 0.1, "output": 2.0}
    rows = [
        {"run_id": "r", "agent": "sast", "phase": "ai-sast", "model": "m", "input_tokens": 1000,
         "cached_input_tokens": 800, "cache_write_tokens": 100, "output_tokens": 10, "usd": 0.5,
         "latency_ms": 1200, "price_snapshot": price},
        {"run_id": "r", "agent": "sast", "phase": "ai-sast", "model": "m", "input_tokens": 1000,
         "cached_input_tokens": 0, "output_tokens": 10, "usd": 0.5, "price_snapshot": price},
    ]
    (tmp_path / "spend.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    [row] = summarize_spend(tmp_path)
    assert row["calls"] == 2 and row["input_tokens"] == 2000 and row["cached_tokens"] == 800
    assert row["cache_write_tokens"] == 100 and row["latency_ms_total"] == 1200
    assert row["cache_hit_rate"] == 0.4 and row["usd"] == 1.0
