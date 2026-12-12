"""Calibration: per-agent (actual USD / estimated USD) ratio from past runs, used to correct the next
estimate. Persisted at `<runs_dir>/calibration.json`, keyed by agent, keeping the last 10 ratios and
their median as the current factor.

Deliberately parses `estimate.json` / `spend.jsonl` as plain JSON rather than importing
`governor.estimator.CostEstimate` / `governor.telemetry.SpendRecord`, to avoid a governor.estimator <->
governor.calibration import cycle (estimator needs CalibrationFactors)."""

from __future__ import annotations

import json
from pathlib import Path
from statistics import median

from sastrike.logging import get_logger

logger = get_logger(__name__)

HISTORY_LIMIT = 10


class CalibrationFactors(dict[str, float]):
    """agent -> calibration factor. Missing agents default to 1.0 (no adjustment yet)."""

    def __missing__(self, key: str) -> float:
        return 1.0


def _calibration_path(runs_dir: Path) -> Path:
    return Path(runs_dir) / "calibration.json"


def load_calibration(runs_dir: Path) -> CalibrationFactors:
    path = _calibration_path(runs_dir)
    factors = CalibrationFactors()
    if not path.exists():
        return factors
    raw = json.loads(path.read_text(encoding="utf-8"))
    for agent, entry in raw.items():
        history = entry.get("history") or []
        if history:
            factors[agent] = entry.get("factor", median(history))
    return factors


def update_calibration(runs_dir: Path, run_dir: Path) -> CalibrationFactors:
    """Reads `run_dir/estimate.json` (a CostEstimate) and `run_dir/spend.jsonl` (SpendRecords),
    computes actual/estimated USD per agent, appends each ratio to that agent's history (last 10
    kept), stores the median as the factor, and returns the resulting CalibrationFactors."""
    runs_dir = Path(runs_dir)
    run_dir = Path(run_dir)
    estimate_path = run_dir / "estimate.json"
    spend_path = run_dir / "spend.jsonl"
    calibration_path = _calibration_path(runs_dir)

    if not estimate_path.exists():
        logger.warning("calibration.no_estimate", run_dir=str(run_dir))
        return load_calibration(runs_dir)

    estimate_data = json.loads(estimate_path.read_text(encoding="utf-8"))
    estimated_by_agent: dict[str, float] = {
        item["agent"]: item["usd"] for item in estimate_data.get("per_agent", [])
    }

    actual_by_agent: dict[str, float] = {}
    if spend_path.exists():
        with spend_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                agent = rec.get("agent")
                if agent is None:
                    continue
                actual_by_agent[agent] = actual_by_agent.get(agent, 0.0) + float(rec.get("usd", 0.0))

    raw: dict[str, dict] = {}
    if calibration_path.exists():
        raw = json.loads(calibration_path.read_text(encoding="utf-8"))

    for agent, estimated_usd in estimated_by_agent.items():
        actual_usd = actual_by_agent.get(agent)
        if actual_usd is None or estimated_usd <= 0:
            continue
        ratio = actual_usd / estimated_usd
        entry = raw.get(agent, {"history": []})
        history = list(entry.get("history", []))
        history.append(ratio)
        history = history[-HISTORY_LIMIT:]
        entry["history"] = history
        entry["factor"] = median(history)
        raw[agent] = entry

    calibration_path.parent.mkdir(parents=True, exist_ok=True)
    calibration_path.write_text(json.dumps(raw, indent=2, sort_keys=True), encoding="utf-8")

    factors = CalibrationFactors()
    for agent, entry in raw.items():
        history = entry.get("history") or []
        if history:
            factors[agent] = entry.get("factor", median(history))
    return factors
