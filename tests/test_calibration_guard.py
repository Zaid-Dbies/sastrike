"""Calibration corrects the next estimate by what past scans really cost. Two things made it wrong:
a scan whose AI review mostly failed (a rate limit, say) cost almost nothing and was recorded as if
that were the true price; and one odd scan could pull an estimate to a hundredth of the real cost."""

from __future__ import annotations

import json
from pathlib import Path

from sastrike.governor.calibration import (
    MAX_FACTOR,
    MIN_FACTOR,
    load_calibration,
    update_calibration,
)


def _run(tmp_path: Path, name: str, *, estimated: dict[str, float], spent: dict[str, float], failed_units: int = 0) -> Path:
    run_dir = tmp_path / "runs" / name
    (run_dir / "agents" / "sast").mkdir(parents=True)
    (run_dir / "estimate.json").write_text(
        json.dumps({"per_agent": [{"agent": a, "usd": usd} for a, usd in estimated.items()]}), encoding="utf-8"
    )
    (run_dir / "spend.jsonl").write_text(
        "".join(json.dumps({"agent": a, "usd": usd}) + "\n" for a, usd in spent.items()), encoding="utf-8"
    )
    failed = [{"unit": f"ai-sast:{n}", "status": "failed", "reason": "429"} for n in range(failed_units)]
    (run_dir / "agents" / "sast" / "coverage.json").write_text(json.dumps({"failed_units": failed}), encoding="utf-8")
    return run_dir


def test_a_scan_whose_ai_review_partly_failed_does_not_teach_the_estimator(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    update_calibration(runs, _run(tmp_path, "good", estimated={"sast": 2.0, "auditor": 1.0}, spent={"sast": 2.4, "auditor": 0.9}))
    after = update_calibration(
        runs, _run(tmp_path, "rate-limited", estimated={"sast": 2.0, "auditor": 1.0}, spent={"sast": 0.1, "auditor": 0.05}, failed_units=40)
    )
    assert after["sast"] == 1.2 and after["auditor"] == 0.9
    history = json.loads((runs / "calibration.json").read_text(encoding="utf-8"))
    assert history["sast"]["history"] == [1.2]


def test_one_odd_scan_cannot_shrink_or_blow_up_the_next_estimate_without_limit(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    after = update_calibration(runs, _run(tmp_path, "odd", estimated={"sast": 2.0, "auditor": 1.0}, spent={"sast": 80.0, "auditor": 0.007}))
    assert after["auditor"] == MIN_FACTOR and after["sast"] == MAX_FACTOR
    assert load_calibration(runs)["auditor"] == MIN_FACTOR


def test_a_factor_already_saved_outside_the_limits_is_brought_back_inside(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    (runs / "calibration.json").write_text(json.dumps({"auditor": {"factor": 0.007, "history": [0.007]}}), encoding="utf-8")
    assert load_calibration(runs)["auditor"] == MIN_FACTOR
