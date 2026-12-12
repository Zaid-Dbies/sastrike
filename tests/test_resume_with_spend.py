"""Reproduces the bug "Resume rebuilds state from memory, not from disk":

- `Run.load()` built a fresh `BudgetGovernor` with `spent_usd = 0.0` even though `spend.jsonl` on
  disk showed money already spent (governor/budget.py, orchestrator/run.py). Every resume got the
  full budget again.
- `EventBus` always started `_seq = 0`, so a resumed run's events restarted numbering even though
  events.jsonl on disk already had later seqs (orchestrator/bus.py). This breaks replay ordering.

Every test here builds a run dir by hand (manifest.json + spend.jsonl + events.jsonl) and calls
`Run.load()` directly -- no scan, no model calls, no network."""

from __future__ import annotations

import json
from pathlib import Path

from sastrike.config import load_config
from sastrike.governor.telemetry import SpendRecord
from sastrike.orchestrator.bus import EventBus
from sastrike.orchestrator.run import Run, RunManifest, RunStatus


def _isolated_config(tmp_path: Path):
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    return cfg, models_cfg, settings


def _write_manifest(run_dir: Path, run_id: str, *, budget_usd: float) -> None:
    manifest = RunManifest(
        run_id=run_id,
        target_root=str(run_dir),  # never read from disk by Run.load; any path is fine
        target_name="sample-app",
        status=RunStatus.PAUSED,
        budget_usd=budget_usd,
    )
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(json.dumps(manifest.model_dump(mode="json")), encoding="utf-8")


def _write_spend(run_dir: Path, run_id: str, amounts: list[float], *, trailing_garbage: bool = False) -> None:
    """Writes one SpendRecord per amount; Telemetry.totals()['total_usd'] sums rec.usd."""
    lines = []
    for i, usd in enumerate(amounts):
        rec = SpendRecord(
            run_id=run_id,
            agent="sast",
            phase="ai-sast",
            model="gpt-5.5",
            input_tokens=1000,
            output_tokens=100,
            usd=usd,
            price_snapshot={"input": 5.0, "cached_input": 0.5, "output": 30.0},
        )
        lines.append(rec.model_dump_json())
    text = "\n".join(lines) + "\n"
    if trailing_garbage:
        # Simulates a crash mid-write: Telemetry.record()'s fh.write() + fh.flush() is not atomic
        # across the whole line, so a kill -9 between the two can leave a truncated final line.
        text += '{"ts": "2026-09-27T00:00:00Z", "run_id": "' + run_id + '", "agent": "sast", "usd": 9'
    (run_dir / "spend.jsonl").write_text(text, encoding="utf-8")


def _write_events(run_dir: Path, run_id: str, seqs: list[int], *, trailing_garbage: bool = False) -> None:
    lines = []
    for seq in seqs:
        lines.append(
            json.dumps(
                {
                    "schema_version": "1",
                    "seq": seq,
                    "run_id": run_id,
                    "kind": "cost.charged",
                    "ts": "2026-09-27T00:00:00Z",
                    "agent": "sast",
                    "payload": {},
                }
            )
        )
    text = "\n".join(lines) + "\n"
    if trailing_garbage:
        # Simulates a crash mid-write: emit()'s fh.write() + fh.flush() is not atomic across the
        # whole line, so a kill -9 between the two can leave a truncated final line on disk.
        text += '{"schema_version": "1", "seq": 999, "run_id": "' + run_id + '", "kind": "cost.char'
    (run_dir / "events.jsonl").write_text(text, encoding="utf-8")


# --------------------------------------------------------------------------------------------------
# The reference scenario: spend.jsonl totals $6.43, events.jsonl ends at seq 413.
# --------------------------------------------------------------------------------------------------


def test_resume_hydrates_governor_spend_from_disk(tmp_path: Path) -> None:
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    run_id = "20260923-140702-0495e7"
    run_dir = cfg.runs_path() / run_id

    _write_manifest(run_dir, run_id, budget_usd=11.0)
    _write_spend(run_dir, run_id, [3.21, 3.22])  # totals 6.43
    _write_events(run_dir, run_id, [0, 413])

    run = Run.load(run_id, cfg, models_cfg, settings)

    assert run.governor.spent_usd == 6.43


def test_resume_continues_event_seq_from_disk(tmp_path: Path) -> None:
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    run_id = "20260923-140702-0495e7"
    run_dir = cfg.runs_path() / run_id

    _write_manifest(run_dir, run_id, budget_usd=11.0)
    _write_spend(run_dir, run_id, [3.21, 3.22])
    _write_events(run_dir, run_id, [0, 413])

    run = Run.load(run_id, cfg, models_cfg, settings)
    event = run.bus.emit("run.resumed")  # type: ignore[arg-type]

    assert event.seq == 414


def test_resume_with_no_spend_yet_hydrates_zero(tmp_path: Path) -> None:
    """No spend.jsonl at all (a run paused before its first spend) -> spent_usd stays 0.0, not an
    error."""
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    run_id = "20260923-000000-000000"
    run_dir = cfg.runs_path() / run_id
    _write_manifest(run_dir, run_id, budget_usd=11.0)

    run = Run.load(run_id, cfg, models_cfg, settings)

    assert run.governor.spent_usd == 0.0


def test_missing_events_file_seeds_seq_zero(tmp_path: Path) -> None:
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    run_id = "20260923-000000-000001"
    run_dir = cfg.runs_path() / run_id
    _write_manifest(run_dir, run_id, budget_usd=11.0)

    run = Run.load(run_id, cfg, models_cfg, settings)
    event = run.bus.emit("run.resumed")  # type: ignore[arg-type]

    assert event.seq == 0


def test_corrupt_trailing_event_line_is_skipped_when_seeding_seq(tmp_path: Path) -> None:
    """An append-only events.jsonl can end with a partial line after a crash mid-write. Seeding must
    skip it and use the last line that DOES parse, not raise and not seed from garbage."""
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    run_id = "20260923-000000-000002"
    run_dir = cfg.runs_path() / run_id
    _write_manifest(run_dir, run_id, budget_usd=11.0)
    _write_events(run_dir, run_id, [0, 413], trailing_garbage=True)

    run = Run.load(run_id, cfg, models_cfg, settings)
    event = run.bus.emit("run.resumed")  # type: ignore[arg-type]

    assert event.seq == 414


def test_corrupt_trailing_spend_line_is_skipped_on_load(tmp_path: Path) -> None:
    """spend.jsonl hydration must be as crash-safe as events.jsonl
    seq-seeding. Telemetry.record() writes with fh.write()+fh.flush(), no fsync -- a crash mid-append
    can leave a truncated trailing line. Run.load() must still succeed, with spent_usd equal to the
    sum of the VALID lines (the corrupt trailing one is skipped, not counted, not raised)."""
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    run_id = "20260923-000000-000003"
    run_dir = cfg.runs_path() / run_id
    _write_manifest(run_dir, run_id, budget_usd=11.0)
    _write_spend(run_dir, run_id, [3.21, 3.22], trailing_garbage=True)

    run = Run.load(run_id, cfg, models_cfg, settings)

    assert run.governor.spent_usd == 6.43


def test_corrupt_non_trailing_spend_line_is_skipped(tmp_path: Path) -> None:
    """For a corrupt line that is NOT the last one,
    apply the same policy the bus uses -- i.e. skip it (log a warning), don't raise. Unfsynced
    appends give no ordering guarantee that only the physically-last line can be the
    incompletely-persisted one, so position isn't treated as meaningful; totals() must still
    succeed and count only the valid lines."""
    from sastrike.governor.telemetry import Telemetry

    run_dir = tmp_path / "runs" / "corrupt-middle"
    run_dir.mkdir(parents=True)
    (run_dir / "spend.jsonl").write_text(
        "not valid json at all\n"
        + SpendRecord(
            run_id="corrupt-middle", agent="sast", phase="ai-sast", model="gpt-5.5",
            input_tokens=1000, output_tokens=100, usd=1.0,
            price_snapshot={"input": 5.0, "cached_input": 0.5, "output": 30.0},
        ).model_dump_json()
        + "\n",
        encoding="utf-8",
    )

    totals = Telemetry(run_dir).totals()

    assert totals["total_usd"] == 1.0


def test_event_bus_from_run_dir_seeds_seq_directly() -> None:
    """Unit-level check on EventBus.from_run_dir itself, independent of Run.load."""
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        run_dir = Path(d)
        run_id = "unit-test-run"
        _write_events(run_dir, run_id, [0, 5, 413])

        bus = EventBus.from_run_dir(run_id, run_dir)

        assert bus.next_seq == 414


# --------------------------------------------------------------------------------------------------
# _step_estimate: skipped once already checkpointed, but the budget comparison is refreshed against
# the CURRENT manifest.budget_usd so `resume --budget X` (raise_budget) can clear a prior pause.
# --------------------------------------------------------------------------------------------------


def _make_target(tmp_path: Path) -> Path:
    root = tmp_path / "sample-app"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
    return root


async def _run_estimate_twice(tmp_path: Path, *, first_budget: float, second_budget: float | None):
    from sastrike.orchestrator.loop import _step_analysis_set, _step_estimate
    from sastrike.target.loader import load_target

    cfg, models_cfg, settings = _isolated_config(tmp_path)
    root = _make_target(tmp_path)
    target = load_target(root)
    run = Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=first_budget)

    aset = await _step_analysis_set(run)
    first = await _step_estimate(run, aset)
    assert run.checkpoint.is_done("estimate:main")

    if second_budget is not None:
        run.manifest.budget_usd = second_budget
        run.save()

    reloaded = Run.load(run.run_id, cfg, models_cfg, settings)
    aset2 = await _step_analysis_set(reloaded)
    second = await _step_estimate(reloaded, aset2)
    return first, second


def test_step_estimate_skips_recompute_once_checkpointed(tmp_path: Path) -> None:
    import asyncio

    first, second = asyncio.run(_run_estimate_twice(tmp_path, first_budget=10.0, second_budget=None))

    # Same total_usd -- proof the expensive token-based estimate was NOT recomputed, just reloaded.
    assert second.total_usd == first.total_usd


def test_step_estimate_reflects_raised_budget_without_recompute(tmp_path: Path) -> None:
    """The scenario the budget re-check exists for: a run paused because its estimate exceeded budget,
    then resumed with a raised budget. The cached estimate must be re-checked against the NEW budget
    (not the stale one baked into estimate.json), or `resume --budget X` could never clear the pause."""
    import asyncio

    first, second = asyncio.run(
        _run_estimate_twice(tmp_path, first_budget=0.0000001, second_budget=1000.0)
    )

    assert first.within_budget is False
    assert second.within_budget is True
    assert second.budget_usd == 1000.0
    assert second.total_usd == first.total_usd  # still not recomputed, just re-compared
