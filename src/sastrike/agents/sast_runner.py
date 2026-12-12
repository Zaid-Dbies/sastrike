"""Orchestration for the `ai-sast` phase.

One `SastAgent.run_slice()` call per FeatureSlice, largest (`est_tokens`) first, then one call per
shared-file sweep batch (lines of shared files — sinks, partial flows, engine findings — that a whole-file
prompt used to show but no module extract / the global context now does; see
context.build_shared_sweep_contexts), then one call per sweep batch (indexed-only files with >=1 sink, not
reachable from any route). Checkpointed per unit (`ai-sast:<slice_id>` / `ai-sast:shared-sweep:<n>` /
`ai-sast:sweep:<n>`) so a killed/resumed run skips whatever already finished.
`BudgetPaused` from the router propagates after the checkpoint is saved — loop.py's pause handling
takes it from there. Any OTHER exception from one unit (a bad model response, a tool crash) is isolated:
the unit is recorded in coverage.json `failed_units` (not checkpointed, so a resume retries it) and the
remaining units still run. Only when every attempted unit failed does run_sast raise.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sastrike.agents.context import (
    SliceContext,
    build_shared_sweep_contexts,
    build_slice_context,
    build_sweep_contexts,
)
from sastrike.agents.global_context import GlobalSecurityContext, build_global_security_context
from sastrike.agents.sast import SastAgent
from sastrike.agents.tools import build_tools
from sastrike.contracts.finding import Engine, Finding
from sastrike.governor.budget import BudgetPaused
from sastrike.index.db import CodeIndexDB
from sastrike.index.slices import shared_files
from sastrike.kb.hints import lessons_for, load_lessons
from sastrike.logging import get_logger
from sastrike.orchestrator.run import atomic_write_json
from sastrike.redaction.redactor import redacted_reason

log = get_logger(__name__)

# No per-agent "context window" knob exists in config/models.yaml, so these are fixed defaults: a
# generous per-slice input budget, and ~40k tokens for sweep batches.
SLICE_MAX_TOKENS = 100_000
SWEEP_MAX_TOKENS = 40_000


def _reserve_for_slice(run: Any, est_tokens: int) -> None:
    """Pre-flight budget check before spending time building a full context / making a multi-turn
    tool-calling call: estimate = context tokens + this agent's max_output_tokens. Raises BudgetPaused
    immediately if that alone would exceed the run's budget. The actual per-turn charging happens
    inside router.complete_with_tools(); this is purely a cheap feasibility probe, so the reservation
    is released right back."""
    from sastrike.router.base import Usage
    from sastrike.router.pricing import price_for, usd_for

    config = run.router.config_for("sast")
    price = price_for(config.model, run.models_cfg.prices)
    est_usd = usd_for(Usage(input_tokens=est_tokens, output_tokens=config.max_output_tokens), price)
    reservation_id = run.governor.reserve(agent="sast", phase="ai-sast", est_usd=est_usd)
    run.governor.release(reservation_id)


def _all_ai_sast_findings(run: Any) -> list[Finding]:
    """Last record per id from findings.jsonl, filtered to engine=AI_SAST — includes findings from
    slices completed in a previous (resumed) run, not just this call's."""
    path = run.run_dir / "findings.jsonl"
    if not path.is_file():
        return []
    last: dict[str, Finding] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        f = Finding.model_validate_json(line)
        last[f.id] = f
    return [f for f in last.values() if f.engine == Engine.AI_SAST]


def _record_failure(run: Any, coverage: dict[str, Any], unit: str, exc: BaseException) -> None:
    reason = redacted_reason(exc, getattr(run.cfg, "redaction", None))
    coverage["failed_units"].append({"unit": unit, "status": "failed", "reason": reason})
    log.warning("sast.unit_failed", unit=unit, reason=reason)
    # Loud, not just a coverage line: the run still ends COMPLETED, so the dashboard/events must say so.
    bus = getattr(run, "bus", None)
    if bus is not None:
        from sastrike.contracts.events import EventKind

        bus.emit(
            EventKind.LOG, level="warning",
            message=f"AI-SAST unit {unit} failed ({type(exc).__name__}) — `sastrike resume {run.run_id}` retries it",
            unit=unit, error_class=type(exc).__name__, reason=reason,
        )


class AllUnitsFailed(RuntimeError):
    """Every ai-sast unit attempted in this call raised — nothing to continue with."""


def _write_coverage(run: Any, coverage: dict[str, Any]) -> None:
    out = dict(coverage)
    out["files_seen_by_ai"] = sorted(coverage["files_seen_by_ai"])
    atomic_write_json(run.run_dir / "agents" / "sast" / "coverage.json", out)


@dataclass
class SastPlan:
    """Every context the ai-sast phase will send, built up front (deterministic, no model calls)."""

    slices: list[Any]
    slice_ctxs: list[SliceContext]
    shared_sweep: list[SliceContext]
    sweep: list[SliceContext]
    global_ctx: GlobalSecurityContext

    def units(self) -> list[tuple[str, SliceContext]]:
        """(checkpoint unit, context) in the order run_sast sends them."""
        return (
            [(f"ai-sast:{sl.id}", ctx) for sl, ctx in zip(self.slices, self.slice_ctxs, strict=True)]
            + [(f"ai-sast:shared-sweep:{n}", ctx) for n, ctx in enumerate(self.shared_sweep)]
            + [(f"ai-sast:sweep:{n}", ctx) for n, ctx in enumerate(self.sweep)]
        )


def plan_sast(run: Any, db: CodeIndexDB, redacted_root: Path) -> SastPlan:
    """The contexts `run_sast` sends — also used by `sastrike egress-preview`, so the preview is built by
    the same code. All slice contexts come first: the shared-file sweep is whatever they collectively
    leave uncovered, and it must be identical on resume."""
    slices = sorted(db.slices(), key=lambda s: s.est_tokens, reverse=True)
    threshold = getattr(run.cfg, "shared_file_threshold", 3)
    shared = shared_files(slices, threshold)
    global_ctx = build_global_security_context(db, slices, redacted_root, threshold)
    slice_ctxs = [
        build_slice_context(db, run, sl, max_tokens=SLICE_MAX_TOKENS, redacted_root=redacted_root, shared=shared)
        for sl in slices
    ]
    shared_sweep = build_shared_sweep_contexts(
        db, run, slices, slice_ctxs, redacted_root=redacted_root, global_ctx=global_ctx, max_tokens=SWEEP_MAX_TOKENS,
    )
    sweep = build_sweep_contexts(db, run, max_tokens=SWEEP_MAX_TOKENS, redacted_root=redacted_root)
    return SastPlan(slices, slice_ctxs, shared_sweep, sweep, global_ctx)


async def run_sast(run: Any, db: CodeIndexDB, aset: Any) -> list[Finding]:
    redacted_root = run.run_dir / "redacted"
    agent = SastAgent(run=run, aset=aset, redacted_root=redacted_root, db=db)
    agent.spawn()
    tools = build_tools(run, db, redacted_root, aset)

    plan = plan_sast(run, db, redacted_root)
    slices, slice_ctxs, shared_sweep, sweep = plan.slices, plan.slice_ctxs, plan.shared_sweep, plan.sweep
    global_ctx = plan.global_ctx
    cache_key = f"sastrike:{run.run_id}:sast"
    log.info("sast.global_context", tokens=global_ctx.tokens, files=global_ctx.files)

    # Loaded once per run: the user's own past decisions (read-only, never creates a KB file). Each
    # unit's own lessons_for() call below filters/caps this per its own files/stack/categories.
    project_verdicts, global_lessons = load_lessons(run)

    coverage: dict[str, Any] = {
        "slices_done": 0, "slices_total": len(slices),
        "shared_sweep_batches_done": 0, "shared_sweep_batches_total": len(shared_sweep),
        "sweep_batches_done": 0, "sweep_batches_total": len(sweep),
        "files_seen_by_ai": set(), "tool_calls": 0,
        "global_context_tokens": global_ctx.tokens, "global_context_files": global_ctx.files,
        "failed_units": [],
    }
    attempted = 0  # units actually sent this call (not already checkpointed)
    first_failure: BaseException | None = None

    def _all_failed_error(scope: str) -> AllUnitsFailed:
        _write_coverage(run, coverage)
        units = ", ".join(f["unit"] for f in coverage["failed_units"][:5])
        return AllUnitsFailed(f"every ai-sast {scope} failed ({len(coverage['failed_units'])}: {units})")
    for sl in slices:
        if run.checkpoint.is_done(f"ai-sast:{sl.id}"):
            coverage["slices_done"] += 1

    max_parallel = getattr(run.cfg, "swarm_max_parallel", 5)
    _semaphore = asyncio.Semaphore(max_parallel)
    _cancel = asyncio.Event()

    async def _run_one(i: int, sl: Any, ctx: Any) -> set[str]:
        if _cancel.is_set():
            return set()
        async with _semaphore:
            if _cancel.is_set():
                return set()
            unit = f"ai-sast:{sl.id}"
            if run.checkpoint.is_done(unit):
                return set()
            nonlocal attempted, first_failure
            attempted += 1
            try:
                _reserve_for_slice(run, ctx.est_tokens + global_ctx.tokens)
                ctx.lessons = lessons_for(ctx, project_verdicts, global_lessons, run.cfg.kb.hints_max_tokens)
                try:
                    await agent.run_slice(
                        ctx, tools=tools, index=i, total=len(slices),
                        global_ctx=global_ctx, cache_key=cache_key,
                    )
                except BudgetPaused:
                    raise
                except Exception as exc:  # noqa: BLE001 - isolate: one bad model response never kills the scan
                    first_failure = first_failure or exc
                    _record_failure(run, coverage, unit, exc)
                    _write_coverage(run, coverage)
                    return set()
                # Write before mark: run_slice has already appended + fsynced this unit's findings
                # (append_jsonl / validate_and_emit), so the mark below can never outrun them.
                run.checkpoint.mark_done(unit)
                run.save_checkpoint()
                files = set(f.path for f in ctx.files)
                coverage["files_seen_by_ai"].update(files)
                coverage["tool_calls"] = agent.tool_calls_count
                coverage["slices_done"] += 1
                _write_coverage(run, coverage)
                return files
            except Exception:
                # BudgetPaused, or our own bookkeeping (checkpoint / coverage write) failing: stop the rest.
                _cancel.set()
                raise

    try:
        gather_results = await asyncio.gather(
            *[_run_one(i, sl, ctx) for i, (sl, ctx) in enumerate(zip(slices, slice_ctxs), start=1)],
            return_exceptions=True,
        )

        _budget_exc: BudgetPaused | None = None
        for r in gather_results:
            if isinstance(r, BudgetPaused):
                if _budget_exc is None:
                    _budget_exc = r
            elif isinstance(r, Exception):
                raise r

        if _budget_exc is not None:
            run.save_checkpoint()
            _write_coverage(run, coverage)
            raise _budget_exc
        # "Every slice failed" counts slices already done in a previous (resumed) call as successes.
        if attempted and coverage["failed_units"] and coverage["slices_done"] == 0:
            raise _all_failed_error("slice") from first_failure

        async def _run_batch(unit: str, ctx: Any, index: int, total: int, done_key: str) -> None:
            nonlocal attempted, first_failure
            attempted += 1
            _reserve_for_slice(run, ctx.est_tokens + global_ctx.tokens)
            ctx.lessons = lessons_for(ctx, project_verdicts, global_lessons, run.cfg.kb.hints_max_tokens)
            try:
                await agent.run_slice(
                    ctx, tools=tools, index=index, total=total, global_ctx=global_ctx, cache_key=cache_key,
                )
            except BudgetPaused:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate, like a slice
                first_failure = first_failure or exc
                _record_failure(run, coverage, unit, exc)
                _write_coverage(run, coverage)
                return
            coverage["files_seen_by_ai"].update(f.path for f in ctx.files)
            coverage["tool_calls"] = agent.tool_calls_count
            run.checkpoint.mark_done(unit)
            run.save_checkpoint()
            coverage[done_key] += 1
            _write_coverage(run, coverage)

        for n, ctx in enumerate(shared_sweep):
            unit = f"ai-sast:shared-sweep:{n}"
            if run.checkpoint.is_done(unit):
                coverage["shared_sweep_batches_done"] += 1
                continue

            await _run_batch(unit, ctx, n + 1, len(shared_sweep), "shared_sweep_batches_done")

        for n, ctx in enumerate(sweep):
            unit = f"ai-sast:sweep:{n}"
            if run.checkpoint.is_done(unit):
                coverage["sweep_batches_done"] += 1
                continue

            await _run_batch(unit, ctx, n + 1, len(sweep), "sweep_batches_done")
    except BudgetPaused:
        run.save_checkpoint()
        _write_coverage(run, coverage)
        raise

    units_done = (
        coverage["slices_done"] + coverage["shared_sweep_batches_done"] + coverage["sweep_batches_done"]
    )
    if attempted and coverage["failed_units"] and units_done == 0:
        raise _all_failed_error("unit") from first_failure
    _write_coverage(run, coverage)
    agent.done()
    from sastrike.orchestrator.approvals import canonical_by_fingerprint
    raw = _all_ai_sast_findings(run)
    return list(canonical_by_fingerprint(raw).values())
