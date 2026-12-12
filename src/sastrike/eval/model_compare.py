"""Model comparison harness: "does a cheaper model detect less?"

Re-runs the `ai-sast` phase over the SAME FeatureSlices an existing run already analyzed, once per
candidate model, holding everything else fixed (index.sqlite, redacted/ view, analysis set, the exact
SliceContext objects `agents/sast_runner.py` would have built). Spend/recall/precision differences are
then attributable to the model alone, not to different context or different scope.

REUSES the existing run's `index.sqlite`, `redacted/`, and `aset.json` — the engine/redaction phases are
never re-run. Findings for each model go to `runs/<run_id>/compare/<model>/findings.jsonl`, written by
`SastAgent.run_slice()` exactly as production does (structured output -> Finding -> validate_and_emit ->
flow-step validation). The ORIGINAL run's `findings.jsonl` / `checkpoint.json` are never opened for
writing.

CLI:
    uv run python -m sastrike.eval.model_compare --run <run_id> --models gpt-5.4,gpt-5.1 \\
        --gt <path/to/GROUND-TRUTH.yaml> [--budget 2.5] [--slices N] [--baseline-model gpt-5.5]

Budget: a hard USD cap across every model in --models (the reused baseline model costs nothing here).
Each model gets its own BudgetGovernor with cap = (budget remaining after prior models) / (models left) —
so an early model finishing under its share leaves more for the next one. A model that hits its cap
raises BudgetPaused; the harness records the partial result and moves on to the next model.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sastrike.agents.context import SliceContext, build_shared_sweep_contexts, build_slice_context
from sastrike.agents.global_context import GlobalSecurityContext, build_global_security_context
from sastrike.agents.sast import SastAgent
from sastrike.agents.sast_runner import SLICE_MAX_TOKENS
from sastrike.agents.tools import build_tools
from sastrike.config import SastrikeConfig, ModelsConfig, Settings, load_config
from sastrike.contracts.finding import Finding
from sastrike.contracts.index import AnalysisSet
from sastrike.governor.budget import BudgetGovernor, BudgetPaused
from sastrike.governor.telemetry import Telemetry
from sastrike.index.db import CodeIndexDB
from sastrike.index.slices import shared_files
from sastrike.orchestrator.bus import EventBus
from sastrike.orchestrator.run import atomic_write_json
from sastrike.router.router import ModelRouter
from sastrike.target.loader import Target

DEFAULT_BUDGET_USD = 2.5
DEFAULT_BASELINE_MODEL = "gpt-5.5"


# ---------------------------------------------------------------- stand-ins for orchestrator.run.Run
#
# SastAgent / build_slice_context only need a small slice of Run's surface: `run_dir` (context builder reads `run_dir/findings.jsonl` for
# non-AI engine findings already in the slice) and, for the agent itself, `run_id`/`run_dir`/`bus`/
# `router`/`target.root`. Two separate stand-ins on purpose: the context builder must read the
# ORIGINAL run's findings.jsonl (so every model sees identical engine-findings context) while the
# agent must write to THIS model's own output dir — never the original run dir.


class _ContextRunView:
    """Read-only stand-in for `Run`, pointed at the ORIGINAL run dir, used only so
    `build_slice_context` sees the same non-AI engine findings the real sast_runner saw."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir


class _CompareRun:
    """Stand-in for `Run`, pointed at `runs/<run_id>/compare/<model>/`. Never touches the original
    run's findings.jsonl / checkpoint.json."""

    def __init__(
        self, *, run_id: str, run_dir: Path, target_root: Path, bus: EventBus, router: ModelRouter
    ) -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.target = Target(root=target_root, name=target_root.name)
        self.bus = bus
        self.router = router


# ---------------------------------------------------------------- loading the existing run


def get_slice_ids(run_dir: Path) -> list[str]:
    """`ai-sast:<slice_id>` units from `run_dir/checkpoint.json`, in the order they were completed.
    Sweep-batch units (`ai-sast:sweep:<n>`) AND shared-file-sweep units (`ai-sast:shared-sweep:<n>`) are
    excluded — this harness compares slice-level detection.
    `db.slice(id_)` only knows about real FeatureSlice ids, so leaving either prefix in here would make
    `build_contexts` raise KeyError (a shared-file sweep unit id like
    "shared-sweep:0" is not a slice id)."""
    data = json.loads((run_dir / "checkpoint.json").read_text(encoding="utf-8"))
    out: list[str] = []
    for unit in data.get("completed_units", []):
        if not unit.startswith("ai-sast:"):
            continue
        rest = unit.split(":", 1)[1]
        if rest.startswith(("sweep:", "shared-sweep:")):
            continue
        out.append(rest)
    return out


def load_aset(run_dir: Path) -> AnalysisSet:
    return AnalysisSet.model_validate_json((run_dir / "aset.json").read_text(encoding="utf-8"))


def build_contexts(
    run_dir: Path, db: CodeIndexDB, slice_ids: list[str], *, shared_file_threshold: int = 3,
) -> tuple[list[SliceContext], GlobalSecurityContext, list[SliceContext]]:
    """The same SliceContext objects `agents/sast_runner.run_sast` would have built for these slice
    ids: same SLICE_MAX_TOKENS, same redacted/ view, same (largest-first) ordering, same source of
    engine-findings context (the original run's findings.jsonl, read-only) — plus the SAME (once-built,
    byte-identical) GlobalSecurityContext production would have sent first in every request, so a model
    comparison measures the shipped prompt shape, not a different one.

    `shared` (which files count as "shared infrastructure") and the GlobalSecurityContext are computed
    from EVERY slice in the index (`db.slices()`), never just the requested `slice_ids` subset — exactly
    like `sast_runner.run_sast` does. Building them from only the selected slices would silently change
    which files clear `shared_file_threshold` and what the GSC contains, contradicting this function's
    own promise of "the SAME GlobalSecurityContext production would have sent". All per-slice contexts
    are built once (for every slice) and then the requested subset is selected from that single build,
    so the returned SliceContext objects are byte-identical to a real run's, not a second independent
    build that merely resembles one.

    Also returns the shared-file sweep batches (`build_shared_sweep_contexts`) computed the same way —
    over every slice's context, not just the subset — so a compare run can include them (same coverage
    guarantee as production; see `_main_async`). Raises KeyError if any `slice_ids` entry is not a real
    FeatureSlice id (e.g. a `shared-sweep:<n>` / `sweep:<n>` unit id that should have been filtered out
    by `get_slice_ids` before reaching here)."""
    redacted_root = run_dir / "redacted"
    ctx_run = _ContextRunView(run_dir)

    all_slices = sorted(db.slices(), key=lambda s: s.est_tokens, reverse=True)
    shared = shared_files(all_slices, shared_file_threshold)
    global_ctx = build_global_security_context(db, all_slices, redacted_root, shared_file_threshold)

    all_contexts = [
        build_slice_context(
            db, ctx_run, sl, max_tokens=SLICE_MAX_TOKENS, redacted_root=redacted_root, shared=shared,
        )
        for sl in all_slices
    ]
    by_id = {c.slice_id: c for c in all_contexts}
    missing = [sid for sid in slice_ids if sid not in by_id]
    if missing:
        raise KeyError(f"slice id(s) {missing!r} not found in {run_dir / 'index.sqlite'}")
    wanted = set(slice_ids)
    contexts = sorted(
        (c for c in all_contexts if c.slice_id in wanted), key=lambda c: c.est_tokens, reverse=True,
    )

    shared_sweep = build_shared_sweep_contexts(
        db, ctx_run, all_slices, all_contexts, redacted_root=redacted_root, global_ctx=global_ctx,
    )
    return contexts, global_ctx, shared_sweep


def file_scope_from_contexts(contexts: list[SliceContext]) -> set[str]:
    """Files shown IN FULL to a model across all given contexts — the set ground-truth entries must
    fall inside for recall to be scored fairly (see report_compare's `in_scope_entries`, which checks
    file membership only, never line ranges). Files a slice references but that were excluded from
    redacted/ entirely (`ctx.excluded_files`) are correctly NOT in scope: no model could ever have seen
    them.

    Module-specific EXTRACTS of a shared file (`f.extract=True` — both `build_slice_context`'s
    per-module extracts and the shared-file sweep's extracts, which are extracts of extracts) are also
    excluded here, even though the model does see *some* lines of them. `in_scope_entries` has no
    line-range awareness: treating a whole extracted file as "in scope" would mark ANY ground-truth
    entry on that file as fair game, including one on a line the extract never included (only lines the
    module's own code reaches are selected — see `module_extract_lines`), unfairly counting it as a
    miss when the model was never shown that line at all. Excluding extracts is the conservative choice
    consistent with today's file-level (not line-level) scope check: such an entry is scored as out of
    scope for this comparison rather than as a guaranteed miss. A future line-aware `in_scope_entries`
    (using `sastrike.agents.context.visible_lines`) could recover these without this compromise."""
    return {f.path for ctx in contexts for f in ctx.files if not f.extract}


# ---------------------------------------------------------------- per-model config/run


def build_model_config(base: ModelsConfig, model_id: str) -> ModelsConfig:
    """A deep copy of `base` with `agents['sast'].model` overridden to `model_id`. Never mutates
    `base` (config/models.yaml's in-memory representation) — every other agent/price/estimator entry
    is carried over unchanged."""
    cfg = base.model_copy(deep=True)
    cfg.agents["sast"] = cfg.agents["sast"].model_copy(update={"model": model_id})
    return cfg


@dataclass
class ModelRunResult:
    model: str
    outdir: Path
    slices_run: int
    slices_total: int
    findings: list[dict[str, Any]] = field(default_factory=list)
    spend_usd: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    reasoning_tokens: int = 0
    wall_clock_s: float = 0.0
    tool_calls: int = 0
    budget_cap_usd: float = 0.0
    budget_paused: bool = False
    error: str | None = None

    def to_summary(self) -> dict[str, Any]:
        by_status: dict[str, int] = {}
        for f in self.findings:
            by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        return {
            "model": self.model,
            "slices": self.slices_total,
            "slices_run": self.slices_run,
            "findings": len(self.findings),
            "findings_by_status": by_status,
            "spend_usd": self.spend_usd,
            "budget_cap_usd": self.budget_cap_usd,
            "budget_paused": self.budget_paused,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "wall_clock_s": self.wall_clock_s,
            "tool_calls": self.tool_calls,
            "error": self.error,
        }


def _spend_totals(outdir: Path) -> dict[str, int | float]:
    path = outdir / "spend.jsonl"
    totals = {"usd": 0.0, "input_tokens": 0, "output_tokens": 0, "cached_input_tokens": 0, "reasoning_tokens": 0}
    if not path.is_file():
        return totals
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        totals["usd"] += rec["usd"]
        totals["input_tokens"] += rec["input_tokens"]
        totals["output_tokens"] += rec["output_tokens"]
        totals["cached_input_tokens"] += rec.get("cached_input_tokens", 0)
        totals["reasoning_tokens"] += rec.get("reasoning_tokens", 0)
    return totals


async def run_model(
    *,
    model_id: str,
    run_id: str,
    orig_run_dir: Path,
    outdir: Path,
    target_root: Path,
    db: CodeIndexDB,
    aset: AnalysisSet,
    contexts: list[SliceContext],
    global_ctx: GlobalSecurityContext,
    cfg: SastrikeConfig,
    base_models_cfg: ModelsConfig,
    settings: Settings,
    budget_cap_usd: float,
) -> ModelRunResult:
    """Runs `SastAgent.run_slice` once per context, with a ModelRouter whose 'sast' model is
    `model_id`, its own BudgetGovernor (cap=`budget_cap_usd`) and Telemetry writing under `outdir`.
    Never raises for a model-rejected-by-the-API or budget-exhausted condition — both are recorded on
    the returned result so the caller can continue with the remaining models."""
    # Fresh output dir every invocation: findings.jsonl/spend.jsonl/events.jsonl are all append-only
    # logs, so re-running the same model against a stale outdir would double-count spend/tokens and
    # mix findings from two different attempts. A prior run's outdir is fully cleared, never appended.
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    label = f"{run_id}-compare-{model_id}"
    models_cfg = build_model_config(base_models_cfg, model_id)
    bus = EventBus(label, outdir)
    telemetry = Telemetry(outdir)
    governor = BudgetGovernor(budget_cap_usd, cfg.budget.warn_at_fraction, bus, label)
    router = ModelRouter(models_cfg, settings, telemetry, governor)

    compare_run = _CompareRun(run_id=label, run_dir=outdir, target_root=target_root, bus=bus, router=router)
    redacted_root = orig_run_dir / "redacted"
    agent = SastAgent(run=compare_run, aset=aset, redacted_root=redacted_root, db=db)
    agent.spawn()
    tools = build_tools(compare_run, db, redacted_root, aset)
    cache_key = f"sastrike:{compare_run.run_id}:sast"

    all_findings: list[Finding] = []
    slices_run = 0
    paused = False
    error: str | None = None
    start = time.monotonic()
    try:
        for i, ctx in enumerate(contexts, start=1):
            findings, _result = await agent.run_slice(
                ctx, tools=tools, index=i, total=len(contexts), global_ctx=global_ctx, cache_key=cache_key,
            )
            all_findings.extend(findings)
            slices_run += 1
    except BudgetPaused as exc:
        paused = True
        error = str(exc)
    except Exception as exc:  # noqa: BLE001 - a rejected model id / API error must not abort the harness
        error = f"{type(exc).__name__}: {exc}"
    wall_clock = time.monotonic() - start
    agent.done()

    totals = _spend_totals(outdir)
    result = ModelRunResult(
        model=model_id,
        outdir=outdir,
        slices_run=slices_run,
        slices_total=len(contexts),
        findings=[f.model_dump(mode="json") for f in all_findings],
        spend_usd=totals["usd"],
        input_tokens=totals["input_tokens"],
        output_tokens=totals["output_tokens"],
        cached_input_tokens=totals["cached_input_tokens"],
        reasoning_tokens=totals["reasoning_tokens"],
        wall_clock_s=wall_clock,
        tool_calls=agent.tool_calls_count,
        budget_cap_usd=budget_cap_usd,
        budget_paused=paused,
        error=error,
    )
    atomic_write_json(outdir / "summary.json", result.to_summary())
    return result


def load_baseline_findings(orig_run_dir: Path, slice_ids: set[str]) -> list[dict]:
    """The reused baseline model's findings, filtered to just the given slice ids via each finding's
    `extra.slice_id` — never re-run. `Finding.engine` is always the fixed string "ai-sast" (it names
    the PHASE that produced the finding, not the model) regardless of which model ran `sast`, so that's
    the only engine value to filter on; which model actually produced these findings is a property of
    the ORIGINAL run's config/models.yaml at the time it ran, not of any field on the Finding itself."""
    from sastrike.eval.score import load_findings

    all_findings = load_findings(orig_run_dir, engine="ai-sast")
    return [
        f for f in all_findings
        if f.get("extra", {}).get("slice_id") in slice_ids and f.get("status") != "dropped"
    ]


def load_compare_findings(outdir: Path) -> list[dict]:
    from sastrike.eval.score import load_findings

    return [f for f in load_findings(outdir) if f.get("status") != "dropped"]


# ---------------------------------------------------------------- CLI


async def _main_async(args: argparse.Namespace) -> int:
    from sastrike.eval.report_compare import build_report

    cfg, base_models_cfg, settings = load_config()
    orig_run_dir = cfg.runs_path() / args.run
    if not orig_run_dir.is_dir():
        print(f"error: no such run: {args.run} (expected {orig_run_dir})", file=sys.stderr)
        return 1

    manifest = json.loads((orig_run_dir / "manifest.json").read_text(encoding="utf-8"))
    target_root = Path(manifest["target_root"])
    actual_baseline_model = manifest.get("models", {}).get("sast")
    if actual_baseline_model and actual_baseline_model != args.baseline_model:
        print(
            f"warning: run {args.run} actually used sast model {actual_baseline_model!r}, "
            f"not --baseline-model {args.baseline_model!r} — reused findings are still whatever model "
            "the original run actually used",
            file=sys.stderr,
        )

    slice_ids = get_slice_ids(orig_run_dir)
    if args.slices:
        slice_ids = slice_ids[: args.slices]
    if not slice_ids:
        print(f"error: no ai-sast:<slice_id> checkpoint units found in {args.run}", file=sys.stderr)
        return 1
    print(f"slices ({len(slice_ids)}): {', '.join(slice_ids)}")

    aset = load_aset(orig_run_dir)
    db = CodeIndexDB(orig_run_dir / "index.sqlite")
    try:
        contexts, global_ctx, shared_sweep = build_contexts(
            orig_run_dir, db, slice_ids, shared_file_threshold=cfg.shared_file_threshold,
        )
        # Compare runs review the shared-file sweep too — same as production (sast_runner.run_sast runs
        # it right after the slices) — so a model comparison isn't silently missing whatever coverage
        # the sweep alone guarantees (see build_shared_sweep_contexts).
        run_contexts = contexts + shared_sweep
        file_scope = file_scope_from_contexts(run_contexts)
        print(f"file scope ({len(file_scope)} files): {', '.join(sorted(file_scope))}")
        if shared_sweep:
            print(f"shared-file sweep: {len(shared_sweep)} batch(es) included in this compare run")

        compare_dir = orig_run_dir / "compare"
        compare_dir.mkdir(parents=True, exist_ok=True)

        models = [m.strip() for m in args.models.split(",") if m.strip()]
        remaining_budget = args.budget
        results: dict[str, ModelRunResult] = {}
        for i, model_id in enumerate(models):
            models_left = len(models) - i
            cap = max(0.0, remaining_budget / models_left)
            outdir = compare_dir / model_id
            print(f"\n=== running {model_id} (budget cap ${cap:.4f}) ===")
            result = await run_model(
                model_id=model_id,
                run_id=args.run,
                orig_run_dir=orig_run_dir,
                outdir=outdir,
                target_root=target_root,
                db=db,
                aset=aset,
                contexts=run_contexts,
                global_ctx=global_ctx,
                cfg=cfg,
                base_models_cfg=base_models_cfg,
                settings=settings,
                budget_cap_usd=cap,
            )
            results[model_id] = result
            remaining_budget = max(0.0, remaining_budget - result.spend_usd)
            status = "PAUSED (budget)" if result.budget_paused else ("ERROR" if result.error else "ok")
            print(
                f"    {model_id}: {status} slices={result.slices_run}/{result.slices_total} "
                f"findings={len(result.findings)} spend=${result.spend_usd:.4f} "
                f"wall_clock={result.wall_clock_s:.1f}s remaining_budget=${remaining_budget:.4f}"
            )
            if result.error and not result.budget_paused:
                print(f"    -> {model_id} error: {result.error}", file=sys.stderr)

        # Baseline findings come from the ORIGINAL run and must be filtered to the same units this
        # compare run actually re-runs, shared-file sweep batches included, or the baseline column would
        # be scored against a bigger unit set than every re-run model was.
        baseline_units = set(slice_ids) | {c.slice_id for c in shared_sweep}
        baseline_findings = load_baseline_findings(orig_run_dir, baseline_units)
        model_findings: dict[str, list[dict]] = {args.baseline_label: baseline_findings}
        for model_id, result in results.items():
            model_findings[model_id] = load_compare_findings(result.outdir)

        model_summaries = {args.baseline_label: {"model": args.baseline_label, "spend_usd": 0.0, "reused": True}}
        for model_id, result in results.items():
            model_summaries[model_id] = result.to_summary()

        report_text = build_report(
            run_id=args.run,
            gt_path=Path(args.gt),
            file_scope=file_scope,
            model_order=[args.baseline_label, *models],
            model_findings=model_findings,
            model_summaries=model_summaries,
        )
        report_path = compare_dir / "REPORT.md"
        report_path.write_text(report_text, encoding="utf-8")
        print(f"\nwrote {report_path}")
        print()
        print(report_text)
        total_spend = sum(r.spend_usd for r in results.values())
        print(f"\ntotal spend this invocation: ${total_spend:.4f} (budget ${args.budget:.2f})")
        return 0
    finally:
        db.close()


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m sastrike.eval.model_compare",
        description="Compare AI-SAST detection across models on the SAME slices of an existing run.",
    )
    p.add_argument("--run", required=True, help="Existing run id, e.g. 20260922-104643-3f76b2")
    p.add_argument("--models", required=True, help="Comma-separated model ids to run, e.g. gpt-5.4,gpt-5.1")
    p.add_argument("--budget", type=float, default=DEFAULT_BUDGET_USD, help="Hard USD budget across --models")
    p.add_argument("--slices", type=int, default=None, help="Limit to the first N slices (for a smoke test)")
    p.add_argument(
        "--gt",
        required=True,
        help="Ground-truth YAML to score against",
    )
    p.add_argument(
        "--baseline-model",
        default=DEFAULT_BASELINE_MODEL,
        help="Model whose findings from the ORIGINAL run are reused as a third column (never re-run)",
    )
    p.add_argument(
        "--baseline-label",
        default=None,
        help="Report column label for the baseline model (default: --baseline-model)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.baseline_label is None:
        args.baseline_label = args.baseline_model
    return asyncio.run(_main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
