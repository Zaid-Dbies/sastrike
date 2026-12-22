"""Sastrike CLI. Heavy/sibling-module imports are deferred into each command body so `sastrike --help`
and commands that don't need them (e.g. `analysis-set`) stay usable even while other pieces of the
system are still being wired up."""

from __future__ import annotations

import asyncio
import json
import re
import webbrowser
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import click
import typer
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table
from typer.core import TyperGroup

from sastrike.config import SWARM_MAX_PARALLEL_CAP, load_config
from sastrike.kb import projects as kb_projects
from sastrike.kb.changes import CHANGE_STATUSES
from sastrike.logging import configure_logging, get_logger

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Sastrike — local multi-agent SAST workbench.")
runs_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Inspect past/live runs.")
models_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Model routing / provider checks.")
consent_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Manage stored consent.")
baseline_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Inspect/reset per-target incremental-scan baselines.")
engines_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Deterministic engine registry: status/install.")
query_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Query a run's Code Index (index.sqlite).")
kb_app = typer.Typer(
    add_completion=False, no_args_is_help=True,
    help="Your memory: decisions you made on findings, and lessons you shared.",
)
class _ResearchGroup(TyperGroup):
    """`sastrike research [TOPIC] [--yes]` next to the `topics*` subcommands: anything that is not a
    known subcommand (including no args at all) is routed to the hidden `run` command."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if not args or (args[0] not in self.commands and args[0] not in ctx.help_option_names):
            args = ["run", *args]
        return super().parse_args(ctx, args)


research_app = typer.Typer(
    cls=_ResearchGroup, add_completion=False, no_args_is_help=False,
    help=(
        "Research Center: learn about new vulnerabilities in your stack (runs only when you ask). "
        "`sastrike research` researches every stored topic; `sastrike research \"<topic>\"` (same as "
        "`sastrike research run <topic>`) researches one. Before the paid model call it shows the estimated "
        "cost and asks; pass `--yes` to skip that question."
    ),
)
app.add_typer(runs_app, name="runs")
app.add_typer(models_app, name="models")
app.add_typer(consent_app, name="consent")
app.add_typer(baseline_app, name="baseline")
app.add_typer(engines_app, name="engines")
app.add_typer(query_app, name="query")
app.add_typer(kb_app, name="kb")
app.add_typer(research_app, name="research")

live_app = typer.Typer(add_completion=False, no_args_is_help=True,
                       help="Live testing: register targets, store test accounts, run practice apps.")
accounts_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Test accounts (Keychain).")
live_app.add_typer(accounts_app, name="accounts")
lab_app = typer.Typer(add_completion=False, no_args_is_help=True, help="Practice apps in Docker.")
live_app.add_typer(lab_app, name="lab")
app.add_typer(live_app, name="live")

console = Console()
log = get_logger(__name__)


# --------------------------------------------------------------------------------------- scan/resume


@app.command()
def scan(
    path: str = typer.Argument(..., help="Target directory to scan"),
    budget: float | None = typer.Option(None, "--budget", help="Override the run budget in USD"),
    smoke: bool = typer.Option(False, "--smoke", help="Use the tiny smoke-test budget (cfg.budget.smoke_usd)"),
    full: bool = typer.Option(False, "--full", help="Force a FULL scan even if a baseline exists"),
    incremental: bool = typer.Option(
        False, "--incremental", help="Force an INCREMENTAL scan; falls back to full if no baseline exists yet"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Stop after the consent banner; nothing is redacted or sent"),
    yes: bool = typer.Option(False, "--yes", help="Accept the consent banner non-interactively"),
    no_dashboard: bool = typer.Option(False, "--no-dashboard", help="Do not start the dashboard"),
    open_browser: bool = typer.Option(False, "--open", help="Open the dashboard in a browser"),
    keep_open: bool = typer.Option(False, "--keep-open", help="Keep the dashboard alive after completion until Ctrl-C"),
    auto_approve_true_positives: bool = typer.Option(
        False,
        "--auto-approve-true-positives",
        help="Skip the human review checkpoint: auto-approve every Auditor true-positive verdict. "
        "Unattended eval runs ONLY -- never the default.",
    ),
    max_parallel: int | None = typer.Option(
        None, "--max-parallel",
        help="Override max concurrent SAST slices for this run (1 = serial). Default: cfg.swarm_max_parallel.",
    ),
    no_audit: bool = typer.Option(
        False, "--no-audit",
        help="Skip the Auditor pass (the second model pass). The SAST agent and the validator still run; "
        "validated findings go straight to your approval checkpoint. Cheaper, noisier.",
    ),
    proceed_over_estimate: bool = typer.Option(
        False, "--proceed-over-estimate",
        help="Start even if the up-front estimate exceeds --budget. The budget is still a hard cap: the "
        "run pauses the moment it is reached (resume with a higher --budget).",
    ),
) -> None:
    """Run the pipeline against a target directory. Incremental (changed-files-only) scanning is the
    default once a baseline exists from a prior run; use --full/--incremental to override."""
    if full and incremental:
        console.print("[red]error:[/red] --full and --incremental are mutually exclusive")
        raise typer.Exit(code=1)
    requested_mode = "full" if full else ("incremental" if incremental else None)
    max_parallel = _bounded_max_parallel(max_parallel)
    if auto_approve_true_positives:
        console.print(
            "[bold yellow]WARNING:[/bold yellow] [yellow]--auto-approve-true-positives is set -- "
            "every Auditor true-positive verdict will be APPROVED WITH NO HUMAN REVIEW. Use only for "
            "unattended eval runs.[/yellow]"
        )
    asyncio.run(
        _scan(
            path,
            budget=budget,
            smoke=smoke,
            requested_mode=requested_mode,
            dry_run=dry_run,
            yes=yes,
            no_dashboard=no_dashboard,
            open_browser=open_browser,
            keep_open=keep_open,
            auto_approve_true_positives=auto_approve_true_positives,
            max_parallel=max_parallel,
            no_audit=no_audit,
            proceed_over_estimate=proceed_over_estimate,
        )
    )


def _run_skips_the_audit(run_id: str) -> bool:
    """Whether the saved run `run_id` was started with --no-audit (False when it cannot be read)."""
    cfg, _, _ = load_config()
    try:
        manifest = json.loads((cfg.runs_path() / run_id / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(manifest, dict) and manifest.get("no_audit") is True


async def _config_for_a_scan(*, estimating: bool, no_audit: bool = False) -> tuple[Any, Any, Any]:
    """The configuration for a scan. A service that publishes its prices (OpenRouter) has its list
    read first, so a model the user named is counted at its real price: every time when the scan is
    about to be estimated, else at most once a day. Exits with the reason when a model in use still
    has no known price: no cost is shown that is not a real one."""
    from sastrike.router import published_prices

    cfg, models_cfg, settings = load_config()
    if settings.provider_name() in published_prices.FEEDS:
        await published_prices.refresh(settings.provider_name(), force=estimating)
        cfg, models_cfg, settings = load_config()
    # A scan that skips the audit does not use the Auditor's model, so it needs no price for it.
    problem = None if models_cfg.model_problem() else models_cfg.price_problem(no_audit=no_audit)
    if problem:
        console.print(f"[red]error:[/red] {rich_escape(problem)}")
        raise typer.Exit(code=1)
    return cfg, models_cfg, settings


MAX_PARALLEL_CAP = SWARM_MAX_PARALLEL_CAP  # hard cap: at most 5 concurrent SAST slices


def _bounded_max_parallel(value: int | None) -> int | None:
    """--max-parallel: 0/negative would deadlock the slice semaphore -> CLI error; >5 is clamped to 5."""
    if value is None:
        return None
    if value < 1:
        raise typer.BadParameter("must be at least 1 (1 = serial)", param_hint="'--max-parallel'")
    if value > MAX_PARALLEL_CAP:
        console.print(
            f"[yellow]warning:[/yellow] --max-parallel {value} clamped to {MAX_PARALLEL_CAP} "
            f"(the maximum concurrent SAST slices)"
        )
        return MAX_PARALLEL_CAP
    return value


async def _scan(
    path: str,
    *,
    budget: float | None,
    smoke: bool,
    requested_mode: str | None,
    dry_run: bool,
    yes: bool,
    no_dashboard: bool,
    open_browser: bool,
    keep_open: bool,
    auto_approve_true_positives: bool = False,
    max_parallel: int | None = None,
    no_audit: bool = False,
    proceed_over_estimate: bool = False,
) -> None:
    from sastrike.config import load_targets_config
    from sastrike.orchestrator.loop import execute
    from sastrike.orchestrator.modes import resolve_budget, resolve_scan_mode, scan_mode_fell_back
    from sastrike.orchestrator.run import Run
    from sastrike.target.baseline import load_baseline
    from sastrike.target.loader import TargetError, load_target

    cfg, models_cfg, settings = await _config_for_a_scan(estimating=True, no_audit=no_audit)
    if max_parallel is not None:
        cfg.swarm_max_parallel = max_parallel
    configure_logging(None)

    try:
        target = load_target(path)
    except TargetError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    target_override = load_targets_config().for_target(target.name, str(target.root))
    baseline = load_baseline(cfg.runs_path(), target)

    mode = resolve_scan_mode(requested_mode, target_override.scan_mode, baseline)
    if scan_mode_fell_back(requested_mode, target_override.scan_mode, baseline, mode):
        console.print(
            "[yellow]warning:[/yellow] incremental scan requested but no baseline exists yet for this "
            "target — running a full scan instead (this run's result becomes the baseline)."
        )

    budget_usd, budget_source = resolve_budget(budget, smoke, target_override, cfg)
    console.print(f"[dim]budget: ${budget_usd:.2f} (source: {budget_source})[/dim]")

    run = Run.create(
        target,
        cfg=cfg,
        models_cfg=models_cfg,
        settings=settings,
        budget_usd=budget_usd,
        smoke=smoke,
        mode=mode,
        baseline_run_id=baseline.run_id if baseline is not None else None,
        no_audit=no_audit,
    )
    configure_logging(run.run_dir)
    _lock_run_or_exit(run)

    dashboard = await _maybe_start_dashboard(cfg, run, no_dashboard=no_dashboard, open_browser=open_browser)

    def _interactive_consent(banner: str) -> bool:
        console.print(banner)
        return typer.confirm("Send the analysis set to the model provider?")

    try:
        manifest = await execute(
            run,
            yes=yes,
            dry_run=dry_run,
            interactive_consent=_interactive_consent,
            auto_approve_true_positives=auto_approve_true_positives,
            proceed_over_estimate=proceed_over_estimate,
        )
    finally:
        _release_run_lock(run)

    _print_summary(run, manifest)
    await _finish_dashboard(dashboard, run.run_id, open_browser=open_browser, keep_open=keep_open)


@app.command()
def resume(
    run_id: str = typer.Argument(..., help="Run id to resume"),
    budget: float | None = typer.Option(None, "--budget", help="Raise the budget ceiling before resuming"),
    yes: bool = typer.Option(False, "--yes", help="Accept the consent banner non-interactively"),
    no_dashboard: bool = typer.Option(False, "--no-dashboard"),
    open_browser: bool = typer.Option(False, "--open"),
    keep_open: bool = typer.Option(False, "--keep-open"),
) -> None:
    """Resume a paused/interrupted run; checkpointed units are skipped."""
    asyncio.run(
        _resume(run_id, budget=budget, yes=yes, no_dashboard=no_dashboard, open_browser=open_browser, keep_open=keep_open)
    )


async def _resume(
    run_id: str, *, budget: float | None, yes: bool, no_dashboard: bool, open_browser: bool, keep_open: bool
) -> None:
    from sastrike.contracts.events import EventKind
    from sastrike.orchestrator.loop import execute
    from sastrike.orchestrator.run import Run

    # The estimate is already saved, so the price list is not read again for it.
    cfg, models_cfg, settings = await _config_for_a_scan(estimating=False, no_audit=_run_skips_the_audit(run_id))
    try:
        run = Run.load(run_id, cfg, models_cfg, settings)
    except FileNotFoundError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    _lock_run_or_exit(run)
    if budget is not None:
        run.governor.raise_budget(budget)
        run.manifest.budget_usd = budget
        run.save()

    configure_logging(run.run_dir)
    dashboard = await _maybe_start_dashboard(cfg, run, no_dashboard=no_dashboard, open_browser=open_browser)
    run.bus.emit(EventKind.RUN_RESUMED)

    def _interactive_consent(banner: str) -> bool:
        console.print(banner)
        return typer.confirm("Send the analysis set to the model provider?")

    try:
        manifest = await execute(run, yes=yes, dry_run=False, interactive_consent=_interactive_consent)
    finally:
        _release_run_lock(run)

    _print_summary(run, manifest)
    await _finish_dashboard(dashboard, run.run_id, open_browser=open_browser, keep_open=keep_open)


@app.command()
def approve(
    run_id: str = typer.Argument(..., help="Run id awaiting approval (see `sastrike runs list`)"),
    all_true_positives: bool = typer.Option(
        False, "--all-true-positives", help="Approve every pending finding in one shot"
    ),
    fingerprint: list[str] | None = typer.Option(  # noqa: B008 - typer's own documented pattern; not a mutable-default bug
        None, "--fingerprint", help="A pending finding's fingerprint to decide (repeatable; pair with --decision)"
    ),
    decision: list[str] | None = typer.Option(  # noqa: B008 - same as --fingerprint above
        None, "--decision", help="approve|reject -- given once per --fingerprint, same order"
    ),
) -> None:
    """Apply approve/reject decisions at the Auditor checkpoint (see the dashboard's Approve/Reject
    buttons for the same thing over HTTP), then print what's still pending. Run `sastrike resume
    <run_id>` once nothing is left pending to continue on to the report."""
    asyncio.run(
        _approve(
            run_id,
            all_true_positives=all_true_positives,
            fingerprints=fingerprint or [],
            decisions_in=decision or [],
        )
    )


async def _approve(
    run_id: str, *, all_true_positives: bool, fingerprints: list[str], decisions_in: list[str]
) -> None:
    from sastrike.orchestrator import approvals
    from sastrike.orchestrator.run import Run

    cfg, models_cfg, settings = load_config()
    try:
        run = Run.load(run_id, cfg, models_cfg, settings)
    except FileNotFoundError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    existing = approvals.pending(run)
    if existing is None:
        console.print(f"[yellow]no approval checkpoint found for run {run_id}[/yellow]")
        raise typer.Exit(code=1)

    if len(fingerprints) != len(decisions_in):
        console.print("[red]error:[/red] --fingerprint and --decision must be given the same number of times")
        raise typer.Exit(code=1)
    for d in decisions_in:
        if d not in ("approve", "reject"):
            console.print(f"[red]error:[/red] --decision must be 'approve' or 'reject', got {d!r}")
            raise typer.Exit(code=1)
    if not all_true_positives and not fingerprints:
        console.print("[red]error:[/red] pass --all-true-positives and/or --fingerprint/--decision pairs")
        raise typer.Exit(code=1)

    decisions = dict(zip(fingerprints, decisions_in, strict=True))
    approval = approvals.apply_decisions(run, existing.id, decisions, all_true_positives=all_true_positives)

    from sastrike.kb.labels import memory_label

    remaining = sorted(set(approval.pending) - set(approval.decisions))
    if remaining:
        table = Table(title=f"Still pending -- run {run_id}")
        _fingerprint_column(table)  # full fingerprint: it's what --fingerprint expects
        table.add_column("Severity")
        table.add_column("Title")
        table.add_column("Memory")
        for fp in remaining:
            p = approval.pending[fp]
            table.add_row(_kb_esc(fp), _kb_esc(p.severity), _kb_esc(p.title), _kb_esc(memory_label(p.memory) or "-"))
        console.print(table)
        console.print(
            f"[yellow]{len(remaining)} finding(s) still pending.[/yellow] Run `sastrike approve {run_id} ...` "
            f"again, or `sastrike resume {run_id}` once all are decided."
        )
    else:
        console.print(f"[green]All findings decided.[/green] Run `sastrike resume {run_id}` to continue to the report.")
    if approval.share_suggestions:
        from sastrike.kb.share import suggestion_line

        console.print(suggestion_line(approval.share_suggestions))
    if approval.hidden:
        console.print(
            f"{approval.hidden} finding(s) hidden by memory (you rejected them before and the code has not "
            "changed) -- listed in the report's Hidden section."
        )


def _lock_run_or_exit(run) -> None:
    """Take this run's lock, or stop with a plain message if another process is already executing it
    (running one run twice would bill it twice)."""
    from sastrike.orchestrator import lock

    try:
        lock.acquire(run.run_dir)
    except lock.RunLockedError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


def _release_run_lock(run) -> None:
    from sastrike.orchestrator import lock

    lock.release(run.run_dir)


async def _maybe_start_dashboard(cfg, run, *, no_dashboard: bool, open_browser: bool):
    if no_dashboard:
        return None
    from sastrike.dashboard.server import DashboardServer, RunRegistry

    registry = RunRegistry(cfg.runs_path())
    registry.register(run)
    dashboard = await DashboardServer.start(cfg, registry)
    url = f"{dashboard.url()}/?run={run.run_id}"
    console.print(f"[cyan]dashboard:[/cyan] {url}")
    if open_browser:
        webbrowser.open(url)
    return dashboard


async def _finish_dashboard(dashboard, run_id: str, *, open_browser: bool, keep_open: bool) -> None:
    if dashboard is None:
        return
    # The run stays registered (live) while the dashboard is kept open, so approval clicks made after
    # the pipeline stopped at the checkpoint still reach it (a 409 "run is not live" otherwise).
    try:
        if open_browser or keep_open:
            console.print("[dim]dashboard still running — press Ctrl+C to exit[/dim]")
            try:
                while True:
                    await asyncio.sleep(1)
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
    finally:
        dashboard.registry.unregister(run_id)
    await dashboard.stop()


def _print_summary(run, manifest) -> None:
    aset_path = run.run_dir / "aset.json"
    if aset_path.exists():
        aset = json.loads(aset_path.read_text(encoding="utf-8"))

        if aset.get("mode") == "incremental":
            console.print(
                f"[cyan]Mode:[/cyan] incremental — {aset['changed_files']} of {aset['included_files']} "
                f"files changed since run {aset.get('baseline_run_id')}"
            )
        else:
            console.print("[cyan]Mode:[/cyan] full")

        stacks_table = Table(title="Detected stacks")
        stacks_table.add_column("Stack")
        stacks_table.add_column("Root")
        stacks_table.add_column("Version")
        for s in aset.get("stacks", []):
            stacks_table.add_row(s["stack"], s["root"], s.get("version") or "-")
        console.print(stacks_table)

        reason_counts: dict[str, int] = {}
        for e in aset["entries"]:
            key = e["reason"] or "included"
            reason_counts[key] = reason_counts.get(key, 0) + 1
        aset_table = Table(title=f"Analysis set — {aset['included_files']} included / {len(aset['entries'])} total")
        aset_table.add_column("Reason")
        aset_table.add_column("Files")
        for reason, count in sorted(reason_counts.items()):
            aset_table.add_row(reason, str(count))
        console.print(aset_table)

    estimate_path = run.run_dir / "estimate.json"
    if estimate_path.exists():
        est = json.loads(estimate_path.read_text(encoding="utf-8"))
        est_table = Table(title="Cost estimate")
        est_table.add_column("Agent")
        est_table.add_column("Model")
        est_table.add_column("Input tok")
        est_table.add_column("Output tok")
        est_table.add_column("USD")
        for a in est["per_agent"]:
            # The expected cost, already corrected by finished scans, so the rows add up to the total.
            # An estimate saved before that figure existed only has the uncorrected one.
            expected = a.get("expected_usd")
            est_table.add_row(
                a["agent"], a["model"], str(a["input_tokens"]), str(a["output_tokens"]),
                f"${a['usd'] if expected is None else expected:.4f}",
            )
        console.print(est_table)
        for line in est.get("basis") or []:
            console.print(f"[dim]- {rich_escape(str(line))}[/dim]")
        within = "within budget" if est["within_budget"] else "[red]OVER BUDGET[/red]"
        console.print(f"Estimated total: ${est['total_usd']:.4f} / budget ${est['budget_usd']:.2f} ({within})")
        n_slices = est.get("slices", 0)
        p = getattr(run.cfg, "swarm_max_parallel", 5)
        console.print(f"[dim]{n_slices} slice(s), up to {min(p, n_slices) if n_slices else p} parallel[/dim]")

    totals = run.telemetry.totals()
    console.print(f"Final spend: ${totals.get('total_usd', 0.0):.4f}")
    by_agent = totals.get("by_agent") or {}
    if by_agent:
        spend_table = Table(title="Spend by agent")
        spend_table.add_column("Agent")
        spend_table.add_column("USD")
        for agent_name in sorted(by_agent):
            spend_table.add_row(agent_name, f"${by_agent[agent_name]:.4f}")
        console.print(spend_table)

    inventory_path = run.run_dir / "FINDINGS-INVENTORY.md"
    if inventory_path.exists():
        console.print(f"[cyan]Findings inventory:[/cyan] {inventory_path}")

    sast_coverage_path = run.run_dir / "agents" / "sast" / "coverage.json"
    if sast_coverage_path.exists():
        try:
            failed_units = json.loads(sast_coverage_path.read_text(encoding="utf-8")).get("failed_units") or []
        except (OSError, ValueError, AttributeError):
            failed_units = []
        if failed_units:
            console.print(
                f"[yellow]{len(failed_units)} AI-SAST unit(s) failed[/yellow] — "
                f"`sastrike resume {run.run_id}` retries them."
            )

    if manifest.status.value == "paused" and manifest.phase == "approval":
        from sastrike.orchestrator import approvals

        approval = approvals.pending(run)
        if approval is not None:
            remaining = sorted(set(approval.pending) - set(approval.decisions))
            console.print(
                f"[yellow]{len(remaining)} finding(s) awaiting approval.[/yellow] Run "
                f"`sastrike approve {run.run_id} --all-true-positives` (or with --fingerprint/--decision), "
                f"then `sastrike resume {run.run_id}`."
            )

    console.print(f"Run [bold]{run.run_id}[/bold] status: {manifest.status}")


# ---------------------------------------------------------------------------------------------- runs


@runs_app.command("list")
def runs_list() -> None:
    """List all runs found under runs_dir."""
    cfg, _, _ = load_config()
    runs_dir = cfg.runs_path()
    table = Table(title="Runs")
    table.add_column("Run ID")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Budget")
    table.add_column("Created")
    if runs_dir.exists():
        for manifest_path in sorted(runs_dir.glob("*/manifest.json")):
            try:
                m = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            table.add_row(m["run_id"], m["target_name"], m["status"], f"${m['budget_usd']:.2f}", str(m["created_at"]))
    console.print(table)


@runs_app.command("show")
def runs_show(run_id: str) -> None:
    """Print a run's manifest as JSON, plus a one-line mode/changed-files summary."""
    cfg, _, _ = load_config()
    run_dir = cfg.runs_path() / run_id
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.exists():
        console.print(f"[red]no such run:[/red] {run_id}")
        raise typer.Exit(code=1)
    manifest_text = manifest_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)

    aset_path = run_dir / "aset.json"
    if aset_path.exists():
        aset = json.loads(aset_path.read_text(encoding="utf-8"))
        if aset.get("mode") == "incremental":
            console.print(
                f"[cyan]mode:[/cyan] incremental — {aset['changed_files']} of {aset['included_files']} "
                f"files changed since run {aset.get('baseline_run_id')}"
            )
        else:
            console.print(f"[cyan]mode:[/cyan] full ({aset.get('included_files', '?')} files included)")
    else:
        console.print(f"[cyan]mode:[/cyan] {manifest.get('mode', 'full')}")

    console.print_json(manifest_text)


# -------------------------------------------------------------------------------------------- baseline


@baseline_app.command("show")
def baseline_show(path: str = typer.Argument(..., help="Target directory")) -> None:
    """Print the stored incremental-scan baseline for a target, if any."""
    from sastrike.target.baseline import load_baseline, target_key
    from sastrike.target.loader import TargetError, load_target

    cfg, _, _ = load_config()
    try:
        target = load_target(path)
    except TargetError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    baseline = load_baseline(cfg.runs_path(), target)
    if baseline is None:
        console.print(f"No baseline yet for {target.name} (key {target_key(target)}) — the next scan will be full.")
        return

    table = Table(title=f"Baseline — {target.name}")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("target_root", baseline.target_root)
    table.add_row("run_id", baseline.run_id)
    table.add_row("completed_at", str(baseline.completed_at))
    table.add_row("mode of producing run", baseline.mode.value)
    table.add_row("files tracked", str(len(baseline.digests)))
    console.print(table)


@baseline_app.command("reset")
def baseline_reset(
    path: str = typer.Argument(..., help="Target directory"),
    yes: bool = typer.Option(False, "--yes", help="Skip the confirmation prompt"),
) -> None:
    """Delete the stored baseline for a target so its next scan is a full scan."""
    from sastrike.target.baseline import reset_baseline
    from sastrike.target.loader import TargetError, load_target

    cfg, _, _ = load_config()
    try:
        target = load_target(path)
    except TargetError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if not yes and not typer.confirm(f"Delete the baseline for {target.name}?"):
        console.print("Aborted.")
        raise typer.Exit(code=1)

    removed = reset_baseline(cfg.runs_path(), target)
    if removed:
        console.print(f"Baseline for {target.name} deleted — the next scan will be full.")
    else:
        console.print(f"No baseline found for {target.name}.")


# ----------------------------------------------------------------------------------------- dashboard


LOOPBACK_HOSTS = ("127.0.0.1", "localhost")

ui_app = typer.Typer(
    add_completion=False,
    invoke_without_command=True,
    help="The web UI: set up, scan, review and read results in the browser.",
)
app.add_typer(ui_app, name="ui")


def _port_is_free(host: str, port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        # Same option the web server itself sets: a port this tool released a second ago (restart) is
        # usable straight away, while a port another program is listening on still fails.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError:
            return False
    return True


def _run_web(port: int | None, *, control: bool, open_browser: bool) -> None:
    from sastrike.config import data_dir_problem

    problem = data_dir_problem()
    if problem:
        console.print(f"[red]error:[/red] {problem}", soft_wrap=True)
        raise typer.Exit(code=1)
    cfg, _, _ = load_config()
    if port is not None:
        cfg.dashboard.port = port
    if cfg.dashboard.host not in LOOPBACK_HOSTS:
        console.print(
            "[red]error:[/red] the UI only runs on this machine; set dashboard.host to 127.0.0.1 in config/sastrike.yaml"
        )
        raise typer.Exit(code=1)
    from sastrike.dashboard.server import bind_host

    if not _port_is_free(bind_host(cfg), cfg.dashboard.port):
        console.print(
            f"[red]error:[/red] port {cfg.dashboard.port} is already in use — try: sastrike ui --port <other>"
        )
        raise typer.Exit(code=1)
    asyncio.run(_serve_dashboard(cfg, control=control, open_browser=open_browser))


async def _serve_dashboard(cfg, *, control: bool, open_browser: bool) -> None:
    from sastrike.dashboard import account
    from sastrike.dashboard.server import DashboardServer, RunRegistry

    account_path = account.default_path()
    if control:
        # Before the server listens: a link left behind by a server that was killed must be gone by
        # the time the port answers, because `sastrike ui link` trusts the file once the port is open.
        _forget_first_run_link(account_path)
    registry = RunRegistry(cfg.runs_path())
    server = await DashboardServer.start(cfg, registry, control=control)

    url = server.url()
    console.print(f"[cyan]Sastrike is running at[/cyan] {url}  [dim](Ctrl+C to stop)[/dim]")
    if control:
        # The account can only be created with this one-time code, so nobody else on this machine can
        # create it first. It is also left in a private file for `sastrike ui link`, kept while the
        # server runs so that the link still works after `sastrike ui reset-account`.
        code = server.server.config.app.state.setup_code
        first_run_url = f"{url}/?setup={code}"
        try:
            account.save_first_run_link(first_run_url, account_path)
        except OSError:
            pass  # the link is still printed below; only `sastrike ui link` goes without
        if not account.exists(account_path):
            url = first_run_url
            console.print(f"[cyan]First run.[/cyan] Create your account here: {url}")
            console.print(f"[dim]Setup code, if the page asks for it: {code}[/dim]")
    if open_browser:
        webbrowser.open(url)
    # Ctrl+C, closing the terminal, `kill`, or a service manager stopping the process all end here, so
    # they all go through the same shutdown: a running scan is stopped and left paused, ready to resume.
    import signal

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    handled = []
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            loop.add_signal_handler(sig, stop.set)
            handled.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):  # not available on this platform/thread
            continue
    try:
        await stop.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        for sig in handled:
            loop.remove_signal_handler(sig)
        await server.stop()
        if control:
            _forget_first_run_link(account_path)
        console.print("Sastrike stopped. Any scan that was running is paused and can be resumed.")


def _forget_first_run_link(account_path: Path) -> None:
    from sastrike.dashboard import account

    try:
        account.clear_first_run_link(account_path)
    except OSError:
        pass  # a data folder that cannot be written to is reported where it matters, not here


def _something_listens(host: str, port: int) -> bool:
    import socket

    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


@ui_app.callback()
def ui(
    ctx: typer.Context,
    port: int | None = typer.Option(None, "--port", help="Port to listen on (default: the configured dashboard port)"),
    no_open: bool = typer.Option(False, "--no-open", help="Do not open the browser"),
) -> None:
    """Start the web UI on this machine and open it in the browser."""
    if ctx.invoked_subcommand is not None:
        return
    _run_web(port, control=True, open_browser=not no_open)


@ui_app.command("reset-account")
def ui_reset_account(yes: bool = typer.Option(False, "--yes", help="Skip the confirmation prompt")) -> None:
    """Forgot the password? Delete the web UI account; the next visit asks you to create one again."""
    from sastrike.dashboard import account

    path = account.default_path()
    if not account.exists(path):
        console.print("There is no account to reset.")
        return
    if not yes and not typer.confirm(f"Delete the web UI account ({path})?"):
        raise typer.Exit(code=1)
    account.reset(path)
    console.print("Account deleted. Open the UI to create a new one.")


@ui_app.command("link")
def ui_link(
    port: int | None = typer.Option(None, "--port", help="The port the web UI listens on (default: the configured one)"),
    wait: float = typer.Option(0.0, "--wait", min=0.0, help="Seconds to wait for the web UI to come up"),
) -> None:
    """Print the address of the running web UI. Until an account exists, that is the one-time link
    for creating it, so it never has to be looked up in a log (see start.sh)."""
    import time

    from sastrike.dashboard import account
    from sastrike.dashboard.server import public_url

    cfg, _, _ = load_config()
    if port is not None:
        cfg.dashboard.port = port
    listen_port = cfg.dashboard.port
    # Inside the Docker image the address people open has the port published on their computer.
    url = public_url(cfg)
    path = account.default_path()
    deadline = time.monotonic() + wait
    running = False
    while True:
        running = _something_listens("127.0.0.1", listen_port)
        if running:
            if account.exists(path):
                console.print(f"[cyan]Sastrike is running at[/cyan] {url}", soft_wrap=True)
                console.print("Sign in with the account you created.")
                return
            link = account.read_first_run_link(path)
            if link:
                console.print(f"[cyan]First run.[/cyan] Create your account here: {link}", soft_wrap=True)
                console.print(f"[dim]Setup code, if the page asks for it: {link.rpartition('setup=')[2]}[/dim]", soft_wrap=True)
                return
        if time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    if running:
        console.print(
            f"[red]error:[/red] something is listening on port {listen_port}, but it left no first-run link. "
            "Restart Sastrike and run this again.",
            soft_wrap=True,
        )
    else:
        console.print(
            f"[red]error:[/red] Sastrike is not running here (nothing is listening on port {listen_port}). "
            "Start it with `sastrike ui`, or `docker compose up -d` when you use Docker.",
            soft_wrap=True,
        )
    raise typer.Exit(code=1)


@app.command()
def dashboard(port: int | None = typer.Option(None, "--port", help="Override the configured dashboard port")) -> None:
    """Same as `sastrike ui --no-open` (kept for existing habits)."""
    _run_web(port, control=True, open_browser=False)


# -------------------------------------------------------------------------------------------- models


def _key_env(settings: Any) -> str:
    from sastrike.router.providers import get_provider

    return get_provider(settings.provider_name()).key_env


@models_app.command("list")
def models_list() -> None:
    """List configured agent models and whether the provider currently reports them as available."""
    asyncio.run(_models_list())


async def _models_list() -> None:
    cfg, models_cfg, settings = load_config()
    if not settings.has_model_key():
        console.print(f"[yellow]{_key_env(settings)} is not set — set it in .env or the environment to query the provider.[/yellow]")
        raise typer.Exit(code=1)

    router, _telemetry = _throwaway_router(cfg, models_cfg, settings, label="models-list")
    try:
        remote = await router.list_models()
    except Exception as exc:
        console.print(f"[red]error listing models:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title="Models")
    table.add_column("Agent")
    table.add_column("Configured model")
    table.add_column("Available?")
    for agent, entry in models_cfg.agents.items():
        table.add_row(agent, entry.model, "yes" if entry.model in remote else "no")
    console.print(table)


@models_app.command("ping")
def models_ping(agent: str = typer.Option("report", "--agent", help="Which configured agent's model to ping")) -> None:
    """One tiny structured call to prove the model route works; prints usage + USD."""
    asyncio.run(_models_ping(agent))


async def _models_ping(agent: str) -> None:
    from pydantic import BaseModel, Field

    from sastrike.agents.boundary import BOUNDARY_CLAUSE
    from sastrike.router.base import ChatMessage

    class PingResponse(BaseModel):
        ok: bool
        greeting: str = Field(max_length=200)

    cfg, models_cfg, settings = load_config()
    if not settings.has_model_key():
        console.print(f"[yellow]{_key_env(settings)} is not set — set it to ping a live model.[/yellow]")
        raise typer.Exit(code=1)
    if agent not in models_cfg.agents:
        console.print(f"[red]error:[/red] no such agent {agent!r} in config/models.yaml")
        raise typer.Exit(code=1)

    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    run_dir = cfg.runs_path() / "pings" / ts
    router, telemetry = _throwaway_router(cfg, models_cfg, settings, label="ping", run_dir=run_dir)

    try:
        result = await router.complete(
            agent=agent,
            phase="ping",
            messages=[
                ChatMessage(role="system", content=f"{BOUNDARY_CLAUSE}\n\nReply with ok=true and a 5-word greeting")
            ],
            response_model=PingResponse,
        )
    except Exception as exc:
        console.print(f"[red]error pinging {agent}:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"ok={result.parsed.ok} greeting={result.parsed.greeting!r}")
    console.print(f"usage: input={result.usage.input_tokens} output={result.usage.output_tokens}")
    totals = telemetry.totals()
    console.print(f"cost: ${totals.get('total_usd', 0.0):.6f}")
    console.print(f"telemetry: {telemetry.path}")


def _throwaway_router(cfg, models_cfg, settings, *, label: str, run_dir: Path | None = None):
    """A ModelRouter with its own tiny run_dir/bus/governor, for `models list`/`models ping` which
    have no real Run. Router construction is lazy (see orchestrator/run.py's docstring), so this is
    cheap and never touches the network until a call is actually made. Returns (router, telemetry)."""
    from sastrike.governor.budget import BudgetGovernor
    from sastrike.governor.telemetry import Telemetry
    from sastrike.orchestrator.bus import EventBus
    from sastrike.router.router import ModelRouter

    if run_dir is None:
        ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        run_dir = cfg.runs_path() / "pings" / f"{label}-{ts}"
    run_dir.mkdir(parents=True, exist_ok=True)
    bus = EventBus(label, run_dir)
    telemetry = Telemetry(run_dir)
    governor = BudgetGovernor(1.0, cfg.budget.warn_at_fraction, bus, label)
    router = ModelRouter(models_cfg, settings, telemetry, governor, bus=bus, redaction_cfg=cfg.redaction)
    return router, telemetry


# --------------------------------------------------------------------------------------- analysis-set


@app.command(name="analysis-set")
def analysis_set_cmd(path: str = typer.Argument(..., help="Target directory")) -> None:
    """Show detected stacks and the analysis set (with exclusion reasons) — no run is created."""
    from sastrike.target.analysis_set import build_analysis_set
    from sastrike.target.loader import TargetError, load_target
    from sastrike.target.stack_detect import detect_stacks

    cfg, _, _ = load_config()
    try:
        target = load_target(path)
    except TargetError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    aset = build_analysis_set(target, cfg.analysis_set, detect_stacks(target.root))
    stacks = aset.stacks  # with the languages that have files but no manifest file

    stacks_table = Table(title="Detected stacks")
    stacks_table.add_column("Stack")
    stacks_table.add_column("Root")
    stacks_table.add_column("Version")
    stacks_table.add_column("Evidence")
    for s in stacks:
        stacks_table.add_row(s.stack.value, s.root, s.version or "-", "; ".join(s.evidence))
    console.print(stacks_table)

    reason_counts: dict[str, int] = {}
    for e in aset.entries:
        key = e.reason.value if e.reason else "included"
        reason_counts[key] = reason_counts.get(key, 0) + 1
    table = Table(title=f"Analysis set — {aset.included_files} included / {len(aset.entries)} total")
    table.add_column("Reason/Status")
    table.add_column("Files")
    for reason, count in sorted(reason_counts.items()):
        table.add_row(reason, str(count))
    console.print(table)
    console.print(f"Included bytes: {aset.included_bytes:,}  Included tokens (est): {aset.included_tokens:,}")


# ------------------------------------------------------------------------------------------------ index


@app.command()
def index(
    path: str = typer.Argument(..., help="Target directory to index"),
    engines: str | None = typer.Option(
        None, "--engines", help="Comma-separated engine names to run (default: all enabled in config/engines.yaml)"
    ),
    no_sca: bool = typer.Option(False, "--no-sca", help="Skip the SCA (osv-scanner) engine entirely"),
) -> None:
    """Build the deterministic Code Index for a target: indexers + Opengrep + SCA. No AI, no consent
    banner needed — nothing leaves this machine except optional osv.dev package/version queries from
    the SCA engine (see --no-sca / config/engines.yaml's sca.osv.offline)."""
    asyncio.run(_index(path, engines=engines, no_sca=no_sca))


async def _index(path: str, *, engines: str | None, no_sca: bool) -> None:
    from sastrike.config import DEFAULT_CONFIG_DIR
    from sastrike.contracts.index import ScanMode
    from sastrike.engine.registry import load_engines_config
    from sastrike.engine.sca.osv import OSV_NETWORK_NOTE
    from sastrike.orchestrator.engine_step import step_engine
    from sastrike.orchestrator.run import Run, atomic_write_json
    from sastrike.target.analysis_set import build_analysis_set
    from sastrike.target.loader import TargetError, load_target
    from sastrike.target.stack_detect import detect_stacks

    cfg, models_cfg, settings = load_config()
    try:
        target = load_target(path)
    except TargetError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    run = Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=0.0, mode=ScanMode.FULL)
    configure_logging(run.run_dir)
    console.print(f"[dim]run: {run.run_id}[/dim]")

    stacks = detect_stacks(target.root)
    aset = build_analysis_set(target, cfg.analysis_set, stacks)
    atomic_write_json(run.run_dir / "aset.json", aset.model_dump(mode="json"))
    run.manifest.stacks = aset.stacks
    run.save()

    config_dir = Path(settings.sastrike_config_dir) if settings.sastrike_config_dir else DEFAULT_CONFIG_DIR
    engines_cfg = load_engines_config(config_dir)
    engines_section = engines_cfg.setdefault("engines", {})
    if engines is not None:
        wanted = {e.strip() for e in engines.split(",") if e.strip()}
        for name, conf in engines_section.items():
            if isinstance(conf, dict):
                conf["enabled"] = name in wanted
    if no_sca and isinstance(engines_section.get("sca"), dict):
        engines_section["sca"]["enabled"] = False

    summary = await step_engine(run, aset, engines_cfg=engines_cfg)
    if summary is None:
        console.print(
            "[red]error:[/red] engine pipeline unavailable "
            "(sastrike.index.builder.build_index not importable)"
        )
        raise typer.Exit(code=1)

    sca_ran = any(str(r.engine) == "sca" and r.error != "disabled by config" for r in summary.engine_runs)
    if sca_ran and not no_sca:
        console.print(f"[yellow]note:[/yellow] {OSV_NETWORK_NOTE}")

    _print_index_summary(run.run_id, summary)


def _print_index_summary(run_id: str, summary) -> None:
    meta = Table(title=f"Index summary — run {run_id}")
    meta.add_column("Metric")
    meta.add_column("Value")
    meta.add_row("target_root", summary.target_root)
    meta.add_row("stacks", ", ".join(s.value for s in summary.stacks) or "(none detected)")
    meta.add_row("files_indexed", str(summary.files_indexed))
    meta.add_row("symbols", str(summary.symbols))
    meta.add_row("references", str(summary.references))
    meta.add_row("routes", str(summary.routes))
    meta.add_row("taint_sources", str(summary.taint_sources))
    meta.add_row("taint_sinks", str(summary.taint_sinks))
    meta.add_row("flows_complete", str(summary.flows_complete))
    meta.add_row("flows_partial", str(summary.flows_partial))
    meta.add_row("slices", str(summary.slices))
    console.print(meta)

    engines_table = Table(title="Engine runs")
    engines_table.add_column("Engine")
    engines_table.add_column("Version")
    engines_table.add_column("Files")
    engines_table.add_column("Findings")
    engines_table.add_column("Exit")
    engines_table.add_column("Error")
    for r in summary.engine_runs:
        engines_table.add_row(
            str(r.engine), r.version or "-", str(r.files_in_scope), str(r.findings),
            str(r.exit_code) if r.exit_code is not None else "-", r.error or "-",
        )
    console.print(engines_table)

    coverage_table = Table(title="Coverage")
    coverage_table.add_column("Status")
    coverage_table.add_column("Files")
    for status, count in sorted(summary.coverage_by_status.items()):
        coverage_table.add_row(status, str(count))
    console.print(coverage_table)
    console.print(f"[cyan]index:[/cyan] runs/{run_id}/index.sqlite   [cyan]sarif:[/cyan] runs/{run_id}/findings.sarif")


# ---------------------------------------------------------------------------------------------- engines


@engines_app.command("status")
def engines_status_cmd() -> None:
    """Table of every engine in the registry: role, enabled (per config/engines.yaml), available
    (whether its binary/tool is actually usable right now), and version or the reason it isn't."""
    import importlib

    from sastrike.config import DEFAULT_CONFIG_DIR
    from sastrike.engine.registry import ENGINE_TABLE, load_engines_config

    _cfg, _, settings = load_config()
    config_dir = Path(settings.sastrike_config_dir) if settings.sastrike_config_dir else DEFAULT_CONFIG_DIR
    engines_cfg = load_engines_config(config_dir)
    entries = engines_cfg.get("engines", {})

    table = Table(title="Engines")
    table.add_column("Engine")
    table.add_column("Role")
    table.add_column("Enabled")
    table.add_column("Available")
    table.add_column("Version / reason")
    for name, target in ENGINE_TABLE.items():
        conf = entries.get(name)
        if conf is None:
            enabled = "not configured"
        else:
            enabled = "yes" if (not isinstance(conf, dict) or conf.get("enabled", True)) else "no"

        role, available, reason = "-", "no", "-"
        module_path, _, cls_name = target.partition(":")
        try:
            module = importlib.import_module(module_path)
            adapter_cls = getattr(module, cls_name)
            adapter = adapter_cls()
            role = adapter.role
            ok, info = adapter.available()
            available = "yes" if ok else "no"
            reason = info
        except Exception as exc:  # noqa: BLE001 - status must never crash on one broken engine
            reason = f"import failed: {exc}"
        table.add_row(name, role, enabled, available, reason)
    console.print(table)


@engines_app.command("install")
def engines_install_cmd(
    yes: bool = typer.Option(False, "--yes", help="Don't prompt before installing anything"),
) -> None:
    """Installs opengrep (binary + pinned rules), osv-scanner (via brew), and builds the php-tools
    Docker image if docker/php-tools/Dockerfile exists. Each step is confirmed unless --yes."""
    import shutil
    import subprocess

    from sastrike.config import REPO_ROOT
    from sastrike.engine.opengrep.install import InstallError, ensure_binary, ensure_rules

    console.print("[cyan]opengrep binary + rules[/cyan]")
    try:
        binary = ensure_binary()
        console.print(f"  binary: {binary}")
        rules = ensure_rules()
        console.print(f"  rules:  {rules}")
    except InstallError as exc:
        console.print(f"  [red]error:[/red] {exc}")

    console.print("[cyan]osv-scanner[/cyan]")
    if shutil.which("osv-scanner"):
        console.print("  already installed")
    elif yes or typer.confirm("  install via `brew install osv-scanner`?"):
        result = subprocess.run(["brew", "install", "osv-scanner"], check=False)
        if result.returncode != 0:
            console.print("  [red]error:[/red] brew install osv-scanner failed")
    else:
        console.print("  skipped")

    dockerfile = REPO_ROOT / "docker" / "php-tools" / "Dockerfile"
    console.print("[cyan]php-tools docker image[/cyan]")
    if not dockerfile.exists():
        console.print(f"  no Dockerfile at {dockerfile} — skipping")
    elif yes or typer.confirm(f"  docker build -t sastrike/php-tools:8.3 {dockerfile.parent}?"):
        result = subprocess.run(
            ["docker", "build", "-t", "sastrike/php-tools:8.3", str(dockerfile.parent)], check=False
        )
        if result.returncode != 0:
            console.print("  [red]error:[/red] docker build failed")
    else:
        console.print("  skipped")


# ------------------------------------------------------------------------------------------------ query


def _open_db(run_id: str):
    from sastrike.index.db import CodeIndexDB

    cfg, _, _ = load_config()
    db_path = cfg.runs_path() / run_id / "index.sqlite"
    if not db_path.exists():
        console.print(f"[red]error:[/red] no index.sqlite for run {run_id!r} (expected {db_path})")
        raise typer.Exit(code=1)
    return CodeIndexDB(db_path)


@query_app.command("routes")
def query_routes(
    run_id: str = typer.Argument(..., help="Run id (see `sastrike runs list`)"),
    stack: str | None = typer.Option(None, "--stack"),
    path_like: str | None = typer.Option(None, "--path", help="Substring match on the route path"),
    method: str | None = typer.Option(None, "--method"),
) -> None:
    db = _open_db(run_id)
    try:
        routes = db.routes(stack=stack, path_like=path_like, method=method)
        table = Table(title=f"Routes ({len(routes)})")
        table.add_column("Methods")
        table.add_column("Path")
        table.add_column("Handler")
        table.add_column("Middleware")
        table.add_column("Auth")
        for r in routes:
            table.add_row(
                ",".join(r.methods), r.path, r.handler_raw, ",".join(r.middleware),
                "?" if r.auth_required is None else str(r.auth_required),
            )
        console.print(table)
    finally:
        db.close()


@query_app.command("slices")
def query_slices(
    run_id: str = typer.Argument(...),
    stack: str | None = typer.Option(None, "--stack"),
) -> None:
    db = _open_db(run_id)
    try:
        slices = db.slices(stack=stack)
        table = Table(title=f"Slices ({len(slices)})")
        table.add_column("ID")
        table.add_column("Name")
        table.add_column("Stack")
        table.add_column("Files")
        table.add_column("Tokens")
        table.add_column("Truncated")
        for s in slices:
            table.add_row(s.id[:12], s.name, s.stack.value, str(len(s.file_paths)), str(s.est_tokens), str(s.truncated))
        console.print(table)
    finally:
        db.close()


@query_app.command("context-stats")
def query_context_stats(
    run_id: str = typer.Argument(...),
    source: str | None = typer.Option(
        None, "--source", help="Source root (default: run's redacted/ if present, else manifest target_root)"
    ),
    threshold: int | None = typer.Option(
        None, "--threshold", help="Shared-file threshold (default: cfg.shared_file_threshold, the same "
        "value the real runner uses)"
    ),
) -> None:
    """Free: tokens an AI scan of this index would send, before vs after the context redesign."""
    from sastrike.eval.context_accounting import context_stats

    cfg, _, _ = load_config()
    if threshold is None:
        threshold = cfg.shared_file_threshold
    run_dir = cfg.runs_path() / run_id
    root = (
        Path(source) if source
        else (run_dir / "redacted" if (run_dir / "redacted").is_dir()
              else Path(json.loads((run_dir / "manifest.json").read_text())["target_root"]))
    )
    db = _open_db(run_id)
    try:
        for label, redesign in (("before", False), ("after", True)):
            s = context_stats(db, root, threshold=threshold, redesign=redesign, run_dir=run_dir)
            console.print(
                f"[bold]{label}[/bold]: {s['slices']} slices, sent {s['sent_tokens']:,} tokens for "
                f"{s['unique_tokens']:,} unique -> duplication {s['duplication']}x raw (global context "
                f"sent per request) / {s['duplication_global_once']}x with the global context counted "
                f"once (cached prefix); global context {s['global_context_tokens']:,}; "
                f"largest request {s['max_slice_tokens']:,}; shared-file sweep {s['shared_sweep_batches']} "
                f"batch(es), {s['shared_sweep_tokens']:,} tokens (included in sent)"
            )
            console.print(f"  most repeated: {s['top_repeated']}")
    finally:
        db.close()


@query_app.command("spend")
def query_spend(run_id: str = typer.Argument(...)) -> None:
    """Per agent/phase: calls, input, cached, cache writes, output, hit rate, latency, USD."""
    from sastrike.governor.telemetry import summarize_spend

    cfg, _, _ = load_config()
    rows = summarize_spend(cfg.runs_path() / run_id)
    table = Table(title=f"Spend — {run_id}")
    for col in ("agent", "phase", "calls", "input", "cached", "cache writes", "output", "hit rate", "latency s", "USD"):
        table.add_column(col)
    for r in rows:
        table.add_row(
            r["agent"], r["phase"], str(r["calls"]), f"{r['input_tokens']:,}", f"{r['cached_tokens']:,}",
            f"{r['cache_write_tokens']:,}", f"{r['output_tokens']:,}", f"{r['cache_hit_rate']:.0%}",
            f"{r['latency_ms_total'] / 1000:.0f}", f"${r['usd']:.2f}",
        )
    console.print(table)


@query_app.command("slice")
def query_slice(run_id: str = typer.Argument(...), slice_id: str = typer.Argument(...)) -> None:
    db = _open_db(run_id)
    try:
        s = db.slice(slice_id)
        if s is None:
            console.print(f"[red]no such slice:[/red] {slice_id}")
            raise typer.Exit(code=1)
        console.print_json(s.model_dump_json())
    finally:
        db.close()


@query_app.command("flows")
def query_flows(
    run_id: str = typer.Argument(...),
    complete: bool = typer.Option(False, "--complete", help="Only engine-confirmed (complete=True) flows"),
) -> None:
    db = _open_db(run_id)
    try:
        flows = db.flows(complete=True if complete else None)
        table = Table(title=f"Flows ({len(flows)})")
        table.add_column("ID")
        table.add_column("Source")
        table.add_column("Sink")
        table.add_column("Engine")
        table.add_column("Complete")
        table.add_column("Confidence")
        for f in flows:
            table.add_row(f.id[:12], f.source_id[:12], f.sink_id[:12], str(f.engine), str(f.complete), str(f.confidence))
        console.print(table)
    finally:
        db.close()


@query_app.command("reaches")
def query_reaches(
    run_id: str = typer.Argument(...),
    source_id: str = typer.Argument(..., help="Source node id (taint node, symbol id or route id)"),
    sink_id: str = typer.Argument(..., help="Sink node id"),
) -> None:
    db = _open_db(run_id)
    try:
        paths = db.reaches(source_id, sink_id)
        if not paths:
            console.print(f"[yellow]no path found from {source_id} to {sink_id}[/yellow]")
            return
        for i, path in enumerate(paths, start=1):
            console.print(f"[cyan]path {i}[/cyan] ({len(path)} hop(s)):")
            for edge in path:
                console.print(f"  {edge.kind} {edge.from_id[:12]} -> {edge.to_id[:12]}")
    finally:
        db.close()


@query_app.command("file")
def query_file(run_id: str = typer.Argument(...), path: str = typer.Argument(...)) -> None:
    db = _open_db(run_id)
    try:
        ctx = db.file_context(path)
        console.print(f"[cyan]{path}[/cyan]")
        console.print(
            f"  symbols={len(ctx['symbols'])} routes={len(ctx['routes'])} "
            f"taint_nodes={len(ctx['taint_nodes'])} edges={len(ctx['edges'])} slices={len(ctx['slice_ids'])}"
        )
        for s in ctx["symbols"]:
            console.print(f"    symbol  {s.kind.value:<12} {s.qualified_name} @ {s.location.start_line}")
        for r in ctx["routes"]:
            console.print(f"    route   {','.join(r.methods):<12} {r.path}")
        for t in ctx["taint_nodes"]:
            console.print(f"    taint   {t.role:<12} {t.sub_kind} @ {t.location.start_line}")
    finally:
        db.close()


# --------------------------------------------------------------------------------------------- coverage


@app.command()
def coverage(
    run_id: str = typer.Argument(..., help="Run id (see `sastrike runs list`)"),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON instead of tables"),
) -> None:
    """Coverage counts by status, plus every skipped/unsupported/parse-failed file with its reason."""
    from sastrike.index.db import CodeIndexDB

    cfg, _, _ = load_config()
    db_path = cfg.runs_path() / run_id / "index.sqlite"
    if not db_path.exists():
        console.print(f"[red]error:[/red] no index.sqlite for run {run_id!r} (expected {db_path})")
        raise typer.Exit(code=1)

    from sastrike.index.health import LOW_RESOLUTION_PCT, index_health, low_resolution_stacks

    db = CodeIndexDB(db_path)
    try:
        entries = db.coverage()
        health = index_health(db)
    finally:
        db.close()

    counts: dict[str, int] = {}
    for e in entries:
        counts[e.status.value] = counts.get(e.status.value, 0) + 1

    not_analyzed = [e for e in entries if e.status.value in ("skipped", "parse-failed", "unsupported")]

    if json_output:
        console.print_json(
            json.dumps({
                "counts": counts, "not_analyzed": [e.model_dump(mode="json") for e in not_analyzed],
                "index_health": health,
            })
        )
        return

    table = Table(title=f"Coverage — run {run_id}")
    table.add_column("Status")
    table.add_column("Files")
    for status, count in sorted(counts.items()):
        table.add_row(status, str(count))
    console.print(table)

    if not_analyzed:
        skipped_table = Table(title="Skipped / unsupported / parse-failed")
        skipped_table.add_column("Path")
        skipped_table.add_column("Status")
        skipped_table.add_column("Reason")
        for e in not_analyzed:
            skipped_table.add_row(e.path, e.status.value, e.reason or "-")
        console.print(skipped_table)

    if health:
        health_table = Table(title="Index health (per stack)")
        for col in ("Stack", "Calls", "Resolved", "Resolved %", "Sources", "Sinks", "Flows"):
            health_table.add_column(col)
        for stack, h in health.items():
            pct = "-" if h["resolved_pct"] is None else f"{h['resolved_pct']:.1f}"
            health_table.add_row(
                stack, str(h["calls_total"]), str(h["calls_resolved"]), pct, str(h["sources"]), str(h["sinks"]),
                str(h["flows"]),
            )
        console.print(health_table)
        for stack in low_resolution_stacks(health):
            console.print(
                f"[yellow]warning:[/yellow] {stack}: only {health[stack]['resolved_pct']:.1f}% of calls resolved "
                f"(< {LOW_RESOLUTION_PCT:.0f}%) — call-graph queries (reaches, flows) are unreliable for this stack"
            )


# ---------------------------------------------------------------------------------------- egress-preview


class _RecorderBackend:
    """A ModelBackend that never touches the network: it records the request the router hands it (after
    the router's egress guard) and answers with an empty structured result so the call returns."""

    name = "egress-preview"

    def __init__(self) -> None:
        self.last_request: dict[str, Any] = {}

    @staticmethod
    def _to_input_item(message: Any) -> dict[str, str]:
        return {"role": message.role, "content": message.content}

    @staticmethod
    def usage_from_response(response: Any) -> Any:
        from sastrike.router.base import Usage

        return Usage(input_tokens=0, output_tokens=0)

    async def list_models(self) -> list[str]:
        return []

    async def complete(self, *, config, messages, response_model, tools=None, seed=None, cache_key=None):
        from sastrike.router.base import CompletionResult, Usage

        self.last_request = {"model": config.model, "messages": [self._to_input_item(m) for m in messages]}
        return CompletionResult(parsed=response_model.model_construct(), usage=Usage(0, 0), model=config.model)

    async def complete_with_tools(self, *, config, input_items, response_model, tools, tool_choice=None, cache_key=None):
        from types import SimpleNamespace

        self.last_request = {"model": config.model, "input": list(input_items), "tools": [t.name for t in tools]}
        return SimpleNamespace(output=[], output_parsed=response_model.model_construct(), model=config.model)


@app.command(name="egress-preview")
def egress_preview_cmd(run_id: str = typer.Argument(..., help="Run id (see `sastrike runs list`)")) -> None:
    """Write every model request this run would send — built by the same code as the real phases, passed
    through the router's egress guard, sent to a recorder instead of the network — to
    runs/<id>/egress-preview/*.json (one file per call) and print the egress-guard redaction count.
    Covers each call's first turn; tool results depend on what the model asks for."""
    asyncio.run(_egress_preview(run_id))


async def _egress_preview(run_id: str) -> None:
    import shutil
    import tempfile

    from sastrike.agents.auditor import AuditorAgent, batch_clusters
    from sastrike.agents.auditor_runner import _load_findings
    from sastrike.agents.clusters import cluster_findings
    from sastrike.agents.context import render_slice_prompt
    from sastrike.agents.report import ReportAgent, report_batches
    from sastrike.agents.sast_runner import plan_sast
    from sastrike.agents.schemas import AuditResult, ReportResult, SastResult
    from sastrike.agents.tools import build_tools
    from sastrike.contracts.finding import FindingStatus
    from sastrike.contracts.index import AnalysisSet
    from sastrike.governor.budget import BudgetGovernor
    from sastrike.governor.telemetry import SpendRecord, Telemetry
    from sastrike.index.db import CodeIndexDB
    from sastrike.kb.hints import lessons_for, load_lessons
    from sastrike.orchestrator.bus import EventBus
    from sastrike.orchestrator.run import Run
    from sastrike.router.router import ModelRouter

    cfg, models_cfg, settings = load_config()
    run_dir = cfg.runs_path() / run_id
    missing = [n for n in ("manifest.json", "aset.json", "index.sqlite") if not (run_dir / n).is_file()]
    if missing:
        console.print(f"[red]error:[/red] run {run_id!r} has no {', '.join(missing)} under {run_dir} "
                      "(the preview needs a run that finished its engine phase)")
        raise typer.Exit(code=1)

    run = Run.load(run_id, cfg, models_cfg, settings)
    aset = AnalysisSet.model_validate_json((run_dir / "aset.json").read_text(encoding="utf-8"))
    redacted_root = run_dir / "redacted"
    out_dir = run_dir / "egress-preview"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True)

    recorder = _RecorderBackend()
    written = 0
    total = 0
    with tempfile.TemporaryDirectory() as scratch:
        # The preview's own bus/telemetry/governor: nothing is charged to, or logged in, the real run.
        scratch_dir = Path(scratch)
        bus = EventBus(f"{run_id}-egress-preview", scratch_dir)
        telemetry = Telemetry(scratch_dir)
        governor = BudgetGovernor(1e9, 1.0, bus, run_id)
        router = ModelRouter(models_cfg, settings, telemetry, governor, bus=bus, redaction_cfg=cfg.redaction,
                             backend_factory=lambda provider, extra: recorder)
        run.router = router  # what the Agent constructors read their model name from

        async def record(agent: str, phase: str, unit: str, call) -> None:
            nonlocal written, total
            await call
            egress = SpendRecord.model_validate_json(telemetry.path.read_text(encoding="utf-8").splitlines()[-1]).extra
            total += egress.get("egress_redactions", 0)
            written += 1
            safe_unit = re.sub(r"[^A-Za-z0-9_.-]+", "_", unit)[:80]
            payload = {"agent": agent, "phase": phase, "unit": unit, **egress, "request": recorder.last_request}
            (out_dir / f"{written:04d}-{agent}-{safe_unit}.json").write_text(
                json.dumps(payload, indent=2, default=str), encoding="utf-8"
            )

        db = CodeIndexDB(run_dir / "index.sqlite")
        try:
            tools = build_tools(run, db, redacted_root, aset)
            plan = plan_sast(run, db, redacted_root)
            project_verdicts, global_lessons = load_lessons(run)
            for unit, ctx in plan.units():
                ctx.lessons = lessons_for(ctx, project_verdicts, global_lessons, run.cfg.kb.hints_max_tokens)
                await record("sast", "ai-sast", unit, router.complete_with_tools(
                    agent="sast", phase="ai-sast", messages=render_slice_prompt(ctx, plan.global_ctx),
                    response_model=SastResult, tools=tools, max_turns=1,
                ))

            findings = _load_findings(run)
            auditor = AuditorAgent("auditor", "Auditor", bus=bus, router=router)
            for i, batch in enumerate(batch_clusters(cluster_findings(findings))):
                await record("auditor", "audit", f"audit:{i}", router.complete_with_tools(
                    agent="auditor", phase="audit", messages=auditor.build_messages(batch, db, redacted_root),
                    response_model=AuditResult, tools=tools, max_turns=1,
                ))
        finally:
            db.close()

        approved = [f for f in findings if f.status == FindingStatus.APPROVED]
        unverified = [f for f in findings if f.status == FindingStatus.UNVERIFIED]
        reporter = ReportAgent("report", "Report", bus=bus, router=router)
        for i, (batch, note, run_totals) in enumerate(report_batches(approved, unverified) if approved else []):
            await record("report", "report", f"report:{i}", router.complete(
                agent="report", phase="report", messages=reporter.build_messages(batch, note, run_totals=run_totals),
                response_model=ReportResult,
            ))

    style = "yellow" if total else "green"
    console.print(f"egress-preview: {written} request(s) written to {out_dir}")
    console.print(f"[{style}]egress_redactions={total}[/{style}]"
                  + (" — the egress guard caught values the redacted view missed" if total else ""))


# ---------------------------------------------------------------------------------------------- consent


@consent_app.command("reset")
def consent_reset(yes: bool = typer.Option(False, "--yes", help="Skip the confirmation prompt")) -> None:
    """Delete the stored consent file so the next run re-prompts."""
    cfg, _, _ = load_config()
    consent_path = Path(cfg.redaction.consent_file).expanduser()
    if not consent_path.exists():
        console.print("No consent file found.")
        return
    if not yes and not typer.confirm(f"Delete {consent_path}?"):
        console.print("Aborted.")
        raise typer.Exit(code=1)
    consent_path.unlink()
    console.print(f"Deleted {consent_path}.")


# -------------------------------------------------------------------------------------------------- eval


def _eval_targets() -> None:
    from sastrike.eval.harness import list_targets
    from sastrike.eval.score import load_ground_truth

    specs = list_targets()
    table = Table(title="Eval targets (targets/*/GROUND-TRUTH.yaml)")
    table.add_column("Name")
    table.add_column("Stacks")
    table.add_column("Vulnerable")
    table.add_column("Decoys")
    table.add_column("Ground truth")
    if not specs:
        console.print("[yellow]no targets/*/GROUND-TRUTH.yaml found[/yellow]")
        return
    for spec in specs:
        try:
            entries = load_ground_truth(spec.ground_truth)
            n_vuln = sum(1 for e in entries if e.is_vulnerable)
            n_decoy = len(entries) - n_vuln
        except Exception as exc:  # noqa: BLE001 - one bad GROUND-TRUTH.yaml must not hide the others
            n_vuln, n_decoy = -1, -1
            console.print(f"[red]warning:[/red] could not parse {spec.ground_truth}: {exc}")
        table.add_row(spec.name, ", ".join(spec.stacks) or "-", str(n_vuln), str(n_decoy), spec.ground_truth)
    console.print(table)


def _parse_label_spec(raw: str) -> tuple[str, str, str]:
    """`"NAME=kind:path"` -> (name, kind, path). `kind` is an importer key registered in
    `sastrike.eval.importers.IMPORTERS` ("sastrike", "sarif", ...)."""
    if "=" not in raw:
        raise typer.BadParameter(f"--label must be NAME=kind:path, got {raw!r}")
    name, spec = raw.split("=", 1)
    if ":" not in spec:
        raise typer.BadParameter(f"--label {raw!r}: SPEC must be kind:path, got {spec!r}")
    kind, path = spec.split(":", 1)
    if not name or not kind or not path:
        raise typer.BadParameter(f"--label {raw!r}: expected NAME=kind:path with all three non-empty")
    return name, kind, path


@app.command(name="eval")
def eval_cmd(
    target: str = typer.Argument(
        ..., help="Target name under targets/ (see `sastrike eval targets`), or the literal 'targets' to list them"
    ),
    run: list[str] | None = typer.Option(  # noqa: B008 - typer's own documented pattern; not a mutable-default bug
        None, "--run", help="A Sastrike run id under runs/ to score, labelled 'Sastrike' (repeatable)"
    ),
    findings: list[str] | None = typer.Option(  # noqa: B008 - same as --run above
        None, "--findings", help="A Sastrike findings.jsonl (or its run dir) to score, labelled 'Sastrike' (repeatable)"
    ),
    label: list[str] | None = typer.Option(  # noqa: B008 - same as --run above
        None, "--label", help="NAME=kind:path — an additional labelled finding source (repeatable); "
        "kind is an importer key (sastrike, sarif, ...)"
    ),
    out: str | None = typer.Option(None, "--out", help="Directory to write EVAL-REPORT.md/.json into"),
    no_dedupe: bool = typer.Option(False, "--no-dedupe", help="Count raw findings; skip root-cause dedupe"),
) -> None:
    """Score one or more labelled finding sources against a target's GROUND-TRUTH.yaml: recall,
    precision, false-positive rate against the planted decoys, a per-bug matrix, and a pairwise diff.
    Offline — scores findings that already exist on disk, no model calls."""
    if target == "targets":
        _eval_targets()
        return

    from sastrike.eval.harness import RunRef, evaluate, load_target_spec
    from sastrike.eval.report_eval import render_markdown, to_json

    cfg, _, _ = load_config()

    try:
        spec = load_target_spec(target)
    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    refs: list[RunRef] = []
    run_ids = run or []
    findings_paths = findings or []
    sastrike_inputs = [("run", r) for r in run_ids] + [("findings", f) for f in findings_paths]
    for kind_, value in sastrike_inputs:
        run_dir = str(cfg.runs_path() / value) if kind_ == "run" else value
        label_ = "Sastrike" if len(sastrike_inputs) == 1 else f"Sastrike:{value}"
        refs.append(RunRef(label=label_, kind="sastrike", run_dir=run_dir))

    for raw_label in label or []:
        name, kind_, path = _parse_label_spec(raw_label)
        if kind_ == "sastrike":
            refs.append(RunRef(label=name, kind="sastrike", run_dir=path))
        else:
            refs.append(RunRef(label=name, kind=kind_, findings_file=path))

    if not refs:
        console.print("[red]error:[/red] pass at least one of --run/--findings/--label")
        raise typer.Exit(code=1)

    report = evaluate(refs, spec, dedupe=not no_dedupe)

    md = render_markdown(report)
    console.print(md, markup=False, highlight=False)

    out_dir = Path(out) if out else cfg.runs_path() / "eval" / f"{target}-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "EVAL-REPORT.md").write_text(md, encoding="utf-8")
    (out_dir / "EVAL-REPORT.json").write_text(json.dumps(to_json(report), indent=2), encoding="utf-8")
    console.print(f"[cyan]wrote:[/cyan] {out_dir / 'EVAL-REPORT.md'}")
    console.print(f"[cyan]wrote:[/cyan] {out_dir / 'EVAL-REPORT.json'}")


# ------------------------------------------------------------------------------------------------- kb


def _kb_esc(value: object) -> str:
    """Escape a user/target-derived value (project names, fingerprints, notes, categories, paths,
    ...) before it reaches `console.print` or `Table.add_row`/`title`, both of which interpret
    rich markup — otherwise a note like `[red]INJECTED[/red]` would be styled, and one containing
    `[htmlspecialchars]` would silently lose the bracketed text."""
    return rich_escape(str(value))


# `_kb_project_files`/`_kb_project_name` are thin re-exports of the pure helpers in
# `sastrike.kb.projects` (kept there so `sastrike.kb.export` can reuse
# them without importing `sastrike.cli`) -- every existing call site in this file is unchanged.
_kb_project_files = kb_projects.list_project_files
_kb_project_name = kb_projects.project_name_from_stem


def _resolve_kb_project(cfg, name: str) -> Path:
    """--project NAME, or the full store stem NAME-8hex (to pick one of two same-name projects).
    Thin CLI wrapper around `sastrike.kb.projects.resolve_project`: prints a `[red]error:[/red]` line
    and exits 1 on failure, exactly as this function did before it was split out."""
    try:
        return kb_projects.resolve_project(cfg, name)
    except (LookupError, ValueError) as exc:
        console.print(f"[red]error:[/red] {_kb_esc(str(exc))}")
        raise typer.Exit(code=1) from exc


_MIN_FP_PREFIX = 8


def _resolve_kb_fingerprint(path: Path, given: str) -> str:
    """FINGERPRINT as typed -> the full 64-hex fingerprint stored in `path`. `kb show` and `kb share`
    print full fingerprints, but a unique prefix of at least 8 characters is accepted too. An exact
    match always wins; an ambiguous prefix lists every match and exits 1 (nothing is changed); a
    prefix with no match is returned as-is so the caller reports its usual "no verdict" error."""
    from sastrike.kb.store import ProjectKB

    if len(given) < _MIN_FP_PREFIX:
        console.print(
            f"[red]error:[/red] fingerprint '{_kb_esc(given)}' is too short — give at least "
            f"{_MIN_FP_PREFIX} characters (see `sastrike kb show --project NAME`)"
        )
        raise typer.Exit(code=1)
    kb = ProjectKB.open(path)
    try:
        fingerprints = sorted({v.fingerprint for v in kb.latest_all()})
    finally:
        kb.close()
    if given in fingerprints:
        return given
    matches = [fp for fp in fingerprints if fp.startswith(given)]
    if len(matches) > 1:
        console.print(f"[red]error:[/red] fingerprint prefix '{_kb_esc(given)}' is ambiguous; it matches:")
        for fp in matches:
            console.print(f"  {_kb_esc(fp)}")
        raise typer.Exit(code=1)
    return matches[0] if matches else given


def _fingerprint_column(table: Table) -> None:
    # Full 64-hex fingerprints, never truncated or wrapped, so they can be copied into note/forget/share.
    table.add_column("Fingerprint", no_wrap=True, min_width=64)


@kb_app.command("show")
def kb_show(
    project: str | None = typer.Option(None, "--project", help="Project name (see `sastrike kb show`'s summary)"),
) -> None:
    """Without --project: one summary line per project kb file, plus the global lesson count.
    With --project: the latest verdict per fingerprint for that project. Read-only — never
    creates the kb dir or any store file."""
    from sastrike.kb.store import GlobalKB, ProjectKB

    cfg, _, _ = load_config()

    if project is not None:
        path = _resolve_kb_project(cfg, project)
        kb = ProjectKB.open(path)
        try:
            verdicts = kb.latest_all()
        finally:
            kb.close()
        table = Table(title=f"KB — {_kb_esc(project)}")
        _fingerprint_column(table)
        table.add_column("Decision")
        table.add_column("Category")
        table.add_column("Path:line")
        table.add_column("Date")
        table.add_column("Note")
        for v in verdicts:
            table.add_row(
                _kb_esc(v.fingerprint), _kb_esc(v.decision), _kb_esc(v.category),
                _kb_esc(f"{v.path}:{v.start_line}"), v.decided_at.date().isoformat(),
                _kb_esc(v.note) if v.note else "-",
            )
        console.print(table)
        return

    table = Table(title="KB — projects")
    table.add_column("Project")
    table.add_column("Verdicts")
    table.add_column("Real")
    table.add_column("Not a bug")
    for f in _kb_project_files(cfg):
        kb = ProjectKB.open(f)
        try:
            verdicts = kb.latest_all()
        finally:
            kb.close()
        real = sum(1 for v in verdicts if v.decision == "real")
        not_a_bug = sum(1 for v in verdicts if v.decision == "not_a_bug")
        table.add_row(_kb_esc(_kb_project_name(f.stem)), str(len(verdicts)), str(real), str(not_a_bug))
    console.print(table)

    global_path = cfg.kb_path() / "global.sqlite"
    lesson_count = 0
    if global_path.exists():
        gkb = GlobalKB.open(global_path)
        try:
            lesson_count = len(gkb.active())
        finally:
            gkb.close()
    console.print(f"global lessons: {lesson_count}")


@kb_app.command("note")
def kb_note(
    fingerprint: str = typer.Argument(..., help="Verdict fingerprint"),
    text: str = typer.Argument(..., help="Note text"),
    project: str = typer.Option(..., "--project", help="Project name"),
) -> None:
    """Attach a note to the latest verdict for FINGERPRINT in --project."""
    from sastrike.kb.store import ProjectKB

    cfg, _, _ = load_config()
    path = _resolve_kb_project(cfg, project)
    fingerprint = _resolve_kb_fingerprint(path, fingerprint)
    kb = ProjectKB.open(path)
    try:
        ok = kb.set_note(fingerprint, text)
    finally:
        kb.close()
    if not ok:
        console.print(
            f"[red]error:[/red] no verdict for fingerprint '{_kb_esc(fingerprint)}' in '{_kb_esc(project)}'"
        )
        raise typer.Exit(code=1)
    console.print(f"Note set for {_kb_esc(fingerprint)} in {_kb_esc(project)}.")


@kb_app.command("forget")
def kb_forget(
    fingerprint: str = typer.Argument(..., help="Verdict fingerprint"),
    project: str = typer.Option(..., "--project", help="Project name"),
) -> None:
    """Delete every stored verdict row for FINGERPRINT in --project."""
    from sastrike.kb.store import ProjectKB

    cfg, _, _ = load_config()
    path = _resolve_kb_project(cfg, project)
    fingerprint = _resolve_kb_fingerprint(path, fingerprint)
    kb = ProjectKB.open(path)
    try:
        removed = kb.forget(fingerprint)
    finally:
        kb.close()
    if not removed:
        console.print(
            f"[red]error:[/red] no verdict for fingerprint '{_kb_esc(fingerprint)}' in '{_kb_esc(project)}'"
        )
        raise typer.Exit(code=1)
    console.print(f"Removed {removed} row(s) for {_kb_esc(fingerprint)} from {_kb_esc(project)}.")


@kb_app.command("share")
def kb_share(
    fingerprint: str | None = typer.Argument(
        None, help="Fingerprint to share with all projects; omit to list share candidates"
    ),
    project: str | None = typer.Option(
        None, "--project", help="Project name; required together with FINGERPRINT"
    ),
) -> None:
    """Without FINGERPRINT: list decisions that look general (the same rule + category + stack decided
    more than once, and a note naming no app-specific symbol) and aren't shared yet, across every
    project except kb.no_share_suggest (unless --project names one of them explicitly).
    With FINGERPRINT (+ --project): confirm, then share that verdict as a lesson in the global KB."""
    from sastrike.kb.share import is_no_share_project, share_candidates
    from sastrike.kb.store import GlobalKB, Lesson, ProjectKB

    cfg, _, _ = load_config()
    global_path = cfg.kb_path() / "global.sqlite"

    if fingerprint is None:
        if project is not None:
            files = [_resolve_kb_project(cfg, project)]
        else:
            files = [
                f for f in _kb_project_files(cfg)
                if not is_no_share_project(list(cfg.kb.no_share_suggest), _kb_project_name(f.stem), f.stem)
            ]

        gkb = GlobalKB.open(global_path) if global_path.exists() else None
        try:
            table = Table(title="KB — share candidates")
            table.add_column("Project")
            _fingerprint_column(table)
            table.add_column("Category")
            table.add_column("Decision")
            table.add_column("Note")
            for f in files:
                name = _kb_project_name(f.stem)
                kb = ProjectKB.open(f)
                try:
                    verdicts = kb.latest_all()
                finally:
                    kb.close()
                for v in share_candidates(verdicts):
                    if gkb is not None and gkb.is_shared(f.stem, v.fingerprint):
                        continue
                    table.add_row(
                        _kb_esc(name), _kb_esc(v.fingerprint), _kb_esc(v.category),
                        _kb_esc(v.decision), _kb_esc(v.note),
                    )
            console.print(table)
        finally:
            if gkb is not None:
                gkb.close()
        return

    if project is None:
        console.print("[red]error:[/red] --project is required when sharing a specific FINGERPRINT")
        raise typer.Exit(code=1)

    path = _resolve_kb_project(cfg, project)
    fingerprint = _resolve_kb_fingerprint(path, fingerprint)
    kb = ProjectKB.open(path)
    try:
        verdict = kb.latest(fingerprint)
    finally:
        kb.close()
    if verdict is None:
        console.print(
            f"[red]error:[/red] no verdict for fingerprint '{_kb_esc(fingerprint)}' in '{_kb_esc(project)}'"
        )
        raise typer.Exit(code=1)

    if global_path.exists():
        gkb = GlobalKB.open(global_path)
        try:
            already = gkb.is_shared(path.stem, verdict.fingerprint)
        finally:
            gkb.close()
        if already:
            console.print(
                f"{_kb_esc(verdict.fingerprint)} from {_kb_esc(project)} is already shared — nothing to do."
            )
            return

    console.print("This lesson will be shared with ALL projects:")
    console.print(f"  decision: {_kb_esc(verdict.decision)}")
    console.print(f"  category: {_kb_esc(verdict.category)}")
    console.print(f"  stack:    {_kb_esc(verdict.stack or '-')}")
    console.print(f"  rule:     {_kb_esc(verdict.rule_id)}")
    console.print(f"  note:     {_kb_esc(verdict.note) if verdict.note else '-'}")
    if not typer.confirm("Share this lesson with ALL projects?"):
        console.print("Aborted.")
        raise typer.Exit(code=1)

    gkb = GlobalKB.open(global_path)
    try:
        lesson = Lesson(
            source_project=path.stem,
            fingerprint=verdict.fingerprint,
            category=verdict.category,
            stack=verdict.stack,
            rule_id=verdict.rule_id,
            note=verdict.note,
            decision=verdict.decision,
            shared_at=datetime.now(UTC),
        )
        lesson_id = gkb.share(lesson)
    finally:
        gkb.close()
    console.print(f"Shared as lesson {lesson_id}.")


@kb_app.command("history")
def kb_history(
    status: str | None = typer.Option(
        None, "--status", help="Filter: active, undone, or failed_test"
    ),
) -> None:
    """List every adopted (or attempted) research change, newest first. All fields are model- or
    target-derived text and are shown escaped (see `_safe_text`)."""
    from sastrike.kb.changes import ChangeStore

    if status is not None and status not in CHANGE_STATUSES:
        console.print(
            f"[red]error:[/red] unknown status '{_safe_text(status)}' -- "
            f"use one of: {', '.join(CHANGE_STATUSES)}"
        )
        raise typer.Exit(code=1)

    cfg, _, _ = load_config()
    store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
    try:
        changes = store.list(status=status)
    finally:
        store.close()

    table = Table(title="KB — change history")
    table.add_column("ID")
    table.add_column("Kind")
    table.add_column("Title")
    table.add_column("Stack")
    table.add_column("Status")
    table.add_column("Reason")
    table.add_column("Date")
    for c in changes:
        table.add_row(
            _safe_text(c.id), _safe_text(c.kind), _safe_text(c.title),
            _safe_text(c.stack) if c.stack else "-", _safe_text(c.status),
            _safe_text(c.reason) if c.reason else "-", (c.activated_at or c.created_at).date().isoformat(),
        )
    console.print(table)


def _print_adoption_results(changes: list, notices: list[str] | None = None) -> None:
    """One escaped line per adopted `Change` (kind, title, status, reason), plus the optional
    (paid, user-run) verification command if anything went active for an example/prompt -- shared by
    `sastrike kb adopt` and `sastrike research review`'s end-of-review adopt prompt so both report the
    same thing the same way."""
    for n in notices or []:
        console.print(f"[yellow]note:[/yellow] {_safe_text(n)}")
    if not changes:
        if not notices:
            console.print("Nothing to adopt (no newly-approved suggestions).")
        return
    for c in changes:
        console.print(
            f"[bold]{_safe_text(c.kind)}[/bold] {_safe_text(c.title)}: {_safe_text(c.status)} -- "
            f"{_safe_text(c.reason)}"
        )
    if any(c.status == "active" and c.kind in ("example", "prompt") for c in changes):
        console.print(
            "Optional check: `sastrike scan targets/lab-laravel --full --budget 11 --yes "
            "--auto-approve-true-positives` then `sastrike kb verify <id> --run <run_id>`."
        )


@kb_app.command("adopt")
def kb_adopt() -> None:
    """Adopt every currently-`approved` research suggestion: rules are tested for free (local Opengrep
    over the answer-key targets, never a paid call) before they ever go active; examples and prompt
    changes go active immediately, with undo. Suggestions already adopted (or attempted) are skipped."""
    from sastrike.engine.opengrep.install import installed_binary
    from sastrike.kb.adopt import adopt_approved

    cfg, _, _ = load_config()
    notices: list[str] = []
    changes = adopt_approved(cfg, binary=installed_binary(), notices=notices)
    _print_adoption_results(changes, notices)


@kb_app.command("undo")
def kb_undo(
    change_id: int = typer.Argument(..., help="Change id (see `sastrike kb history`)"),
) -> None:
    """Undo an adopted change: unlink its rule file, mark its lesson undone, or (for a prompt overlay)
    just flip its status -- history is kept, never deleted."""
    from sastrike.kb.adopt import UndoError, undo_change

    cfg, _, _ = load_config()
    try:
        ok = undo_change(cfg, change_id)
    except UndoError as exc:
        console.print(f"[red]error:[/red] {_safe_text(str(exc))}")
        raise typer.Exit(code=1) from exc
    if not ok:
        console.print(f"[red]error:[/red] no change with id '{_safe_text(change_id)}'")
        raise typer.Exit(code=1)
    console.print(f"Undone change {change_id}.")


@kb_app.command("verify")
def kb_verify(
    change_id: int = typer.Argument(..., help="Change id to verify (see `sastrike kb history`)"),
    run: str = typer.Option(..., "--run", help="A completed lab-laravel run id to verify"),
    baseline: str | None = typer.Option(
        None, "--baseline",
        help="A lab-laravel run id to compare against; default: the frozen baseline "
        "(kb/lab-laravel/baseline.json), or -- when none is frozen yet -- the most recent completed "
        "lab-laravel run before the change",
    ),
    reset_baseline: bool = typer.Option(
        False, "--reset-baseline",
        help="Explicitly replace the frozen baseline with --baseline (or the default pick) and score against it",
    ),
) -> None:
    """Score --run against --baseline (or the most recent prior completed lab-laravel run) with the
    SAME computation `sastrike eval` uses, and undo CHANGE_ID if --run is worse (lower recall, lower
    held-out recall, or more decoy hits). Reads two run directories that must already exist under
    runs/ -- never runs a scan or any paid call. Only example/prompt changes are verifiable -- a rule
    was already tested for free at adoption."""
    from sastrike.kb.verify import default_baseline_run_id, frozen_baseline_run_id, verify_change

    cfg, _, _ = load_config()

    try:
        baseline_id = baseline
        if baseline_id is None and not reset_baseline:
            baseline_id = frozen_baseline_run_id(cfg)
        if baseline_id is None:
            baseline_id = default_baseline_run_id(cfg, change_id, run)
            if baseline_id is None:
                console.print(
                    f"[red]error:[/red] no completed, full-scan lab-laravel run found under "
                    f"{cfg.runs_path()} from before change {change_id} became active -- "
                    "pass --baseline RUN_ID explicitly"
                )
                raise typer.Exit(code=1)

        result = verify_change(cfg, change_id, run, baseline_id, reset_baseline=reset_baseline)
    except ValueError as exc:
        console.print(f"[red]error:[/red] {_safe_text(str(exc))}")
        raise typer.Exit(code=1) from exc

    verdict = "KEPT" if result.kept else "UNDONE"
    console.print(
        f"[bold]{verdict}[/bold] -- change {change_id} verified: run {_safe_text(run)} vs "
        f"baseline {_safe_text(baseline_id)}."
    )
    console.print(f"Recall: {result.recall_before} -> {result.recall_after}")
    if result.held_out_before is not None or result.held_out_after is not None:
        console.print(f"Held-out recall: {result.held_out_before} -> {result.held_out_after}")
    console.print(f"Decoy hits: {result.decoys_before} -> {result.decoys_after}")
    console.print(_safe_text(result.reason))


@kb_app.command("export")
def kb_export(
    out: Path = typer.Option(..., "--out", help="Local output path for the exported .jsonl file"),  # noqa: B008 - typer's own documented pattern; not a mutable-default bug
    format: str = typer.Option(
        "openai-jsonl", "--format", help="Export format (only 'openai-jsonl' is supported)"
    ),
    project: list[str] | None = typer.Option(  # noqa: B008 - typer's own documented pattern; not a mutable-default bug
        None, "--project",
        help="Export only this project (repeatable); overrides the kb.no_share_suggest default and "
        "is the only way to include a no-share project (e.g. a private app)",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite --out if it already exists"),
) -> None:
    """Write a LOCAL fine-tuning-preparation file: one line per verdict (latest decision per
    fingerprint), across every project except kb.no_share_suggest unless --project names one.
    Code snippets are redacted before being written. Nothing is uploaded and no training job is ever
    created -- fine-tuning itself needs your explicit, separate approval."""
    from sastrike.kb.export import export_openai_jsonl

    if format != "openai-jsonl":
        console.print(f"[red]error:[/red] unsupported --format '{_kb_esc(format)}' -- only 'openai-jsonl' is supported")
        raise typer.Exit(code=1)

    cfg, _, _ = load_config()
    try:
        result = export_openai_jsonl(cfg, out, projects=project, force=force)
    except (LookupError, ValueError) as exc:
        console.print(f"[red]error:[/red] {_kb_esc(str(exc))}")
        raise typer.Exit(code=1) from exc
    console.print(
        f"Wrote {result.written} example(s) to {_kb_esc(str(out))} "
        f"({result.skipped_no_snippet} with no code snippet available) "
        f"from {len(result.projects)} project(s): {', '.join(_kb_esc(p) for p in result.projects) or '-'}."
    )
    console.print(
        "Local file only. Nothing was uploaded. Fine-tuning needs your approval."
    )


# ------------------------------------------------------------------------------------ research


def _research_store(cfg) -> "ResearchStore":  # noqa: F821 - imported lazily below
    from sastrike.research.store import ResearchStore

    return ResearchStore.open(cfg.kb_path() / "global.sqlite")


_UNSAFE_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _safe_text(value: object, *, multiline: bool = False) -> str:
    """Escape a model- or target-derived value (a suggestion's title/reason/content/sources, a topic
    name pulled from a scanned project's manifest, ...) before it reaches `console.print` or
    `Table.add_row`. `rich_escape` alone only neutralizes Rich's own `[...]` markup syntax -- it passes
    raw control bytes straight through, so untrusted text containing real ESC (0x1b) or C1 (0x80-0x9f)
    bytes could otherwise land in the terminal as live ANSI/OSC escape sequences (clear the screen, move
    the cursor, spoof the window title, ...). Every C0 control char (0x00-0x1f), DEL (0x7f) and C1
    control (0x80-0x9f) is replaced with a visible `\\xHH` escape; `multiline=True` keeps real newlines
    and tabs (suggestion content, where line breaks are meaningful) while still stripping everything
    else. `rich_escape` is applied last so Rich markup in the (now control-byte-free) text is also
    neutralized."""
    text = value if isinstance(value, str) else str(value)
    keep = {"\n", "\t"} if multiline else set()

    def _escape(match: re.Match[str]) -> str:
        ch = match.group(0)
        return ch if ch in keep else f"\\x{ord(ch):02x}"

    return rich_escape(_UNSAFE_CONTROL_RE.sub(_escape, text))


@research_app.command("topics")
def research_topics() -> None:
    """List watched topics (packages and free-text subjects)."""
    cfg, _, _ = load_config()
    store = _research_store(cfg)
    try:
        topics = store.topics()
    finally:
        store.close()
    table = Table(title="Research topics")
    table.add_column("Name")
    table.add_column("Kind")
    table.add_column("Ecosystem")
    table.add_column("Version")
    table.add_column("Source")
    for t in topics:
        table.add_row(
            _safe_text(t.name), _safe_text(t.kind), _safe_text(t.ecosystem) if t.ecosystem else "-",
            _safe_text(t.version) if t.version else "-", _safe_text(t.source),
        )
    console.print(table)


@research_app.command("topics-add")
def research_topics_add(
    name: str = typer.Argument(..., help="Package name (e.g. laravel/framework) or free text"),
    ecosystem: str | None = typer.Option(None, "--ecosystem", help="OSV ecosystem: Packagist, npm, PyPI, ..."),
    version: str | None = typer.Option(None, "--version", help="Version currently in use"),
) -> None:
    """Add (or update) a topic to watch. A topic with an ecosystem is a package; without one it is a
    free-text custom topic (e.g. "laravel sanctum login bugs")."""
    from sastrike.research.schemas import Topic

    cfg, _, _ = load_config()
    store = _research_store(cfg)
    try:
        store.add_topic(Topic(
            name=name, kind="package" if ecosystem else "custom", ecosystem=ecosystem, version=version,
        ))
    finally:
        store.close()
    console.print(f"Added topic {_safe_text(name)}.")


@research_app.command("topics-suggest")
def research_topics_suggest(
    add: bool = typer.Option(False, "--add", help="Save the suggestions instead of only listing them"),
) -> None:
    """Suggest topics (frameworks + direct dependencies) from your previously scanned projects'
    stacks. Only package names/versions are read -- nothing else from those projects."""
    from sastrike.research.topics import scanned_project_roots, suggest_topics

    cfg, _, _ = load_config()
    roots = scanned_project_roots(cfg.runs_path())
    topics = suggest_topics(roots, exclude_names=cfg.kb.no_share_suggest)

    if not roots:
        console.print("No topics suggested (no scanned projects found).")
        return
    if not topics:
        console.print(
            f"No topics suggested: found {len(roots)} scanned project(s), but none has a supported manifest "
            "(no supported manifests: composer.json, package.json, requirements*.txt) or all are excluded "
            "by kb.no_share_suggest."
        )
        return

    table = Table(title="Suggested research topics")
    table.add_column("Name")
    table.add_column("Ecosystem")
    table.add_column("Version")
    for t in topics:
        table.add_row(
            _safe_text(t.name), _safe_text(t.ecosystem) if t.ecosystem else "-",
            _safe_text(t.version) if t.version else "-",
        )
    console.print(table)

    if add:
        store = _research_store(cfg)
        try:
            for t in topics:
                store.add_topic(t)
        finally:
            store.close()
        console.print(f"Added {len(topics)} topic(s).")


@research_app.command("topics-remove")
def research_topics_remove(name: str = typer.Argument(..., help="Topic name, exactly as added")) -> None:
    """Remove a watched topic by name."""
    cfg, _, _ = load_config()
    store = _research_store(cfg)
    try:
        removed = store.remove_topic(name)
    finally:
        store.close()
    if not removed:
        console.print(f"[red]error:[/red] no topic named '{_safe_text(name)}'")
        raise typer.Exit(code=1)
    console.print(f"Removed topic {_safe_text(name)}.")


_SUGGESTION_STATUSES = ("new", "approved", "rejected")


@research_app.command("suggestions")
def research_suggestions(
    status: str | None = typer.Option(None, "--status", help="Filter: new, approved, or rejected"),
) -> None:
    """List research suggestions (all model-written fields are untrusted text, shown escaped)."""
    if status is not None and status not in _SUGGESTION_STATUSES:
        console.print(
            f"[red]error:[/red] unknown status '{_safe_text(status)}' -- use one of: {', '.join(_SUGGESTION_STATUSES)}"
        )
        raise typer.Exit(code=1)
    cfg, _, _ = load_config()
    store = _research_store(cfg)
    try:
        items = store.suggestions(status=status)
    finally:
        store.close()
    table = Table(title="Research suggestions")
    table.add_column("ID")
    table.add_column("Kind")
    table.add_column("Title")
    table.add_column("Stack")
    table.add_column("Category")
    table.add_column("Validated")
    table.add_column("Status")
    for s in items:
        table.add_row(
            _safe_text(s.id), _safe_text(s.kind), _safe_text(s.title),
            _safe_text(s.stack) if s.stack else "-", _safe_text(s.category) if s.category else "-",
            "-" if s.validated is None else ("yes" if s.validated else "no"), _safe_text(s.status),
        )
    console.print(table)


@research_app.command("review")
def research_review() -> None:
    """Review `new` suggestions one at a time, newest first: approve, reject, or skip. If anything was
    approved this session, offers to adopt it right away (`sastrike kb adopt`'s own flow -- rules are
    tested for free before going active)."""
    from sastrike.research.review import decide

    cfg, _, _ = load_config()
    store = _research_store(cfg)
    pending_adopt_count = 0
    try:
        pending = list(reversed(store.suggestions("new")))
        approved = rejected = skipped = 0
        for s in pending:
            console.print(f"[bold]{_safe_text(s.kind)}[/bold]: {_safe_text(s.title)}")
            console.print(f"Reason: {_safe_text(s.reason)}")
            if s.sources:
                console.print("Sources: " + ", ".join(_safe_text(u) for u in s.sources))
            console.print(_safe_text(s.content, multiline=True))
            answer = typer.prompt("approve / reject / skip / quit", default="skip")
            if answer == "quit":
                break
            decision = answer if answer in ("approve", "reject") else "skip"
            decide(store, s.id, decision)
            if decision == "approve":
                approved += 1
            elif decision == "reject":
                rejected += 1
            else:
                skipped += 1
        console.print(f"Approved {approved}, rejected {rejected}, skipped {skipped}.")

        if approved:
            # The confirm below counts EVERY approved-but-unadopted suggestion (this session's plus any
            # left over from before), not just this session's own tally -- `adopt_approved` will adopt
            # all of them, so the prompt should say so accurately rather than repeat a number that might
            # already be stale by the time the user answers it.
            from sastrike.kb.changes import ChangeStore

            change_store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
            try:
                pending_adopt_count = sum(
                    1 for s in store.suggestions("approved") if change_store.by_source(s.id) is None
                )
            finally:
                change_store.close()
    finally:
        store.close()

    if pending_adopt_count and typer.confirm(
        f"Adopt all {pending_adopt_count} approved suggestion(s) not yet adopted? Rules are tested for "
        "free first.",
        default=True,
    ):
        from sastrike.engine.opengrep.install import installed_binary
        from sastrike.kb.adopt import adopt_approved

        notices: list[str] = []
        _print_adoption_results(adopt_approved(cfg, binary=installed_binary(), notices=notices), notices)


@research_app.command("run", hidden=True)
def research_run(
    topic: str | None = typer.Argument(None, help="A stored topic name, or free text for a one-off search"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Don't ask before the paid model call"),
) -> None:
    """Research new advisories for your topics (or one TOPIC) and write a digest + suggestions."""
    from sastrike.research import run as research_run_module
    from sastrike.research.schemas import Topic

    cfg, models_cfg, settings = load_config()
    store = _research_store(cfg)
    try:
        stored = store.topics()
    finally:
        store.close()

    if topic is None:
        topics = stored
        if not topics:
            console.print(
                "No research topics yet. Add some with [bold]sastrike research topics-add[/bold] or "
                "[bold]sastrike research topics-suggest --add[/bold], or pass a topic: sastrike research \"<topic>\"."
            )
            raise typer.Exit(code=1)
    else:
        topics = [t for t in stored if t.name == topic] or [Topic(name=topic, kind="custom")]

    def confirm(est: float, n: int) -> bool:
        if yes:
            return True
        remaining = cfg.budget.research_center_usd_per_day - research_run_module.spent_today(
            cfg.kb_path() / "research", datetime.now(UTC).date()
        )
        return typer.confirm(
            f"Research {n} advisories for about ${est:.2f} (you have ${remaining:.2f} left today). Continue?"
        )

    try:
        result = asyncio.run(research_run_module.run_research(cfg, models_cfg, settings, topics, confirm=confirm))
    except research_run_module.ResearchError as exc:
        console.print(f"[red]error:[/red] {_safe_text(str(exc))}")
        raise typer.Exit(code=1) from exc

    if result.skipped_reason:
        console.print(f"[yellow]Skipped:[/yellow] {_safe_text(result.skipped_reason)}")
    if result.digest_path is not None:
        console.print(f"Digest: {rich_escape(str(result.digest_path))}", soft_wrap=True)
    console.print(f"Suggestions: {len(result.suggestions)} new.")
    for failure in result.failures:
        console.print(f"[yellow]Could not reach:[/yellow] {_safe_text(failure)}")
    console.print(f"Spent: ${result.spent_usd:.4f}")


# --------------------------------------------------------------------------------------- live


@live_app.command("add")
def live_add(
    name: str,
    url: str = typer.Option(...),
    kind: str = typer.Option(...),
    code: str | None = typer.Option(None),
    login_url: str | None = typer.Option(None),
    username_field: str = typer.Option("email"),
    password_field: str = typer.Option("password"),
    success_redirect: str | None = typer.Option(None),
    success_cookie: str | None = typer.Option(None),
) -> None:
    """Register a live target (a running app instance) for practice/testing."""
    from sastrike.live.targets import LiveTarget, LoginRecipe, add_target

    cfg, _, _ = load_config()
    login = None
    if login_url:
        login = LoginRecipe(login_url=login_url, username_field=username_field,
                            password_field=password_field, success_redirect=success_redirect,
                            success_cookie=success_cookie)
    add_target(cfg, LiveTarget(name=name, url=url, kind=kind, code_path=code, login=login))
    console.print(f"Added live target [bold]{name}[/bold] ({kind}) {url}")


@accounts_app.command("add")
def accounts_add(target: str, label: str, username: str = typer.Option(...)) -> None:
    """Store a test account's password in the Keychain for a live target."""
    from sastrike.live import secrets
    from sastrike.live.targets import get_target, load_targets, save_targets

    cfg, _, _ = load_config()
    t = get_target(cfg, target)  # raises if missing
    password = typer.prompt(f"Password for {username}", hide_input=True)
    secrets.set_password(target, label, password)
    if label not in t.account_labels:
        t.account_labels.append(label)
        t.accounts[label] = username
        targets = load_targets(cfg)
        targets[target] = t
        save_targets(cfg, targets)
    elif t.accounts.get(label) != username:
        t.accounts[label] = username
        targets = load_targets(cfg)
        targets[target] = t
        save_targets(cfg, targets)
    console.print(f"Stored account [bold]{label}[/bold] for {target} in the Keychain.")


@lab_app.command("up")
def lab_up_cmd(name: str) -> None:
    """Start a practice app in Docker (binds to 127.0.0.1 only)."""
    from sastrike.config import DEFAULT_CONFIG_DIR
    from sastrike.live.labs import lab_up, load_labs

    cfg, _, _ = load_config()
    recipe = load_labs(DEFAULT_CONFIG_DIR / "labs.yaml")[name]
    t = lab_up(cfg, recipe)
    console.print(f"Started [bold]{name}[/bold] at {t.url} (accounts: {', '.join(t.account_labels) or '-'})")


@lab_app.command("down")
def lab_down_cmd(name: str) -> None:
    """Stop a practice app started with `sastrike live lab up`."""
    from sastrike.config import DEFAULT_CONFIG_DIR
    from sastrike.live.labs import lab_down, load_labs

    cfg, _, _ = load_config()
    lab_down(cfg, load_labs(DEFAULT_CONFIG_DIR / "labs.yaml")[name])
    console.print(f"Stopped {name}")


@live_app.command("list")
def live_list() -> None:
    """List registered live targets. Never prints secrets."""
    from sastrike.live.targets import load_targets

    cfg, _, _ = load_config()
    table = Table("name", "url", "kind", "code", "accounts")
    for t in load_targets(cfg).values():
        table.add_row(t.name, t.url, t.kind, "yes" if t.code_path else "no",
                      ", ".join(t.account_labels) or "-")
    console.print(table)


def _find_latest_run_dir(cfg: "SastrikeConfig", code_path: str) -> "Path | None":
    """Scan runs_path() for the most recent run whose target_root matches code_path."""
    from sastrike.orchestrator.run import RunManifest

    runs_path = cfg.runs_path()
    if not runs_path.exists():
        return None
    best_time = None
    best_dir: "Path | None" = None
    for d in runs_path.iterdir():
        if not d.is_dir():
            continue
        mp = d / "manifest.json"
        if not mp.exists():
            continue
        try:
            m = RunManifest.model_validate_json(mp.read_text(encoding="utf-8"))
            if Path(m.target_root).resolve() == Path(code_path).resolve():
                if best_time is None or m.created_at > best_time:
                    best_time = m.created_at
                    best_dir = d
        except Exception:
            continue
    return best_dir


async def _run_live_verify_impl(
    target: "Any",
    findings: "list[Any]",
    run: "Any",
    *,
    pause: "Any",
) -> dict:
    """Build infra, run verify_run, return {fingerprint: LiveVerdict}. Extracted for testability.

    One gate for live: `run` is the SCAN run's own already-loaded `Run` (see
    `live_verify()` below) — live verify reuses its bus and its governor (both wired through
    `run.router`), instead of a pseudo run id `"live-verify"` and a fresh $0-spent governor. Its
    events land in the real run's events.jsonl with the real run_id (kind/agent tell them apart from
    the scan's own events), and its spend counts against the SAME budget the scan already spent
    against."""
    from sastrike.live.audit import LiveAudit
    from sastrike.live.client import SafeLiveClient
    from sastrike.live.verify import LiveVerifyAgent
    from sastrike.live.verify_run import verify_run
    from sastrike.redaction import Redactor

    redactor = Redactor(run.cfg.redaction)
    client = SafeLiveClient(target, run.cfg.live, transport=None)
    audit = LiveAudit(run.run_dir, redactor)
    agent = LiveVerifyAgent("live-verify", "Live Verify", bus=run.bus, router=run.router)
    agent.spawn()

    verdicts = await verify_run(agent, findings, target, client, audit, pause=pause)
    agent.done()
    return verdicts


@live_app.command("verify")
def live_verify(
    target_name: str = typer.Argument(..., help="Live target name (see `sastrike live list`)"),
    run: str | None = typer.Option(None, "--run", help="Run ID or absolute path to run dir; defaults to latest run for the target's code path"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the cost confirmation prompt"),
) -> None:
    """Verify findings from a scan run against the live target (cost estimate shown before running)."""
    from sastrike.contracts.finding import Finding
    from sastrike.governor.calibration import load_calibration
    from sastrike.governor.estimator import estimate_live_verify
    from sastrike.live.targets import get_target
    from sastrike.live.verify_run import stamp_all
    from sastrike.orchestrator.run import Run, RunManifest

    cfg, models_cfg, settings = load_config()

    try:
        t = get_target(cfg, target_name)
    except KeyError:
        console.print(f"[red]error:[/red] No live target {target_name!r}. Run `sastrike live list`.")
        raise typer.Exit(code=1)

    # Resolve run dir
    run_dir: "Path | None" = None
    if run:
        p = Path(run)
        run_dir = p if p.is_absolute() else cfg.runs_path() / run
        if not run_dir.exists():
            console.print(f"[red]error:[/red] Run dir not found: {run_dir}")
            raise typer.Exit(code=1)
    elif t.code_path:
        run_dir = _find_latest_run_dir(cfg, t.code_path)

    if run_dir is None:
        console.print("[yellow]No run dir found; nothing to verify.[/yellow]")
        raise typer.Exit(code=0)

    # Load the SCAN run itself and reuse its bus/governor for live verify — no
    # pseudo run id, no fresh governor. `run_dir` may be an arbitrary absolute path (per --run's own
    # help text), so runs_dir is pointed at its parent rather than assuming cfg.runs_path().
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.exists():
        console.print(f"[red]error:[/red] No manifest.json in {run_dir}; run a scan first.")
        raise typer.Exit(code=1)
    loaded_run_id = RunManifest.model_validate_json(manifest_path.read_text(encoding="utf-8")).run_id
    run_cfg = cfg.model_copy(update={"runs_dir": str(run_dir.parent)})
    scan_run = Run.load(loaded_run_id, run_cfg, models_cfg, settings)

    # Load findings (last state per id)
    findings: "list[Finding]" = []
    fp = scan_run.run_dir / "findings.jsonl"
    if fp.exists():
        last_by_id: dict[str, "Finding"] = {}
        for line in fp.read_text(encoding="utf-8").splitlines():
            if line.strip():
                f = Finding.model_validate_json(line)
                last_by_id[f.id] = f
        findings = list(last_by_id.values())

    n = len(findings)
    # Cost estimate through the estimator, not a hard-coded per-finding guess.
    calibration = load_calibration(cfg.runs_path())
    cost_estimate = estimate_live_verify(n, models_cfg, scan_run.manifest.budget_usd, calibration, run_id=scan_run.run_id)
    cost_est = cost_estimate.total_usd
    console.print(f"${cost_est:.2f} estimated cost — {n} finding(s) (live-verify estimator)")

    if not yes:
        if not typer.confirm(f"Run live verify? ({n} findings, ~${cost_est:.2f})"):
            raise typer.Abort()

    all_findings = list(findings)  # kept for stamp_all; findings may be filtered below
    # Docker check: if any findings are CVE-type, verify Docker is available.
    pre_verdicts: dict = {}
    from sastrike.live.nuclei import is_cve_finding as _is_cve
    cve_findings = [f for f in findings if _is_cve(f)]
    if cve_findings:
        import subprocess as _subprocess
        docker_ok = False
        try:
            _subprocess.run(["docker", "info"], capture_output=True, check=True, timeout=10)
            docker_ok = True
        except Exception:
            pass
        if not docker_ok:
            console.print(
                f"[yellow]warning:[/yellow] Docker unavailable — "
                f"{len(cve_findings)} CVE finding(s) will be marked unsure"
            )
            from sastrike.live.audit import LiveAudit as _LiveAudit
            from sastrike.live.verify import _make_verdict as _mv, _write_verdict as _wv
            from sastrike.redaction import Redactor as _Redactor
            _redactor = _Redactor(cfg.redaction)
            _audit = _LiveAudit(scan_run.run_dir, _redactor)
            for _f in cve_findings:
                _v = _mv("unsure", _f, "docker unavailable")
                _wv(_audit, _f, _v)
                pre_verdicts[_f.fingerprint] = _v
            _audit.close()
            findings = [f for f in findings if not _is_cve(f)]

    verdicts: dict = asyncio.run(_run_live_verify_impl(
        t, findings, scan_run,
        pause=lambda msg: typer.confirm(msg),
    ))
    verdicts = {**pre_verdicts, **verdicts}

    # Stamp and append to findings.jsonl — stamp all_findings so Docker-unavailable CVE verdicts
    # are also written (fix: was stamping filtered `findings`, dropping CVE pre_verdicts)
    from sastrike.redaction import Redactor
    _redactor = Redactor(cfg.redaction)
    stamped = stamp_all(all_findings, verdicts, redactor=_redactor)
    fp = scan_run.run_dir / "findings.jsonl"
    with fp.open("a", encoding="utf-8") as fh:
        for f in stamped:
            if f.fingerprint in verdicts:
                fh.write(f.model_dump_json() + "\n")

    # Summary
    counts: dict[str, int] = {"real": 0, "fake": 0, "unsure": 0, "skipped": 0}
    for v in verdicts.values():
        k = str(v.verdict) if str(v.verdict) in counts else "skipped"
        counts[k] += 1

    audit_path = scan_run.run_dir / "live" / "requests.jsonl"
    console.print(
        f"{n} findings: {counts['real']} real, {counts['fake']} fake, "
        f"{counts['unsure']} unsure, {counts['skipped']} skipped"
        f" — audit log: {audit_path}"
    )


@live_app.command("grade")
def live_grade(
    target_name: str = typer.Argument(..., metavar="TARGET"),
    run_id: str | None = typer.Option(None, "--run", help="Run ID; defaults to latest"),
) -> None:
    """Score live verdicts against the target's answer key (GROUND-TRUTH.yaml)."""
    from sastrike.live.grade import GradeResult, grade, load_answer_key
    from sastrike.live.targets import get_target

    cfg, _, _ = load_config()

    try:
        target = get_target(cfg, target_name)
    except KeyError:
        typer.echo(f"error: No live target {target_name!r}. Run `sastrike live list`.", err=True)
        raise typer.Exit(1)

    # Find run dir
    run_dir: Path | None = None
    if run_id:
        p = Path(run_id)
        run_dir = p if p.is_absolute() else cfg.runs_path() / run_id
    elif target.code_path:
        run_dir = _find_latest_run_dir(cfg, target.code_path)
    if run_dir is None or not run_dir.exists():
        typer.echo("No run found. Run 'sastrike live verify' first.", err=True)
        raise typer.Exit(1)

    # Find answer key: target's code_path first, then targets/<name> relative to CWD
    gt_path: Path | None = None
    if target.code_path:
        candidate = Path(target.code_path) / "GROUND-TRUTH.yaml"
        if candidate.exists():
            gt_path = candidate
    if gt_path is None:
        candidate = Path("targets") / target_name / "GROUND-TRUTH.yaml"
        if candidate.exists():
            gt_path = candidate
    if gt_path is None:
        typer.echo(f"No GROUND-TRUTH.yaml found for target '{target_name}'.", err=True)
        raise typer.Exit(1)

    entries = load_answer_key(gt_path)

    # Load findings from run so we can match fingerprints to answer-key entries by location
    findings_dicts: list[dict] = []
    fp_jsonl = run_dir / "findings.jsonl"
    if fp_jsonl.exists():
        seen: dict[str, dict] = {}
        for line in fp_jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    f = json.loads(line)
                    seen[f["fingerprint"]] = f
                except Exception:
                    pass
        findings_dicts = list(seen.values())

    # Read verdict files from <run_dir>/live/*.json (keyed by fingerprint stem)
    live_dir = run_dir / "live"
    verdicts: dict[str, str] = {}
    if live_dir.exists():
        for vf in live_dir.glob("*.json"):
            try:
                data = json.loads(vf.read_text())
                verdict_str = data.get("verdict", "unsure")
                verdicts[vf.stem] = verdict_str
            except Exception:
                typer.echo(f"warning: could not read verdict file {vf.name}", err=True)

    result: GradeResult = grade(entries, findings_dicts, verdicts)

    typer.echo(f"\nGrade for {target_name} (run {run_dir.name})")
    typer.echo(f"Planted bugs: {result.total_real}  — proven: {result.proven}, missed: {result.missed}")
    typer.echo(f"Decoys:       {result.total_decoys}  — false alarms: {result.false_alarms}")
    typer.echo(f"Skipped (no verdict): {result.skipped}")
    typer.echo(f"\nScore: {result.proven}/{result.total_real} bugs found, "
               f"{result.false_alarms}/{result.total_decoys} decoys triggered")


if __name__ == "__main__":
    app()
