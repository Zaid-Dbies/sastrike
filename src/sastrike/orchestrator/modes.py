"""Scan-mode and budget resolution for a run, decided once up front (before `Run.create`) so the
choice is baked into the manifest and printable by the CLI before the pipeline starts."""

from __future__ import annotations

from sastrike.config import SastrikeConfig, TargetOverride
from sastrike.contracts.index import ScanMode
from sastrike.logging import get_logger
from sastrike.target.baseline import Baseline

log = get_logger(__name__)


def resolve_scan_mode(requested: str | None, configured: str, baseline: Baseline | None) -> ScanMode:
    """`requested` is an explicit CLI flag ('full' | 'incremental' | None). `configured` is the
    target's `scan_mode` override ('auto' | 'full' | 'incremental', config/targets.yaml). Precedence:
    explicit CLI flag > target config > 'auto' default. 'incremental' (from either source) with no
    baseline yet falls back to FULL, with a warning — there is nothing to diff against."""
    if requested == "full":
        return ScanMode.FULL
    if requested == "incremental":
        if baseline is None:
            log.warning("scan_mode.incremental_requested_no_baseline")
            return ScanMode.FULL
        return ScanMode.INCREMENTAL

    if configured == "full":
        return ScanMode.FULL
    if configured == "incremental":
        if baseline is None:
            log.warning("scan_mode.incremental_configured_no_baseline")
            return ScanMode.FULL
        return ScanMode.INCREMENTAL

    # "auto" (default): incremental once a baseline exists, full before that.
    return ScanMode.INCREMENTAL if baseline is not None else ScanMode.FULL


def scan_mode_fell_back(requested: str | None, configured: str, baseline: Baseline | None, resolved: ScanMode) -> bool:
    """True when an explicit/configured request for incremental was downgraded to full for lack of a
    baseline — used by the CLI to print a fallback warning."""
    wanted_incremental = requested == "incremental" or (requested is None and configured == "incremental")
    return wanted_incremental and baseline is None and resolved == ScanMode.FULL


def resolve_budget(
    cli_budget: float | None,
    smoke: bool,
    target_override: TargetOverride,
    cfg: SastrikeConfig,
) -> tuple[float, str]:
    """Precedence: `--budget` > `--smoke` > config/targets.yaml `budget_usd` > sastrike.yaml default.
    Returns (budget_usd, human-readable source) so the CLI can print which one was used.
    """
    if cli_budget is not None:
        return cli_budget, "--budget"
    if smoke:
        return cfg.budget.smoke_usd, "--smoke (config/sastrike.yaml budget.smoke_usd)"
    if target_override.budget_usd is not None:
        return target_override.budget_usd, "config/targets.yaml budget_usd"
    return cfg.budget.default_usd, "config/sastrike.yaml budget.default_usd"
