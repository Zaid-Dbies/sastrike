from __future__ import annotations

from sastrike.config import (
    AnalysisSetConfig,
    BudgetConfig,
    SastrikeConfig,
    DashboardConfig,
    NotificationsConfig,
    RedactionConfig,
    TargetOverride,
)
from sastrike.contracts.index import ScanMode
from sastrike.orchestrator.modes import resolve_budget, resolve_scan_mode, scan_mode_fell_back
from sastrike.target.baseline import Baseline


def _baseline() -> Baseline:
    return Baseline(target_root="/x", target_name="x", run_id="r1", digests={"a.py": "h"}, mode=ScanMode.FULL)


# --------------------------------------------------------------- resolve_scan_mode
def test_explicit_full_wins_even_with_a_baseline():
    assert resolve_scan_mode("full", "incremental", _baseline()) == ScanMode.FULL


def test_explicit_incremental_with_baseline():
    assert resolve_scan_mode("incremental", "auto", _baseline()) == ScanMode.INCREMENTAL


def test_explicit_incremental_without_baseline_falls_back_to_full():
    assert resolve_scan_mode("incremental", "auto", None) == ScanMode.FULL


def test_configured_full_wins_over_auto_default():
    assert resolve_scan_mode(None, "full", _baseline()) == ScanMode.FULL


def test_configured_incremental_no_baseline_falls_back_to_full():
    assert resolve_scan_mode(None, "incremental", None) == ScanMode.FULL


def test_configured_incremental_with_baseline():
    assert resolve_scan_mode(None, "incremental", _baseline()) == ScanMode.INCREMENTAL


def test_auto_default_no_baseline_is_full():
    assert resolve_scan_mode(None, "auto", None) == ScanMode.FULL


def test_auto_default_with_baseline_is_incremental():
    assert resolve_scan_mode(None, "auto", _baseline()) == ScanMode.INCREMENTAL


def test_scan_mode_fell_back_true_for_explicit_incremental_no_baseline():
    resolved = resolve_scan_mode("incremental", "auto", None)
    assert scan_mode_fell_back("incremental", "auto", None, resolved) is True


def test_scan_mode_fell_back_true_for_configured_incremental_no_baseline():
    resolved = resolve_scan_mode(None, "incremental", None)
    assert scan_mode_fell_back(None, "incremental", None, resolved) is True


def test_scan_mode_fell_back_false_when_full_requested():
    resolved = resolve_scan_mode("full", "auto", None)
    assert scan_mode_fell_back("full", "auto", None, resolved) is False


def test_scan_mode_fell_back_false_when_baseline_present():
    b = _baseline()
    resolved = resolve_scan_mode("incremental", "auto", b)
    assert scan_mode_fell_back("incremental", "auto", b, resolved) is False


def test_scan_mode_fell_back_false_for_plain_auto_no_baseline():
    resolved = resolve_scan_mode(None, "auto", None)
    assert scan_mode_fell_back(None, "auto", None, resolved) is False


# --------------------------------------------------------------- resolve_budget
def _cfg(default_usd: float = 10.0, smoke_usd: float = 1.0) -> SastrikeConfig:
    return SastrikeConfig(
        budget=BudgetConfig(default_usd=default_usd, smoke_usd=smoke_usd),
        analysis_set=AnalysisSetConfig(exclude=[], secret_files=[], languages_by_extension={}),
        redaction=RedactionConfig(),
        dashboard=DashboardConfig(),
        notifications=NotificationsConfig(),
    )


def test_resolve_budget_cli_flag_wins_over_everything():
    cfg = _cfg()
    override = TargetOverride(budget_usd=25.0)
    budget, source = resolve_budget(5.0, True, override, cfg)
    assert budget == 5.0
    assert "--budget" in source


def test_resolve_budget_smoke_wins_over_target_and_default():
    cfg = _cfg(smoke_usd=1.5)
    override = TargetOverride(budget_usd=25.0)
    budget, source = resolve_budget(None, True, override, cfg)
    assert budget == 1.5
    assert "smoke" in source


def test_resolve_budget_target_override_wins_over_default():
    cfg = _cfg(default_usd=10.0)
    override = TargetOverride(budget_usd=25.0)
    budget, source = resolve_budget(None, False, override, cfg)
    assert budget == 25.0
    assert "targets.yaml" in source


def test_resolve_budget_falls_back_to_sastrike_yaml_default():
    cfg = _cfg(default_usd=10.0)
    override = TargetOverride()
    budget, source = resolve_budget(None, False, override, cfg)
    assert budget == 10.0
    assert "sastrike.yaml" in source
