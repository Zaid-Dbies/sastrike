from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts import EventKind
from sastrike.governor.budget import BudgetGovernor, BudgetPaused
from sastrike.orchestrator.bus import EventBus
from sastrike.router.base import Usage


def _bus(tmp_path: Path) -> EventBus:
    return EventBus(run_id="run-1", run_dir=tmp_path / "run")


def test_reserve_then_charge_updates_balances(tmp_path):
    gov = BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=_bus(tmp_path), run_id="run-1")
    rid = gov.reserve(agent="sast", phase="ai-sast", est_usd=2.0)
    assert gov.reserved_usd == pytest.approx(2.0)
    assert gov.spent_usd == pytest.approx(0.0)

    gov.charge(rid, actual_usd=1.5, usage=Usage(input_tokens=100, output_tokens=50), model="gpt-5")
    assert gov.reserved_usd == pytest.approx(0.0)
    assert gov.spent_usd == pytest.approx(1.5)


def test_release_cancels_reservation_without_charging(tmp_path):
    gov = BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=_bus(tmp_path), run_id="run-1")
    rid = gov.reserve(agent="sast", phase="ai-sast", est_usd=3.0)
    gov.release(rid)
    assert gov.reserved_usd == pytest.approx(0.0)
    assert gov.spent_usd == pytest.approx(0.0)


def test_reserve_raises_budget_paused_when_exceeding_budget(tmp_path):
    gov = BudgetGovernor(budget_usd=1.0, warn_at=0.8, bus=_bus(tmp_path), run_id="run-1")
    with pytest.raises(BudgetPaused) as excinfo:
        gov.reserve(agent="sast", phase="ai-sast", est_usd=1.5)
    err = excinfo.value
    assert err.budget_usd == pytest.approx(1.0)
    assert err.requested_usd == pytest.approx(1.5)
    assert err.spent_usd == pytest.approx(0.0)
    assert err.reserved_usd == pytest.approx(0.0)
    assert err.agent == "sast"
    assert err.phase == "ai-sast"
    # nothing was actually reserved
    assert gov.reserved_usd == pytest.approx(0.0)


def test_charge_unknown_reservation_raises(tmp_path):
    gov = BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=_bus(tmp_path), run_id="run-1")
    with pytest.raises(KeyError):
        gov.charge("nonexistent", actual_usd=1.0, usage=Usage(input_tokens=1, output_tokens=1), model="gpt-5")


def test_release_unknown_reservation_is_noop(tmp_path):
    gov = BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=_bus(tmp_path), run_id="run-1")
    gov.release("nonexistent")  # must not raise


def test_budget_warning_emitted_once_when_crossing_threshold(tmp_path):
    bus = _bus(tmp_path)
    gov = BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=bus, run_id="run-1")

    gov.reserve(agent="sast", phase="ai-sast", est_usd=5.0)  # 50%, below warn_at
    warnings = [e for e in bus.history() if e.kind == EventKind.BUDGET_WARNING]
    assert len(warnings) == 0

    gov.reserve(agent="auditor", phase="audit", est_usd=3.5)  # 85% total, crosses warn_at
    warnings = [e for e in bus.history() if e.kind == EventKind.BUDGET_WARNING]
    assert len(warnings) == 1

    gov.reserve(agent="report", phase="report", est_usd=1.0)  # still above warn_at, must NOT re-warn
    warnings = [e for e in bus.history() if e.kind == EventKind.BUDGET_WARNING]
    assert len(warnings) == 1


def test_charge_emits_cost_charged_event(tmp_path):
    bus = _bus(tmp_path)
    gov = BudgetGovernor(budget_usd=10.0, warn_at=0.8, bus=bus, run_id="run-1")
    rid = gov.reserve(agent="sast", phase="ai-sast", est_usd=1.0)
    gov.charge(rid, actual_usd=0.9, usage=Usage(input_tokens=100, output_tokens=50), model="gpt-5")

    charged = [e for e in bus.history() if e.kind == EventKind.COST_CHARGED]
    assert len(charged) == 1
    assert charged[0].agent == "sast"
    assert charged[0].payload["usd"] == pytest.approx(0.9)


def test_raise_budget_allows_resume_and_rewarn(tmp_path):
    bus = _bus(tmp_path)
    gov = BudgetGovernor(budget_usd=1.0, warn_at=0.8, bus=bus, run_id="run-1")
    with pytest.raises(BudgetPaused):
        gov.reserve(agent="sast", phase="ai-sast", est_usd=2.0)

    gov.raise_budget(10.0)
    rid = gov.reserve(agent="sast", phase="ai-sast", est_usd=2.0)
    assert gov.reserved_usd == pytest.approx(2.0)
    gov.charge(rid, actual_usd=2.0, usage=Usage(input_tokens=1, output_tokens=1), model="gpt-5")
