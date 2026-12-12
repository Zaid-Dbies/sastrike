# tests/agents/test_sast_runner_swarm.py
"""Parallel slice loop tests — all stubs, zero model calls."""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sastrike.contracts.finding import Engine, Finding
from sastrike.governor.budget import BudgetPaused


def _make_run(max_parallel: int = 3) -> MagicMock:
    cfg = MagicMock()
    cfg.swarm_max_parallel = max_parallel
    cfg.kb.hints_max_tokens = 0
    cfg.shared_file_threshold = 3

    checkpoint = MagicMock()
    checkpoint.is_done.return_value = False

    run = MagicMock()
    run.cfg = cfg
    run.checkpoint = checkpoint
    run.run_dir = MagicMock()
    run.run_dir.__truediv__ = lambda self, x: MagicMock()
    run.run_id = "run1"
    return run


def _make_db(n_slices: int = 6) -> MagicMock:
    slices = []
    for i in range(n_slices):
        sl = MagicMock()
        sl.id = f"slice-{i}"
        sl.est_tokens = 1000
        sl.name = f"s{i}"
        slices.append(sl)
    db = MagicMock()
    db.slices.return_value = slices
    return db


@pytest.mark.asyncio
async def test_slices_run_in_parallel():
    """With max_parallel=3 and 6 slices, the semaphore caps to 3 concurrent at a time."""
    run = _make_run(max_parallel=3)
    db = _make_db(n_slices=6)

    concurrency_log: list[int] = []
    current = [0]

    async def fake_run_slice(*args, **kwargs):
        current[0] += 1
        concurrency_log.append(current[0])
        await asyncio.sleep(0)  # yield to let others start
        current[0] -= 1

    with (
        patch("sastrike.agents.sast_runner.SastAgent") as MockAgent,
        patch("sastrike.agents.sast_runner.build_tools", return_value=[]),
        patch("sastrike.agents.sast_runner.shared_files", return_value=set()),
        patch("sastrike.agents.sast_runner.build_global_security_context", return_value=MagicMock(tokens=0, files=0)),
        patch("sastrike.agents.sast_runner.build_slice_context", return_value=MagicMock(est_tokens=100, files=[], lessons=None)),
        patch("sastrike.agents.sast_runner.build_shared_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.build_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.load_lessons", return_value=([], [])),
        patch("sastrike.agents.sast_runner.lessons_for", return_value=[]),
        patch("sastrike.agents.sast_runner._reserve_for_slice"),
        patch("sastrike.agents.sast_runner._write_coverage"),
        patch("sastrike.agents.sast_runner._all_ai_sast_findings", return_value=[]),
    ):
        agent_instance = MockAgent.return_value
        agent_instance.run_slice = AsyncMock(side_effect=fake_run_slice)
        agent_instance.tool_calls_count = 0

        from sastrike.agents.sast_runner import run_sast
        aset = MagicMock()
        aset.paths = set()
        await run_sast(run, db, aset)

    # At most 3 concurrent at any point
    assert max(concurrency_log) <= 3
    assert max(concurrency_log) >= 2, "Expected at least 2 concurrent slices with max_parallel=3"
    # All 6 slices ran
    assert agent_instance.run_slice.call_count == 6


@pytest.mark.asyncio
async def test_serial_with_max_parallel_one():
    """max_parallel=1 → slices run one at a time (serial)."""
    run = _make_run(max_parallel=1)
    db = _make_db(n_slices=3)

    order: list[int] = []
    current = [0]

    async def fake_run_slice(*args, **kwargs):
        current[0] += 1
        assert current[0] == 1, f"concurrency={current[0]} > 1 with max_parallel=1"
        order.append(current[0])
        await asyncio.sleep(0)
        current[0] -= 1

    with (
        patch("sastrike.agents.sast_runner.SastAgent") as MockAgent,
        patch("sastrike.agents.sast_runner.build_tools", return_value=[]),
        patch("sastrike.agents.sast_runner.shared_files", return_value=set()),
        patch("sastrike.agents.sast_runner.build_global_security_context", return_value=MagicMock(tokens=0, files=0)),
        patch("sastrike.agents.sast_runner.build_slice_context", return_value=MagicMock(est_tokens=100, files=[], lessons=None)),
        patch("sastrike.agents.sast_runner.build_shared_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.build_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.load_lessons", return_value=([], [])),
        patch("sastrike.agents.sast_runner.lessons_for", return_value=[]),
        patch("sastrike.agents.sast_runner._reserve_for_slice"),
        patch("sastrike.agents.sast_runner._write_coverage"),
        patch("sastrike.agents.sast_runner._all_ai_sast_findings", return_value=[]),
    ):
        agent_instance = MockAgent.return_value
        agent_instance.run_slice = AsyncMock(side_effect=fake_run_slice)
        agent_instance.tool_calls_count = 0

        from sastrike.agents.sast_runner import run_sast
        aset = MagicMock()
        aset.paths = set()
        await run_sast(run, db, aset)

    assert agent_instance.run_slice.call_count == 3


@pytest.mark.asyncio
async def test_budget_paused_partial_result():
    """BudgetPaused from one slice does not crash; run_sast re-raises after gather completes."""

    run = _make_run(max_parallel=5)
    db = _make_db(n_slices=3)

    call_count = [0]

    async def fake_run_slice(*args, **kwargs):
        call_count[0] += 1
        if call_count[0] == 2:
            raise BudgetPaused(
                spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0,
                requested_usd=0.5, agent="sast", phase="ai-sast",
            )
        await asyncio.sleep(0)

    with (
        patch("sastrike.agents.sast_runner.SastAgent") as MockAgent,
        patch("sastrike.agents.sast_runner.build_tools", return_value=[]),
        patch("sastrike.agents.sast_runner.shared_files", return_value=set()),
        patch("sastrike.agents.sast_runner.build_global_security_context", return_value=MagicMock(tokens=0, files=0)),
        patch("sastrike.agents.sast_runner.build_slice_context", return_value=MagicMock(est_tokens=100, files=[], lessons=None)),
        patch("sastrike.agents.sast_runner.build_shared_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.build_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.load_lessons", return_value=([], [])),
        patch("sastrike.agents.sast_runner.lessons_for", return_value=[]),
        patch("sastrike.agents.sast_runner._reserve_for_slice"),
        patch("sastrike.agents.sast_runner._write_coverage"),
        patch("sastrike.agents.sast_runner._all_ai_sast_findings", return_value=[]),
    ):
        agent_instance = MockAgent.return_value
        agent_instance.run_slice = AsyncMock(side_effect=fake_run_slice)
        agent_instance.tool_calls_count = 0

        from sastrike.agents.sast_runner import run_sast
        aset = MagicMock()
        aset.paths = set()

        with pytest.raises(BudgetPaused):
            await run_sast(run, db, aset)

    # Slice 2 raised BudgetPaused and set the cancel event; remaining slices were skipped
    assert call_count[0] <= 2


@pytest.mark.asyncio
async def test_already_done_slices_skipped():
    """Slices whose checkpoint is already done are not passed to run_slice."""
    run = _make_run(max_parallel=5)
    db = _make_db(n_slices=3)

    # Mark slice-0 and slice-2 as already done
    run.checkpoint.is_done.side_effect = lambda unit: unit in {"ai-sast:slice-0", "ai-sast:slice-2"}

    with (
        patch("sastrike.agents.sast_runner.SastAgent") as MockAgent,
        patch("sastrike.agents.sast_runner.build_tools", return_value=[]),
        patch("sastrike.agents.sast_runner.shared_files", return_value=set()),
        patch("sastrike.agents.sast_runner.build_global_security_context", return_value=MagicMock(tokens=0, files=0)),
        patch("sastrike.agents.sast_runner.build_slice_context", return_value=MagicMock(est_tokens=100, files=[], lessons=None)),
        patch("sastrike.agents.sast_runner.build_shared_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.build_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.load_lessons", return_value=([], [])),
        patch("sastrike.agents.sast_runner.lessons_for", return_value=[]),
        patch("sastrike.agents.sast_runner._reserve_for_slice"),
        patch("sastrike.agents.sast_runner._write_coverage"),
        patch("sastrike.agents.sast_runner._all_ai_sast_findings", return_value=[]),
    ):
        agent_instance = MockAgent.return_value
        agent_instance.run_slice = AsyncMock()
        agent_instance.tool_calls_count = 0

        from sastrike.agents.sast_runner import run_sast
        aset = MagicMock()
        aset.paths = set()
        await run_sast(run, db, aset)

    # Only slice-1 was not done → only 1 run_slice call
    assert agent_instance.run_slice.call_count == 1


@pytest.mark.asyncio
async def test_cross_slice_dedup():
    """Two slices returning findings with the same fingerprint → run_sast returns only one."""
    run = _make_run(max_parallel=5)
    db = _make_db(n_slices=2)

    # Build two Finding stubs with the same fingerprint
    from sastrike.contracts.finding import Confidence, Finding, FindingStatus, Location, Severity

    def _make_finding(id_: str, fp: str) -> Finding:
        return Finding(
            id=id_,
            fingerprint=fp,
            fingerprint_loc=fp + "-loc",
            engine=Engine.AI_SAST,
            rule_id="sqli",
            category="sqli",
            title="SQLi",
            description="desc",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            location=Location(path="app/X.php", start_line=1),
            snippet="snippet",
            run_id="run1",
            status=FindingStatus.VALIDATED,
        )

    f1 = _make_finding("id-a", "fp-same")
    f2 = _make_finding("id-b", "fp-same")  # same fingerprint, different id

    with (
        patch("sastrike.agents.sast_runner.SastAgent") as MockAgent,
        patch("sastrike.agents.sast_runner.build_tools", return_value=[]),
        patch("sastrike.agents.sast_runner.shared_files", return_value=set()),
        patch("sastrike.agents.sast_runner.build_global_security_context", return_value=MagicMock(tokens=0, files=0)),
        patch("sastrike.agents.sast_runner.build_slice_context", return_value=MagicMock(est_tokens=100, files=[], lessons=None)),
        patch("sastrike.agents.sast_runner.build_shared_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.build_sweep_contexts", return_value=[]),
        patch("sastrike.agents.sast_runner.load_lessons", return_value=([], [])),
        patch("sastrike.agents.sast_runner.lessons_for", return_value=[]),
        patch("sastrike.agents.sast_runner._reserve_for_slice"),
        patch("sastrike.agents.sast_runner._write_coverage"),
        patch("sastrike.agents.sast_runner._all_ai_sast_findings", return_value=[f1, f2]),
    ):
        agent_instance = MockAgent.return_value
        agent_instance.run_slice = AsyncMock()
        agent_instance.tool_calls_count = 0

        from sastrike.agents.sast_runner import run_sast
        aset = MagicMock()
        aset.paths = set()
        result = await run_sast(run, db, aset)

    # Same fingerprint → only one finding returned
    assert len(result) == 1
    assert result[0].fingerprint == "fp-same"
