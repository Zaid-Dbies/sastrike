"""The web UI's scan manager: the server itself creates, starts, stops and resumes runs. Lifecycle tests
drive it with a fake pipeline; two tests use the real pipeline (no key, so nothing is sent anywhere)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.dashboard.jobs import ScanBusyError, ScanManager, ScanStateError
from sastrike.dashboard.server import RunRegistry
from sastrike.orchestrator import lock
from sastrike.orchestrator.run import Run, RunStatus

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


class FakePipeline:
    """Stands in for `execute()`: records each call and blocks until the test releases it."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.release = asyncio.Event()
        self.started = asyncio.Event()
        self.end_status = RunStatus.COMPLETED
        self.end_phase: str | None = None

    async def __call__(self, run: Run, **kwargs):
        self.calls.append({"run": run, **kwargs})
        if kwargs.get("dry_run"):
            return run.manifest
        self.started.set()
        await self.release.wait()
        run.manifest.status = self.end_status
        run.manifest.phase = self.end_phase
        run.save()
        return run.manifest


def _config(tmp_path: Path):
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    settings.openai_api_key = None
    return cfg, models_cfg, settings


def _manager(tmp_path: Path, pipeline=None) -> tuple[ScanManager, RunRegistry]:
    registry = RunRegistry(tmp_path / "runs")
    kwargs = {"execute": pipeline} if pipeline is not None else {}
    return ScanManager(registry, load_config=lambda: _config(tmp_path), **kwargs), registry


async def _new(manager: ScanManager, **overrides) -> str:
    args = {"budget_usd": 3.0, "mode": "full", "no_audit": False, **overrides}
    return await manager.create_scan(FIXTURE_ROOT, **args)


async def test_create_scan_runs_a_dry_run_and_returns_run_id(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, _ = _manager(tmp_path, pipeline)
    run_id = await _new(manager, no_audit=True)
    assert len(pipeline.calls) == 1 and pipeline.calls[0]["dry_run"] is True
    manifest = json.loads((tmp_path / "runs" / run_id / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["budget_usd"] == 3.0 and manifest["no_audit"] is True and manifest["mode"] == "full"
    assert manager.active_run_id is None
    assert lock.holder(tmp_path / "runs" / run_id) is None


async def test_create_scan_without_budget_uses_the_configured_default(tmp_path: Path) -> None:
    manager, _ = _manager(tmp_path, FakePipeline())
    run_id = await _new(manager, budget_usd=None)
    manifest = json.loads((tmp_path / "runs" / run_id / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["budget_usd"] == _config(tmp_path)[0].budget.default_usd


async def test_start_passes_a_consent_callback_that_says_yes(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, registry = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    await manager.start(run_id, proceed_over_estimate=True)
    await asyncio.wait_for(pipeline.started.wait(), 5)
    call = pipeline.calls[-1]
    assert call["dry_run"] is False and call["yes"] is False and call["proceed_over_estimate"] is True
    assert call["interactive_consent"]("any banner") is True
    assert manager.active_run_id == run_id
    assert registry.get_live(run_id) is call["run"]
    assert lock.holder(tmp_path / "runs" / run_id) is not None
    await manager.shutdown()


async def test_second_start_while_active_raises_busy(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, _ = _manager(tmp_path, pipeline)
    first, second = await _new(manager), await _new(manager)
    await manager.start(first)
    with pytest.raises(ScanBusyError) as exc:
        await manager.start(second)
    assert exc.value.run_id == first
    with pytest.raises(ScanBusyError):
        await manager.resume(second)
    await manager.shutdown()


async def test_finished_scan_frees_the_slot_lock_and_registry(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, registry = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    await manager.start(run_id)
    pipeline.release.set()
    await manager.wait_idle()
    assert manager.active_run_id is None
    assert registry.get_live(run_id) is None
    assert lock.holder(tmp_path / "runs" / run_id) is None


async def test_stop_cancels_and_frees_the_slot_and_lock(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, registry = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    await manager.start(run_id)
    await asyncio.wait_for(pipeline.started.wait(), 5)
    await manager.stop(run_id)
    assert manager.active_run_id is None
    assert lock.holder(tmp_path / "runs" / run_id) is None
    assert registry.get_live(run_id) is None
    with pytest.raises(ScanStateError):
        await manager.stop(run_id)


async def test_resume_with_budget_raises_governor_and_manifest(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, _ = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    await manager.resume(run_id, budget_usd=42.0)
    await asyncio.wait_for(pipeline.started.wait(), 5)
    call = pipeline.calls[-1]
    assert call["run"].manifest.budget_usd == 42.0 and call["run"].governor.budget_usd == 42.0
    assert call.get("interactive_consent") is None and call["yes"] is False
    assert any(e.kind.value == "run.resumed" for e in call["run"].bus.history())
    on_disk = json.loads((tmp_path / "runs" / run_id / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk["budget_usd"] == 42.0
    await manager.shutdown()


async def test_paused_at_approval_stays_registered_others_unregister(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    pipeline.end_status, pipeline.end_phase = RunStatus.PAUSED, "approval"
    manager, registry = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    await manager.start(run_id)
    pipeline.release.set()
    await manager.wait_idle()
    assert manager.active_run_id is None  # the slot is free: the user may take as long as they like
    assert registry.get_live(run_id) is not None  # but the run stays live so approvals reach it
    assert lock.holder(tmp_path / "runs" / run_id) is not None  # and no other process may resume it


async def test_after_decision_resumes_a_run_paused_at_approval(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    pipeline.end_status, pipeline.end_phase = RunStatus.PAUSED, "approval"
    manager, registry = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    await manager.start(run_id)
    pipeline.release.set()
    await manager.wait_idle()
    calls_before = len(pipeline.calls)
    pipeline.end_status, pipeline.end_phase = RunStatus.COMPLETED, None
    await manager.after_decision(run_id)
    await manager.wait_idle()
    assert len(pipeline.calls) == calls_before + 1 and pipeline.calls[-1]["dry_run"] is False
    assert registry.get_live(run_id) is None and lock.holder(tmp_path / "runs" / run_id) is None
    on_disk = json.loads((tmp_path / "runs" / run_id / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk["status"] == "completed"


async def test_ensure_live_reloads_a_paused_run_after_restart(tmp_path: Path) -> None:
    pipeline = FakePipeline()
    manager, _ = _manager(tmp_path, pipeline)
    run_id = await _new(manager)
    run = Run.load(run_id, *_config(tmp_path))
    run.manifest.status, run.manifest.phase = RunStatus.PAUSED, "approval"
    run.save()

    fresh_manager, fresh_registry = _manager(tmp_path, FakePipeline())  # "the server was restarted"
    assert fresh_registry.get_live(run_id) is None
    live = fresh_manager.ensure_live(run_id)
    assert live.run_id == run_id and fresh_registry.get_live(run_id) is live
    assert fresh_manager.ensure_live(run_id) is live  # second tab, second click: same object
    assert lock.holder(tmp_path / "runs" / run_id) is not None


async def test_ensure_live_refuses_when_another_pid_holds_the_lock(tmp_path: Path) -> None:
    import os

    manager, registry = _manager(tmp_path, FakePipeline())
    run_id = await _new(manager)
    run_dir = tmp_path / "runs" / run_id
    (run_dir / "run.lock").write_text(json.dumps({"pid": os.getppid(), "started_at": "x"}), encoding="utf-8")
    with pytest.raises(ScanStateError, match="another process"):
        manager.ensure_live(run_id)
    with pytest.raises(ScanStateError, match="another process"):
        await manager.start(run_id)
    assert registry.get_live(run_id) is None and manager.active_run_id is None


async def test_unknown_run_is_a_state_error_not_a_crash(tmp_path: Path) -> None:
    manager, _ = _manager(tmp_path, FakePipeline())
    for call in (manager.start, manager.resume, manager.stop, manager.after_decision):
        with pytest.raises(ScanStateError):
            await call("20260101-000000-abcdef")
    with pytest.raises(ScanStateError):
        manager.consent_text("20260101-000000-abcdef")


async def test_a_crashing_pipeline_still_frees_the_slot_and_lock(tmp_path: Path) -> None:
    async def boom(run, **kwargs):
        if kwargs.get("dry_run"):
            return run.manifest
        raise RuntimeError("engine fell over")

    manager, registry = _manager(tmp_path, boom)
    run_id = await _new(manager)
    await manager.start(run_id)
    await manager.wait_idle()
    assert manager.active_run_id is None and registry.get_live(run_id) is None
    assert lock.holder(tmp_path / "runs" / run_id) is None


async def test_real_dry_run_gives_estimate_and_consent_text(tmp_path: Path) -> None:
    manager, _ = _manager(tmp_path)  # the real pipeline
    run_id = await _new(manager)
    run_dir = tmp_path / "runs" / run_id
    assert (run_dir / "aset.json").exists() and (run_dir / "estimate.json").exists()
    text = manager.consent_text(run_id)
    assert "openai" in text.lower() and len(text) > 50
    assert not (tmp_path / "consent.json").exists()  # a dry run asks nothing and records nothing


async def test_real_start_records_consent_once_and_completes_without_a_key(tmp_path: Path) -> None:
    manager, registry = _manager(tmp_path)  # the real pipeline; no API key, so no model call is possible
    run_id = await _new(manager)
    await manager.start(run_id)
    await asyncio.wait_for(manager.wait_idle(), 120)
    on_disk = json.loads((tmp_path / "runs" / run_id / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk["status"] == "completed"
    records = json.loads((tmp_path / "consent.json").read_text(encoding="utf-8"))
    assert len(records) == 1
    assert registry.get_live(run_id) is None and lock.holder(tmp_path / "runs" / run_id) is None

    again = await _new(manager)  # same code, consent already on file: a resume needs no new click
    await manager.resume(again)
    await asyncio.wait_for(manager.wait_idle(), 120)
    assert json.loads((tmp_path / "runs" / again / "manifest.json").read_text(encoding="utf-8"))["status"] == "completed"
    assert len(json.loads((tmp_path / "consent.json").read_text(encoding="utf-8"))) == 1
