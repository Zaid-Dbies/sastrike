"""One process per run: a lock file stops a run being executed twice (and billed twice), and stopping a
run leaves it paused on disk instead of looking as if it were still running."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.index import ScanMode
from sastrike.orchestrator import lock
from sastrike.orchestrator import loop as loop_mod
from sastrike.orchestrator.bus import EventBus
from sastrike.orchestrator.run import Run
from sastrike.target.loader import load_target

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"
DEAD_PID = 2**22 + 12345  # above the default pid range on macOS and Linux


def test_acquire_then_holder_is_me_and_release_clears(tmp_path: Path) -> None:
    assert lock.holder(tmp_path) is None
    lock.acquire(tmp_path)
    assert lock.holder(tmp_path) == os.getpid()
    data = json.loads((tmp_path / "run.lock").read_text(encoding="utf-8"))
    assert data["pid"] == os.getpid() and data["started_at"]
    lock.release(tmp_path)
    assert lock.holder(tmp_path) is None and not (tmp_path / "run.lock").exists()


def test_acquire_twice_in_the_same_process_is_fine(tmp_path: Path) -> None:
    lock.acquire(tmp_path)
    lock.acquire(tmp_path)
    assert lock.holder(tmp_path) == os.getpid()


def test_second_acquire_from_live_other_pid_raises(tmp_path: Path) -> None:
    other = os.getppid()
    (tmp_path / "run.lock").write_text(json.dumps({"pid": other, "started_at": "x"}), encoding="utf-8")
    with pytest.raises(lock.RunLockedError) as exc:
        lock.acquire(tmp_path)
    assert exc.value.pid == other
    assert lock.holder(tmp_path) == other


def test_release_never_removes_another_process_lock(tmp_path: Path) -> None:
    (tmp_path / "run.lock").write_text(json.dumps({"pid": os.getppid(), "started_at": "x"}), encoding="utf-8")
    lock.release(tmp_path)
    assert (tmp_path / "run.lock").exists()


def test_stale_lock_with_dead_pid_is_replaced(tmp_path: Path) -> None:
    (tmp_path / "run.lock").write_text(json.dumps({"pid": DEAD_PID, "started_at": "x"}), encoding="utf-8")
    assert lock.holder(tmp_path) is None
    lock.acquire(tmp_path)
    assert lock.holder(tmp_path) == os.getpid()


@pytest.mark.parametrize("content", ["", "{not json", '{"pid": "abc"}', "[]", '{"pid": -1}', '{"pid": 0}'])
def test_corrupt_lock_file_is_treated_as_stale(tmp_path: Path, content: str) -> None:
    (tmp_path / "run.lock").write_text(content, encoding="utf-8")
    assert lock.holder(tmp_path) is None
    lock.acquire(tmp_path)
    assert lock.holder(tmp_path) == os.getpid()


def test_held_releases_even_when_the_body_raises(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError), lock.held(tmp_path):
        assert lock.holder(tmp_path) == os.getpid()
        raise RuntimeError("boom")
    assert lock.holder(tmp_path) is None


@pytest.mark.asyncio
async def test_cancelled_execute_leaves_run_paused_with_reason_stopped(tmp_path: Path, monkeypatch) -> None:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    run = Run.create(
        load_target(FIXTURE_ROOT), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL
    )
    reached = asyncio.Event()

    async def hang(*_args, **_kwargs) -> None:
        reached.set()
        await asyncio.sleep(60)

    monkeypatch.setattr(loop_mod, "_step_redaction", hang)
    task = asyncio.create_task(loop_mod.execute(run, yes=True))
    await asyncio.wait_for(reached.wait(), timeout=30)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    manifest = json.loads((run.run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "paused"
    last = EventBus.replay(run.run_dir)[-1]
    assert last.kind.value == "run.paused" and last.payload["reason"] == "stopped"


def test_cli_resume_refuses_a_run_another_process_is_executing(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    import sastrike.cli as cli_mod

    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    run = Run.create(
        load_target(FIXTURE_ROOT), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL
    )
    (run.run_dir / "run.lock").write_text(json.dumps({"pid": os.getppid(), "started_at": "x"}), encoding="utf-8")
    monkeypatch.setattr(cli_mod, "load_config", lambda: (cfg, models_cfg, settings))
    called = []

    async def must_not_run(*args, **kwargs):
        called.append(1)

    monkeypatch.setattr(loop_mod, "execute", must_not_run)
    result = CliRunner().invoke(cli_mod.app, ["resume", run.run_id, "--no-dashboard", "--yes"])
    assert result.exit_code == 1
    assert "already running in another process" in result.output and str(os.getppid()) in result.output
    assert not called
