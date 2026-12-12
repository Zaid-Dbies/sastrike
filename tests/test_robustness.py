"""Robustness failure modes: timeouts, bounded parallelism, slice isolation, regex timeouts."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import ClassVar

import pytest

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext

# A child that records its pid + process group, spawns a grandchild in the same group, then sleeps.
_SLEEPER = r"""
import os, subprocess, sys, time
pidfile = os.environ["SASTRIKE_TEST_PIDFILE"]
kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
with open(pidfile, "w") as fh:
    fh.write(f"{os.getpid()} {os.getpgid(0)} {kid.pid}")
time.sleep(60)
"""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie still answers kill(0); treat "reaped or zombie" via waitpid when it is ours
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
        return done == 0
    except ChildProcessError:
        return _not_zombie(pid)


def _not_zombie(pid: int) -> bool:
    import subprocess

    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, check=False)
    stat = out.stdout.strip()
    return bool(stat) and not stat.startswith("Z")


def _group_gone(pids: list[int], deadline_s: float = 3.0) -> bool:
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        if not any(_alive(p) for p in pids):
            return True
        time.sleep(0.05)
    return False


def _read_pids(pidfile: Path) -> list[int]:
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if pidfile.exists() and len(pidfile.read_text().split()) == 3:
            leader, _pgid, kid = (int(x) for x in pidfile.read_text().split())
            return [leader, kid]
        time.sleep(0.05)
    raise AssertionError("sleeper never wrote its pid file")


def _ctx(tmp_path: Path, entry: AnalysisSetEntry, *, config: dict) -> EngineContext:
    aset = AnalysisSet(
        target_root=str(tmp_path), stacks=[], entries=[entry], included_files=1, included_bytes=10,
        included_tokens=10, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    run_dir = tmp_path / "run"
    return EngineContext(
        run_id="t", target_root=tmp_path, run_dir=run_dir, out_dir=run_dir / "engines" / "x",
        cache_dir=tmp_path / "cache", aset=aset, files=[entry], stacks=[], config=config,
    )


# ------------------------------------------------------------------------------ 1. timeout kills the group
async def test_communicate_or_kill_kills_the_whole_process_group(tmp_path, monkeypatch):
    from sastrike.engine.base import communicate_or_kill, spawn_in_session

    pidfile = tmp_path / "pids"
    monkeypatch.setenv("SASTRIKE_TEST_PIDFILE", str(pidfile))
    proc = await spawn_in_session(sys.executable, "-c", _SLEEPER)
    with pytest.raises(TimeoutError):
        # generous enough for the sleeper to write its pid file first
        await communicate_or_kill(proc, timeout=1.5)
    pids = _read_pids(pidfile)
    assert _group_gone(pids), "the timed-out child or its grandchild survived"


async def test_cancelling_the_await_kills_the_whole_process_group(tmp_path, monkeypatch):
    """A new session means Ctrl+C (SIGINT to the foreground group) no longer reaches the tool, so a
    cancelled await must kill the group itself."""
    import asyncio

    from sastrike.engine.base import communicate_or_kill, spawn_in_session

    pidfile = tmp_path / "pids"
    monkeypatch.setenv("SASTRIKE_TEST_PIDFILE", str(pidfile))
    proc = await spawn_in_session(sys.executable, "-c", _SLEEPER)
    task = asyncio.create_task(communicate_or_kill(proc, timeout=60))
    pids = await asyncio.to_thread(_read_pids, pidfile)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _group_gone(pids), "a cancelled tool (or its grandchild) survived"


async def test_bandit_timeout_kills_the_scanner(tmp_path, monkeypatch):
    from sastrike.engine.python import bandit as bandit_mod

    pidfile = tmp_path / "pids"
    monkeypatch.setenv("SASTRIKE_TEST_PIDFILE", str(pidfile))
    monkeypatch.setattr(bandit_mod, "_bandit_cmd", lambda: [sys.executable, "-c", _SLEEPER])
    monkeypatch.setattr(bandit_mod.BanditScanner, "available", lambda self: (True, "bandit-test"))
    (tmp_path / "a.py").write_text("x = 1\n")
    entry = AnalysisSetEntry(path="a.py", size_bytes=6, language=Language.PYTHON, stack=Stack.PYTHON_GENERIC, included=True, est_tokens=2)
    result = await bandit_mod.BanditScanner().run(_ctx(tmp_path, entry, config={"timeout_s": 1.5}))
    assert "timed out" in (result.run.error or "")
    assert _group_gone(_read_pids(pidfile))


async def test_tsapi_chunk_timeout_kills_the_sidecar(tmp_path, monkeypatch):
    from sastrike.engine.js import tsapi as tsapi_mod

    pidfile = tmp_path / "pids"
    monkeypatch.setenv("SASTRIKE_TEST_PIDFILE", str(pidfile))
    sidecar = tmp_path / "sidecar"
    sidecar.mkdir()
    (sidecar / "index.mjs").write_text(_SLEEPER)  # run by python via the patched "node"

    async def _fake_sidecar(self, ctx):
        return sidecar

    real_which = tsapi_mod.shutil.which
    monkeypatch.setattr(tsapi_mod.shutil, "which", lambda name: sys.executable if name == "node" else real_which(name))
    monkeypatch.setattr(tsapi_mod.TsApiIndexer, "available", lambda self: (True, "node-test"))
    monkeypatch.setattr(tsapi_mod.TsApiIndexer, "_ensure_sidecar", _fake_sidecar)
    (tmp_path / "a.js").write_text("let x = 1;\n")
    entry = AnalysisSetEntry(path="a.js", size_bytes=11, language=Language.JAVASCRIPT, stack=Stack.JS_GENERIC, included=True, est_tokens=3)
    result = await tsapi_mod.TsApiIndexer().run(_ctx(tmp_path, entry, config={"timeout_s": 1.5}))
    assert "timed out" in (result.run.error or "")
    assert _group_gone(_read_pids(pidfile))


async def test_npm_ci_timeout_kills_npm(tmp_path, monkeypatch):
    from sastrike.engine.js import tsapi as tsapi_mod

    pidfile = tmp_path / "pids"
    monkeypatch.setenv("SASTRIKE_TEST_PIDFILE", str(pidfile))
    fake_npm = tmp_path / "npm"
    fake_npm.write_text(f"#!{sys.executable}\n{_SLEEPER}")
    fake_npm.chmod(0o755)
    real_which = tsapi_mod.shutil.which
    monkeypatch.setattr(tsapi_mod.shutil, "which", lambda name: str(fake_npm) if name == "npm" else real_which(name))
    (tmp_path / "a.js").write_text("let x = 1;\n")
    entry = AnalysisSetEntry(path="a.js", size_bytes=11, language=Language.JAVASCRIPT, stack=Stack.JS_GENERIC, included=True, est_tokens=3)
    ctx = _ctx(tmp_path, entry, config={"npm_ci_timeout_s": 1.5})
    with pytest.raises(TimeoutError):
        await tsapi_mod.TsApiIndexer()._ensure_sidecar(ctx)
    assert _group_gone(_read_pids(pidfile))


# ------------------------------------------------------------------------------ 2. bounded parallelism
def _capture_scan(monkeypatch) -> dict:
    import sastrike.cli as cli_mod

    captured: dict = {}

    async def fake_scan(path, **kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(cli_mod, "_scan", fake_scan)
    return captured


@pytest.mark.parametrize("value", ["0", "-1"])
def test_max_parallel_zero_or_negative_is_a_cli_error(tmp_path, monkeypatch, value):
    from typer.testing import CliRunner

    from sastrike.cli import app

    captured = _capture_scan(monkeypatch)
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--max-parallel", value, "--dry-run"])
    import re

    output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert result.exit_code == 2, output
    assert "max-parallel" in output.lower() and "at least 1" in output
    assert captured == {}  # never started a (hanging) scan


def test_max_parallel_above_five_is_clamped_with_a_warning(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from sastrike.cli import app

    captured = _capture_scan(monkeypatch)
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--max-parallel", "7", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert captured["max_parallel"] == 5
    assert "clamp" in result.output.lower()


# ------------------------------------------------------------------------------ 3. per-slice isolation
class _FakeAgent:
    """Stands in for SastAgent: `fail` maps slice-context name -> exception raised by run_slice."""

    fail: ClassVar[dict] = {}

    def __init__(self, **kwargs):
        self.tool_calls_count = 0

    def spawn(self):
        pass

    def done(self):
        pass

    async def run_slice(self, ctx, **kwargs):
        exc = self.fail.get(ctx.name)
        if exc is not None:
            raise exc


def _fake_sast_run(tmp_path: Path):
    from types import SimpleNamespace

    from sastrike.orchestrator.checkpoint import Checkpoint

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    run = SimpleNamespace(
        run_id="t", run_dir=run_dir, checkpoint=Checkpoint.load_or_create(run_dir / "checkpoint.json", "t"),
        cfg=SimpleNamespace(swarm_max_parallel=2, shared_file_threshold=3, kb=SimpleNamespace(hints_max_tokens=100)),
    )
    run.save_checkpoint = lambda: run.checkpoint.save(run_dir / "checkpoint.json")
    return run


def _patch_sast(monkeypatch, *, slices: list[str], sweeps: list[str], fail: dict):
    from types import SimpleNamespace

    from sastrike.agents import sast_runner

    def _ctx(name):
        return SimpleNamespace(name=name, est_tokens=10, files=[SimpleNamespace(path=f"{name}.py")], lessons=None)

    plan = sast_runner.SastPlan(
        slices=[SimpleNamespace(id=s, est_tokens=10) for s in slices], slice_ctxs=[_ctx(s) for s in slices],
        shared_sweep=[], sweep=[_ctx(s) for s in sweeps], global_ctx=SimpleNamespace(tokens=0, files=0),
    )
    _FakeAgent.fail = fail
    monkeypatch.setattr(sast_runner, "SastAgent", _FakeAgent)
    monkeypatch.setattr(sast_runner, "build_tools", lambda *a, **k: [])
    monkeypatch.setattr(sast_runner, "plan_sast", lambda *a, **k: plan)
    monkeypatch.setattr(sast_runner, "load_lessons", lambda run: ([], []))
    monkeypatch.setattr(sast_runner, "lessons_for", lambda *a, **k: [])
    monkeypatch.setattr(sast_runner, "_reserve_for_slice", lambda *a, **k: None)
    return sast_runner


async def test_one_failing_slice_is_recorded_and_the_run_continues(tmp_path, monkeypatch):
    import json

    sast_runner = _patch_sast(
        monkeypatch, slices=["s1", "s2", "s3"], sweeps=["w0"], fail={"s2": ValueError("model returned junk " + "x" * 500)},
    )
    run = _fake_sast_run(tmp_path)
    await sast_runner.run_sast(run, db=None, aset=None)

    assert run.checkpoint.is_done("ai-sast:s1") and run.checkpoint.is_done("ai-sast:s3")
    assert not run.checkpoint.is_done("ai-sast:s2")  # retried on resume
    assert run.checkpoint.is_done("ai-sast:sweep:0")  # the run went on past the slices
    cov = json.loads((run.run_dir / "agents" / "sast" / "coverage.json").read_text())
    failed = cov["failed_units"]
    assert [f["unit"] for f in failed] == ["ai-sast:s2"]
    assert failed[0]["status"] == "failed"
    assert failed[0]["reason"].startswith("ValueError: model returned junk")
    assert len(failed[0]["reason"]) < 300  # truncated
    assert cov["slices_done"] == 2


async def test_a_failing_sweep_batch_is_isolated_too(tmp_path, monkeypatch):
    import json

    sast_runner = _patch_sast(monkeypatch, slices=["s1"], sweeps=["w0", "w1"], fail={"w0": KeyError("k")})
    run = _fake_sast_run(tmp_path)
    await sast_runner.run_sast(run, db=None, aset=None)
    cov = json.loads((run.run_dir / "agents" / "sast" / "coverage.json").read_text())
    assert [f["unit"] for f in cov["failed_units"]] == ["ai-sast:sweep:0"]
    assert run.checkpoint.is_done("ai-sast:sweep:1")


async def test_every_slice_failing_raises(tmp_path, monkeypatch):
    sast_runner = _patch_sast(
        monkeypatch, slices=["s1", "s2"], sweeps=["w0"], fail={"s1": ValueError("a"), "s2": RuntimeError("b")},
    )
    run = _fake_sast_run(tmp_path)
    with pytest.raises(RuntimeError, match="every ai-sast"):
        await sast_runner.run_sast(run, db=None, aset=None)


async def test_resume_with_one_bad_slice_left_does_not_fail_the_run(tmp_path, monkeypatch):
    """s1 and s3 finished before a pause; on resume only s2 is sent and fails again. Most of the run is
    done, so the run continues (s2 recorded failed) instead of AllUnitsFailed."""
    import json

    sast_runner = _patch_sast(monkeypatch, slices=["s1", "s2", "s3"], sweeps=["w0"], fail={"s2": ValueError("junk")})
    run = _fake_sast_run(tmp_path)
    run.checkpoint.mark_done("ai-sast:s1")
    run.checkpoint.mark_done("ai-sast:s3")
    await sast_runner.run_sast(run, db=None, aset=None)
    cov = json.loads((run.run_dir / "agents" / "sast" / "coverage.json").read_text())
    assert [f["unit"] for f in cov["failed_units"]] == ["ai-sast:s2"]
    assert cov["slices_done"] == 2
    assert run.checkpoint.is_done("ai-sast:sweep:0")


async def test_resume_where_only_sweeps_remain_and_all_fail_still_continues(tmp_path, monkeypatch):
    sast_runner = _patch_sast(monkeypatch, slices=["s1"], sweeps=["w0"], fail={"w0": ValueError("junk")})
    run = _fake_sast_run(tmp_path)
    run.checkpoint.mark_done("ai-sast:s1")
    await sast_runner.run_sast(run, db=None, aset=None)  # s1 done earlier counts: no AllUnitsFailed


async def test_budget_paused_still_propagates_from_a_slice(tmp_path, monkeypatch):
    from sastrike.governor.budget import BudgetPaused

    paused = BudgetPaused(spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0, requested_usd=1.0, agent="sast", phase="ai-sast")
    sast_runner = _patch_sast(monkeypatch, slices=["s1", "s2"], sweeps=[], fail={"s1": paused})
    run = _fake_sast_run(tmp_path)
    with pytest.raises(BudgetPaused):
        await sast_runner.run_sast(run, db=None, aset=None)


async def test_unhandled_pipeline_error_marks_the_run_failed(tmp_path, monkeypatch):
    import json

    from sastrike.config import load_config
    from sastrike.orchestrator import loop as loop_mod
    from sastrike.orchestrator.run import Run, RunStatus
    from sastrike.target.loader import load_target

    root = tmp_path / "app"
    root.mkdir()
    (root / "main.py").write_text("x = 1\n")
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    run = Run.create(load_target(root), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, smoke=True)

    async def _boom(run, aset):
        raise RuntimeError("every ai-sast unit failed")

    monkeypatch.setattr(loop_mod, "_step_redaction", _boom)
    with pytest.raises(RuntimeError):
        await loop_mod.execute(run, yes=True)
    manifest = json.loads((run.run_dir / "manifest.json").read_text())
    assert manifest["status"] == RunStatus.FAILED.value
    events = [json.loads(line) for line in (run.run_dir / "events.jsonl").read_text().splitlines() if line.strip()]
    failed = [e for e in events if e.get("kind") == "run.failed"]
    assert failed and "RuntimeError" in json.dumps(failed[-1])


# ------------------------------------------------------------------------------ 4. model-supplied regex
def _grep(tmp_path: Path, content: str):
    from sastrike.agents.tools import _make_grep

    root = tmp_path / "redacted"
    root.mkdir()
    (root / "big.txt").write_text(content)
    return _make_grep(root, {"big.txt"})


async def test_catastrophic_regex_returns_a_tool_error_quickly(tmp_path):
    import json

    grep = _grep(tmp_path, "a" * 200_000 + "b")
    started = time.monotonic()
    result = await grep({"pattern": "(a+)+$"})
    assert time.monotonic() - started < 3.0
    assert "error" in json.loads(result)


async def test_real_catastrophic_regex_is_killed_and_the_event_loop_keeps_ticking(tmp_path):
    """`(a|aa)+$` gets past the nested-quantifier pre-check (alternation, not nested quantifiers) and
    backtracks exponentially. `re` holds the GIL for a whole search(), so only a killable child process
    bounds it: the tool must answer within 3 s, and a 20 ms ticker must keep running meanwhile."""
    import asyncio
    import json

    from sastrike.agents.tools import has_nested_quantifier

    assert not has_nested_quantifier("(a|aa)+$")
    grep = _grep(tmp_path, "a" * 60 + "b\n")
    ticks = 0

    async def _ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.02)
            ticks += 1

    ticker = asyncio.create_task(_ticker())
    started = time.monotonic()
    result = await grep({"pattern": "(a|aa)+$"})
    elapsed = time.monotonic() - started
    ticker.cancel()
    print(f"catastrophic grep: elapsed={elapsed:.2f}s ticks={ticks}")
    assert json.loads(result) == {"error": "pattern timed out after 2s"}
    assert elapsed < 3.0
    assert ticks >= 10  # the event loop was never frozen


async def test_grep_child_still_finds_matches(tmp_path):
    grep = _grep(tmp_path, "first\nDB::select($x)\r\nlast\n")
    result = await grep({"pattern": r"DB::select\(", "max_results": 5})
    assert "big.txt:2: DB::select($x)" in result
    assert "\r" not in result


@pytest.mark.parametrize("pattern", ["(a+)+", r"(\w*)*x", "(?:ab+)+", "(a+b){2,}", "(x*y)*"])
def test_nested_quantifier_check_flags_backtracking_shapes(pattern):
    from sastrike.agents.tools import has_nested_quantifier

    assert has_nested_quantifier(pattern)


@pytest.mark.parametrize("pattern", ["DB::select", r"\$_GET\[", "(a|b)+", r"(\+)+", "foo.*bar", "(abc)?x+"])
def test_nested_quantifier_check_passes_ordinary_patterns(pattern):
    from sastrike.agents.tools import has_nested_quantifier

    assert not has_nested_quantifier(pattern)


# ------------------------------------------------------------------ failures are loud


class _RecordingBus:
    def __init__(self) -> None:
        self.events: list[tuple[object, dict]] = []

    def emit(self, kind, **payload):
        self.events.append((kind, payload))


async def test_a_failed_unit_emits_a_warning_log_event(tmp_path, monkeypatch):
    from sastrike.config import RedactionConfig
    from sastrike.contracts.events import EventKind

    sast_runner = _patch_sast(
        monkeypatch, slices=["s1", "s2"], sweeps=[], fail={"s2": ValueError("password = 'Leaky-Secret-99'")},
    )
    run = _fake_sast_run(tmp_path)
    run.bus = _RecordingBus()
    run.cfg.redaction = RedactionConfig()
    await sast_runner.run_sast(run, db=None, aset=None)

    logs = [p for k, p in run.bus.events if k == EventKind.LOG and p.get("unit") == "ai-sast:s2"]
    assert len(logs) == 1
    [ev] = logs
    assert ev["level"] == "warning"
    assert ev["error_class"] == "ValueError"
    assert ev["reason"].startswith("ValueError:")
    assert "Leaky-Secret-99" not in repr(ev)  # redacted_reason, never the message verbatim
    assert "sastrike resume t" in ev["message"]


def test_run_summary_names_failed_ai_sast_units(tmp_path, monkeypatch):
    import io
    import json
    from types import SimpleNamespace

    from rich.console import Console

    from sastrike import cli

    run_dir = tmp_path / "run"
    (run_dir / "agents" / "sast").mkdir(parents=True)
    (run_dir / "agents" / "sast" / "coverage.json").write_text(json.dumps({
        "failed_units": [{"unit": "ai-sast:s2", "status": "failed", "reason": "ValueError: x"},
                         {"unit": "ai-sast:sweep:0", "status": "failed", "reason": "KeyError: k"}],
    }))
    buf = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buf, width=200, color_system=None, highlight=False))
    run = SimpleNamespace(
        run_id="r-123", run_dir=run_dir, cfg=SimpleNamespace(),
        telemetry=SimpleNamespace(totals=lambda: {"total_usd": 0.0}),
    )
    manifest = SimpleNamespace(status=SimpleNamespace(value="completed"), phase="report")
    cli._print_summary(run, manifest)
    assert "2 AI-SAST unit(s) failed" in buf.getvalue()
    assert "sastrike resume r-123" in buf.getvalue()


def test_run_summary_is_quiet_without_failed_units(tmp_path, monkeypatch):
    import io
    import json
    from types import SimpleNamespace

    from rich.console import Console

    from sastrike import cli

    run_dir = tmp_path / "run"
    (run_dir / "agents" / "sast").mkdir(parents=True)
    (run_dir / "agents" / "sast" / "coverage.json").write_text(json.dumps({"failed_units": []}))
    buf = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buf, width=200, color_system=None, highlight=False))
    run = SimpleNamespace(run_id="r-1", run_dir=run_dir, cfg=SimpleNamespace(),
                          telemetry=SimpleNamespace(totals=lambda: {"total_usd": 0.0}))
    cli._print_summary(run, SimpleNamespace(status=SimpleNamespace(value="completed"), phase="report"))
    assert "AI-SAST unit" not in buf.getvalue()
