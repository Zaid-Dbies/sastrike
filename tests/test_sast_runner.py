from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fake_secrets import GH_TOKEN

from sastrike.agents.sast_runner import run_sast
from sastrike.agents.schemas import SastResult
from sastrike.config import load_config
from sastrike.contracts.codeindex import FeatureSlice, Route
from sastrike.contracts.finding import Engine
from sastrike.engine.treesitter.adapter import TreeSitterAdapter
from sastrike.governor.budget import BudgetGovernor, BudgetPaused
from sastrike.index import coverage as coverage_mod
from sastrike.index import flows as flows_mod
from sastrike.index import slices as slices_mod
from sastrike.index.builder import build_index
from sastrike.index.db import CodeIndexDB
from sastrike.kb.store import ProjectKB, Verdict, project_kb_path
from sastrike.orchestrator.bus import EventBus
from sastrike.orchestrator.checkpoint import Checkpoint
from sastrike.router.base import CompletionResult, Usage
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import Target
from sastrike.target.stack_detect import detect_stacks

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


@dataclass
class FakeRouter:
    """Records every complete_with_tools() call; returns a canned SastResult per call (`results`,
    consumed in order — the last entry repeats once exhausted) so run_sast's checkpoint/coverage
    bookkeeping is exercised without a network call. `fail_on_call` (1-indexed) raises BudgetPaused
    instead, simulating the router's own per-turn budget check."""

    models_cfg: Any
    results: list[SastResult]
    calls: list[dict[str, Any]] = field(default_factory=list)
    fail_on_call: int | None = None

    def config_for(self, agent: str):
        return self.models_cfg.agents[agent].to_agent_config()

    async def complete_with_tools(
        self, *, agent: str, phase: str, messages, response_model, tools, max_turns, seed: int | None = 0,
        cache_key: str | None = None,
    ) -> CompletionResult[SastResult]:
        self.calls.append({"agent": agent, "phase": phase, "tools": tools, "messages": messages, "cache_key": cache_key})
        if self.fail_on_call is not None and len(self.calls) >= self.fail_on_call:
            raise BudgetPaused(
                spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0, requested_usd=1.0, agent=agent, phase=phase
            )
        idx = min(len(self.calls) - 1, len(self.results) - 1)
        return CompletionResult(
            parsed=self.results[idx], usage=Usage(input_tokens=200, output_tokens=100), model="fake-sast-model",
            tool_calls=[{"name": "read_file"}],
        )


def _empty_result() -> SastResult:
    return SastResult(findings=[], flow_verdicts=[], files_examined=[], injection_attempts_seen=[])


class _FakeCfg:
    """Stand-in for the run's SastrikeConfig — sast_runner reads `shared_file_threshold` (via getattr
    with a fallback) and `kb_path()` / `kb.hints_max_tokens` to load the user's past
    decisions. `kb_root` defaults to a directory under the run that no test creates, so existing tests
    (no KB seeded) see load_lessons() come back empty without ever touching disk."""

    shared_file_threshold: int = 3

    def __init__(self, kb_root: Path) -> None:
        self._kb_root = kb_root
        self.kb = SimpleNamespace(hints_max_tokens=800)

    def kb_path(self) -> Path:
        return self._kb_root


class _FakeRun:
    def __init__(self, run_id: str, run_dir: Path, target_root: Path, router: FakeRouter, models_cfg: Any,
                 budget_usd: float = 50.0, kb_root: Path | None = None) -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.target = Target(root=target_root, name="sample-polyglot")
        self.bus = EventBus(run_id, run_dir)
        self.checkpoint = Checkpoint.load_or_create(run_dir / "checkpoint.json", run_id)
        self.governor = BudgetGovernor(budget_usd, 0.8, self.bus, run_id)
        self.router = router
        self.models_cfg = models_cfg
        self.cfg = _FakeCfg(kb_root if kb_root is not None else run_dir / "kb")

    def save_checkpoint(self) -> None:
        self.checkpoint.save(self.run_dir / "checkpoint.json")


@pytest.fixture(scope="module")
def real_aset():
    cfg, _, _ = load_config()
    stacks = detect_stacks(FIXTURE_ROOT)
    target = Target(root=FIXTURE_ROOT, name="sample-polyglot")
    return build_analysis_set(target, cfg.analysis_set, stacks)


async def _build_db(tmp_path: Path, real_aset) -> Path:
    """Real index + hand-inserted route -> UserController::show (one FeatureSlice), full redacted
    mirror of the analysis set (so both the slice and the sweep batches have files to read)."""
    run_dir = tmp_path / "index-run"
    run_dir.mkdir(parents=True, exist_ok=True)

    class _IndexCfg:
        def runs_path(self) -> Path:
            return tmp_path / "runs"

    class _IndexTarget:
        root = FIXTURE_ROOT
        name = "sample-polyglot"

    class _NoopCheckpoint:
        def is_done(self, unit: str) -> bool:
            return False

        def mark_done(self, unit: str) -> None:
            pass

    class _IndexRun:
        run_id = "index-build"
        bus = EventBus("index-build", run_dir)
        checkpoint = _NoopCheckpoint()
        cfg = _IndexCfg()
        target = _IndexTarget()

    index_run = _IndexRun()
    index_run.run_dir = run_dir
    engines_cfg = {"engines": {"treesitter": {"enabled": True}}, "slices": {"max_tokens": 60_000, "max_depth": 6}}
    await build_index(run=index_run, aset=real_aset, adapters=[TreeSitterAdapter()], engines_cfg=engines_cfg)
    db = CodeIndexDB(run_dir / "index.sqlite")

    controller = next(s for s in db.symbols(kind="class") if s.name == "UserController")
    show = next(s for s in db.symbols(kind="method") if s.parent_id == controller.id and s.name == "show")
    route = Route(
        id="rt-hand-1", stack=controller.stack, methods=["GET"], path="/user/{id}",
        handler_raw="UserController@show", handler_symbol_id=show.id, middleware=["auth"], auth_required=True,
        location=show.location.model_copy(update={"path": "routes/web.php", "start_line": 6}),
    )
    db.upsert_routes([route])
    flows_mod.build_structural_edges(db)
    flows_mod.join_intraprocedural(db)
    slices_mod.build_slices(db, max_tokens=60_000, max_depth=6)
    coverage_mod.compute(db, real_aset)

    assert len(db.slices()) == 1  # sanity: exactly the hand-inserted route's slice
    db.close()  # flush WAL to the main file before any caller copies index.sqlite on disk
    return run_dir


def _mirror_redacted(run_dir: Path, real_aset) -> Path:
    redacted_root = run_dir / "redacted"
    for entry in real_aset.entries:
        if not entry.included:
            continue
        src = FIXTURE_ROOT / entry.path
        if not src.is_file():
            continue
        dst = redacted_root / entry.path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(src.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    return redacted_root


@pytest.fixture(scope="module")
def models_cfg():
    _, models, _ = load_config()
    return models


# ---------------------------------------------------------------- run_sast


@pytest.mark.asyncio
async def test_run_sast_covers_slice_and_sweep_batches(tmp_path: Path, real_aset, models_cfg) -> None:
    index_run_dir = await _build_db(tmp_path / "a", real_aset)
    run_dir = tmp_path / "a" / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    # run_sast reads/writes run_dir/redacted, findings.jsonl, checkpoint.json, agents/sast/* — give it
    # its own run_dir (separate from the one the index was built under).
    import shutil

    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")
    db = CodeIndexDB(run_dir / "index.sqlite")
    _mirror_redacted(run_dir, real_aset)

    router = FakeRouter(models_cfg=models_cfg, results=[_empty_result()])
    run = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router, models_cfg)

    findings = await run_sast(run, db, real_aset)
    assert findings == []  # canned result has no findings; just exercising the plumbing

    # one call for the slice, one per sweep batch
    assert len(router.calls) >= 2
    assert all(c["phase"] == "ai-sast" for c in router.calls)

    slice_units = [u for u in run.checkpoint.completed_units if u.startswith("ai-sast:") and "sweep" not in u]
    sweep_units = [u for u in run.checkpoint.completed_units if u.startswith("ai-sast:sweep:")]
    assert slice_units
    assert sweep_units

    coverage_path = run_dir / "agents" / "sast" / "coverage.json"
    assert coverage_path.is_file()
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    assert coverage["slices_total"] == 1
    assert coverage["slices_done"] == 1
    assert coverage["sweep_batches_done"] == coverage["sweep_batches_total"] > 0
    assert "app/Http/Controllers/UserController.php" in coverage["files_seen_by_ai"]
    assert coverage["tool_calls"] >= len(router.calls)  # each canned call reports one tool call

    db.close()


@pytest.mark.asyncio
async def test_run_sast_resume_skips_done_units_and_keeps_prior_findings(tmp_path: Path, real_aset, models_cfg) -> None:
    index_run_dir = await _build_db(tmp_path / "b", real_aset)
    run_dir = tmp_path / "b" / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    import shutil

    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")
    db = CodeIndexDB(run_dir / "index.sqlite")
    _mirror_redacted(run_dir, real_aset)

    one_finding_result = SastResult.model_validate({
        "findings": [{
            "category": "sqli", "cwe": "CWE-89", "owasp_2021": "A03:2021",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_score": 9.8,
            "severity": "critical", "confidence": "high", "title": "SQLi in show()",
            "description": "raw concatenation into DB::select",
            "path": "app/Http/Controllers/UserController.php", "start_line": 16, "end_line": 16,
            "snippet": '$rows = DB::select("SELECT * FROM users WHERE id = " . $id . " AND api_token = \'" . "' + GH_TOKEN + '" . "\'");',
        }],
        "flow_verdicts": [], "files_examined": [], "injection_attempts_seen": [],
    })

    router1 = FakeRouter(models_cfg=models_cfg, results=[one_finding_result, _empty_result()])
    run1 = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router1, models_cfg)
    first_findings = await run_sast(run1, db, real_aset)
    assert len(first_findings) == 1
    assert first_findings[0].engine == Engine.AI_SAST
    calls_first = len(router1.calls)
    assert calls_first >= 2

    # Fresh run object (loads checkpoint from disk) over the SAME run_dir: every unit is already done.
    router2 = FakeRouter(models_cfg=models_cfg, results=[_empty_result()])
    run2 = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router2, models_cfg)
    second_findings = await run_sast(run2, db, real_aset)

    assert router2.calls == []  # nothing re-run
    assert len(second_findings) == 1  # prior finding loaded back from findings.jsonl
    assert second_findings[0].fingerprint == first_findings[0].fingerprint

    db.close()


@pytest.mark.asyncio
async def test_run_sast_budget_paused_propagates_and_saves_checkpoint(tmp_path: Path, real_aset, models_cfg) -> None:
    index_run_dir = await _build_db(tmp_path / "c", real_aset)
    run_dir = tmp_path / "c" / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    import shutil

    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")
    db = CodeIndexDB(run_dir / "index.sqlite")
    _mirror_redacted(run_dir, real_aset)

    # succeed on the slice (call #1), then the router itself raises BudgetPaused on the first sweep
    # batch (call #2) — proves BudgetPaused from *inside* complete_with_tools propagates out of run_sast.
    router = FakeRouter(models_cfg=models_cfg, results=[_empty_result()], fail_on_call=2)
    run = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router, models_cfg)

    with pytest.raises(BudgetPaused):
        await run_sast(run, db, real_aset)

    assert (run_dir / "checkpoint.json").is_file()
    reloaded = Checkpoint.load(run_dir / "checkpoint.json")
    slice_units = [u for u in reloaded.completed_units if u.startswith("ai-sast:") and "sweep" not in u]
    sweep_units = [u for u in reloaded.completed_units if u.startswith("ai-sast:sweep:")]
    assert slice_units  # the slice call (call #1) completed and was checkpointed before the failure
    assert not sweep_units  # the failing sweep-batch call never got checkpointed

    coverage = json.loads((run_dir / "agents" / "sast" / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["slices_done"] == 1
    assert coverage["sweep_batches_done"] == 0

    db.close()


@pytest.mark.asyncio
async def test_run_sast_sends_identical_global_context_and_cache_key(tmp_path: Path, real_aset, models_cfg) -> None:
    index_run_dir = await _build_db(tmp_path / "d", real_aset)
    run_dir = tmp_path / "d" / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    import shutil

    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")
    db = CodeIndexDB(run_dir / "index.sqlite")
    _mirror_redacted(run_dir, real_aset)

    # The real (hand-inserted) slice already shares routes/web.php (the route's own registration
    # file) — see _build_db. Add 3 more synthetic slices that also claim routes/web.php as one of
    # their files, so it crosses the default shared_file_threshold (>3 slices) and the Global
    # Security Context becomes non-empty (routes/web.php has a real route registered on it, so
    # security_lines() picks up at least that line).
    real_slice = db.slices()[0]
    extra_slices = [
        FeatureSlice(
            id=f"synthetic-{i}", name=f"synthetic slice {i}", stack=real_slice.stack,
            root_ids=[], module_route_ids=[], symbol_ids=[], file_paths=["routes/web.php"],
            taint_node_ids=[], flow_ids=[], est_tokens=0, depth=0, truncated=False,
        )
        for i in range(3)
    ]
    db.upsert_slices(extra_slices)
    assert len(db.slices()) >= 4  # sanity: >3 slices now share routes/web.php

    # Seed a project KB verdict for one of the slice's own files -- run_sast must surface it as
    # a lesson in that unit's module message while leaving the (byte-identical) GSC untouched.
    kb_root = tmp_path / "d" / "kb"
    lesson_path = "app/Http/Controllers/UserController.php"
    pkb = ProjectKB.open(project_kb_path(kb_root, "sample-polyglot", FIXTURE_ROOT))
    pkb.record(Verdict(
        fingerprint="fp-lesson-1", rule_id="r1", category="idor", engine="ai-sast", path=lesson_path,
        start_line=16, stack="php-laravel", decision="real", note="missing ownership check",
        run_id="prior-run", decided_at=datetime.now(UTC),
    ))
    pkb.close()

    router = FakeRouter(models_cfg=models_cfg, results=[_empty_result()])
    run = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router, models_cfg, kb_root=kb_root)

    await run_sast(run, db, real_aset)

    calls = router.calls
    firsts = [c["messages"][1].content for c in calls if len(c["messages"]) == 3]
    assert firsts and len(set(firsts)) == 1
    assert {c["cache_key"] for c in calls} == {f"sastrike:{run.run_id}:sast"}

    lesson_calls = [c for c in calls if "LESSONS FROM YOUR PAST DECISIONS" in c["messages"][-1].content]
    assert lesson_calls
    assert any(
        lesson_path in c["messages"][-1].content and "missing ownership check" in c["messages"][-1].content
        for c in lesson_calls
    )

    coverage = json.loads((run_dir / "agents" / "sast" / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["global_context_tokens"] > 0
    assert coverage["global_context_files"] == ["routes/web.php"]

    db.close()

    # No KB dir at all: no unit's module message carries a lesson block, and load_lessons() never
    # created the (nonexistent) kb dir just by running.
    index_run_dir2 = await _build_db(tmp_path / "d2", real_aset)
    run_dir2 = tmp_path / "d2" / "run"
    run_dir2.mkdir(parents=True, exist_ok=True)
    shutil.copy(index_run_dir2 / "index.sqlite", run_dir2 / "index.sqlite")
    db2 = CodeIndexDB(run_dir2 / "index.sqlite")
    _mirror_redacted(run_dir2, real_aset)

    no_kb_root = tmp_path / "d2" / "kb"
    router2 = FakeRouter(models_cfg=models_cfg, results=[_empty_result()])
    run2 = _FakeRun("test-run-2", run_dir2, FIXTURE_ROOT, router2, models_cfg, kb_root=no_kb_root)
    await run_sast(run2, db2, real_aset)

    assert not any("LESSONS FROM YOUR PAST DECISIONS" in m.content for c in router2.calls for m in c["messages"])
    assert not no_kb_root.exists()

    db2.close()


@pytest.mark.asyncio
async def test_run_sast_runs_and_checkpoints_shared_sweep_units(tmp_path: Path, real_aset, models_cfg, monkeypatch) -> None:
    """Shared-file sweep batches are AI units: run with the global context, checkpointed as
    `ai-sast:shared-sweep:<n>`, counted in coverage.json. The prompt shape must match every other unit
    -- [system, Global Security Context, module message] -- with the SAME (byte-identical) GSC text a
    slice call gets and the same run-level cache_key. On resume, an already-checkpointed shared-sweep
    unit must be skipped entirely (no router call for it)."""
    import shutil

    from sastrike.agents import sast_runner
    from sastrike.agents.context import SliceContext, SliceFile

    index_run_dir = await _build_db(tmp_path / "ss", real_aset)
    run_dir = tmp_path / "ss" / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")
    db = CodeIndexDB(run_dir / "index.sqlite")
    _mirror_redacted(run_dir, real_aset)

    # Force routes/web.php to clear the default shared_file_threshold (>3), the same way
    # test_run_sast_sends_identical_global_context_and_cache_key does, so the Global Security Context
    # is non-empty and there's real GSC text to compare the shared-sweep call's messages[1] against.
    real_slice = db.slices()[0]
    extra_slices = [
        FeatureSlice(
            id=f"synthetic-{i}", name=f"synthetic slice {i}", stack=real_slice.stack,
            root_ids=[], module_route_ids=[], symbol_ids=[], file_paths=["routes/web.php"],
            taint_node_ids=[], flow_ids=[], est_tokens=0, depth=0, truncated=False,
        )
        for i in range(3)
    ]
    db.upsert_slices(extra_slices)
    n_slices = len(db.slices())
    assert n_slices >= 4  # sanity: >3 slices now share routes/web.php

    fake = SliceContext(slice_id="shared-sweep:0", name="Shared-file sweep 0", stack="php-laravel", sweep=True,
                        files=[SliceFile(path="routes/web.php", tokens=5, text_numbered="EXTRACT  file: routes/web.php", extract=True)],
                        max_tokens=40_000)
    seen: dict = {}

    def _fake_builder(db_, run_, slices, slice_ctxs, **kw):
        seen["n_ctxs"] = len(slice_ctxs)
        return [fake]

    monkeypatch.setattr(sast_runner, "build_shared_sweep_contexts", _fake_builder)
    router = FakeRouter(models_cfg=models_cfg, results=[_empty_result()])
    run = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router, models_cfg)
    await run_sast(run, db, real_aset)

    assert seen["n_ctxs"] == n_slices                # built from every slice's context
    assert "ai-sast:shared-sweep:0" in run.checkpoint.completed_units
    sweep_calls = [c for c in router.calls if any("Shared-file sweep 0" in m.content for m in c["messages"])]
    assert len(sweep_calls) == 1
    sweep_call = sweep_calls[0]

    expected_cache_key = f"sastrike:{run.run_id}:sast"
    assert sweep_call["cache_key"] == expected_cache_key
    assert {c["cache_key"] for c in router.calls} == {expected_cache_key}

    # [system, GSC, module message] -- same shape and same GSC text as a real slice call.
    assert len(sweep_call["messages"]) == 3
    slice_calls = [
        c for c in router.calls
        if len(c["messages"]) == 3 and c is not sweep_call
        and "Shared-file sweep 0" not in c["messages"][2].content
    ]
    assert slice_calls  # at least one ordinary slice/sweep-batch call to compare against
    assert sweep_call["messages"][1].content == slice_calls[0]["messages"][1].content
    assert sweep_call["messages"][1].content.strip()  # sanity: the GSC really is non-empty here

    coverage = json.loads((run_dir / "agents" / "sast" / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["shared_sweep_batches_done"] == coverage["shared_sweep_batches_total"] == 1
    db.close()

    # Resume: a fresh run object (loads the same checkpoint from disk) must skip the already-done
    # shared-sweep unit entirely -- no router call carries its text.
    db2 = CodeIndexDB(run_dir / "index.sqlite")
    monkeypatch.setattr(sast_runner, "build_shared_sweep_contexts", _fake_builder)
    router2 = FakeRouter(models_cfg=models_cfg, results=[_empty_result()])
    run2 = _FakeRun("test-run", run_dir, FIXTURE_ROOT, router2, models_cfg)
    await run_sast(run2, db2, real_aset)

    assert not any("Shared-file sweep 0" in m.content for c in router2.calls for m in c["messages"])
    coverage2 = json.loads((run_dir / "agents" / "sast" / "coverage.json").read_text(encoding="utf-8"))
    assert coverage2["shared_sweep_batches_done"] == coverage2["shared_sweep_batches_total"] == 1
    db2.close()
