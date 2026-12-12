"""Guards against "data is written after the checkpoint": every checkpointed unit that produces data must
append it durably (flush + fsync) BEFORE `mark_done()` + `save()`. Then:

- a crash after the data is written but before the mark re-runs the unit on resume (nothing lost), and
- a crash after the mark cannot lose rows, because at the moment of the mark they are already on disk.

Idempotence on re-run: findings.jsonl is append-only and readers take the last line per id. Finding ids
are per-emission uuids (fingerprint is the stable identity), so a unit that re-runs after a crash-before-
mark appends its findings again under NEW ids; the raw file then holds both copies. No dedup pass is
added for that (by design): every consumer reduces by fingerprint (`canonical_by_fingerprint`), so the
user-facing set has no duplicates — that is what these tests assert.

Covers: AI-SAST slices (sast.py/sast_runner.py), engine units in index/builder.py, and the report step's
per-batch units (`report:<n>`)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from test_sast_runner import (
    FIXTURE_ROOT,
    FakeRouter,
    _build_db,
    _empty_result,
    _FakeRun,
    _mirror_redacted,
    models_cfg,  # noqa: F401 - pytest fixture
    real_aset,  # noqa: F401 - pytest fixture
)

from sastrike.agents import report as report_mod
from sastrike.agents.schemas import ReportItem, ReportResult, SastResult
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.contracts.index import AnalysisSet, Language
from sastrike.engine.base import EngineResult, finish_run, started_run
from sastrike.governor.budget import BudgetPaused
from sastrike.index.builder import build_index
from sastrike.index.db import CodeIndexDB
from sastrike.orchestrator.approvals import canonical_by_fingerprint
from sastrike.orchestrator.bus import EventBus
from sastrike.orchestrator.checkpoint import Checkpoint


class SimulatedCrash(Exception):
    """Stands in for the process dying at a precise point."""


class SimulatedHardCrash(BaseException):
    """Same, for the index builder, which deliberately swallows `Exception` from checkpoint calls
    ("checkpointing must never break the build"); a real process death is not catchable at all."""


def _rows(run_dir: Path) -> list[dict]:
    path = run_dir / "findings.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _current(run_dir: Path) -> list[Finding]:
    last: dict[str, Finding] = {}
    for row in _rows(run_dir):
        f = Finding.model_validate(row)
        last[f.id] = f
    return list(last.values())


def _on_disk_units(run_dir: Path) -> list[str]:
    path = run_dir / "checkpoint.json"
    return Checkpoint.load(path).completed_units if path.exists() else []


class _CrashingCheckpoint:
    """Wraps the run's real Checkpoint. At every mark it records how many rows findings.jsonl already
    holds (the ordering invariant: the unit's rows must be on disk first), and it can simulate a crash
    right before marking a chosen unit."""

    def __init__(
        self, inner: Checkpoint, run_dir: Path, crash_before: str | None,
        crash: type[BaseException] = SimulatedCrash,
    ) -> None:
        self._inner = inner
        self._run_dir = run_dir
        self.crash_before = crash_before
        self.crash = crash
        self.rows_at_mark: dict[str, int] = {}

    def mark_done(self, unit: str) -> None:
        self.rows_at_mark[unit] = len(_rows(self._run_dir))
        if unit == self.crash_before:
            raise self.crash(unit)
        self._inner.mark_done(unit)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _install_crashing_checkpoint(
    run: Any, run_dir: Path, crash_before: str | None, crash: type[BaseException] = SimulatedCrash,
) -> _CrashingCheckpoint:
    cp = _CrashingCheckpoint(run.checkpoint, run_dir, crash_before, crash)
    run.checkpoint = cp
    return cp


# ------------------------------------------------------------------------------------------ AI-SAST


_ONE_FINDING = SastResult.model_validate({
    "findings": [{
        "category": "sqli", "cwe": "CWE-89", "owasp_2021": "A03:2021",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_score": 9.8,
        "severity": "critical", "confidence": "high", "title": "SQLi in show()",
        "description": "raw concatenation into DB::select",
        "path": "app/Http/Controllers/UserController.php", "start_line": 16, "end_line": 16,
        "snippet": '$rows = DB::select("SELECT * FROM users WHERE id = " . $id);',
    }],
    "flow_verdicts": [], "files_examined": [], "injection_attempts_seen": [],
})


@pytest.mark.asyncio
async def test_sast_slice_crash_before_mark_reruns_slice_without_duplicates(
    tmp_path: Path, real_aset, models_cfg  # noqa: F811 - pytest fixtures
) -> None:
    from sastrike.agents.sast_runner import run_sast

    index_run_dir = await _build_db(tmp_path / "idx", real_aset)
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True)
    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")
    db = CodeIndexDB(run_dir / "index.sqlite")
    _mirror_redacted(run_dir, real_aset)
    slice_unit = f"ai-sast:{db.slices()[0].id}"

    # Run 1: the slice's model call succeeds and its findings are appended; the "process dies" just
    # before the slice is marked done.
    router1 = FakeRouter(models_cfg=models_cfg, results=[_ONE_FINDING, _empty_result()])
    run1 = _FakeRun("r", run_dir, FIXTURE_ROOT, router1, models_cfg)
    cp1 = _install_crashing_checkpoint(run1, run_dir, crash_before=slice_unit)
    with pytest.raises(SimulatedCrash):
        await run_sast(run1, db, real_aset)
    assert cp1.rows_at_mark[slice_unit] > 0  # the rows were on disk before the mark was attempted
    assert slice_unit not in _on_disk_units(run_dir)

    # Resume: the slice re-runs (it was never marked) and the user-facing set has no duplicates.
    router2 = FakeRouter(models_cfg=models_cfg, results=[_ONE_FINDING, _empty_result()])
    run2 = _FakeRun("r", run_dir, FIXTURE_ROOT, router2, models_cfg)
    cp2 = _install_crashing_checkpoint(run2, run_dir, crash_before=None)
    findings = await run_sast(run2, db, real_aset)
    assert router2.calls, "the unmarked slice must re-run on resume"
    assert slice_unit in _on_disk_units(run_dir)
    assert len(findings) == 1
    # Inverse: on the re-run the slice's rows were on disk (more than run 1 left) when it was marked.
    assert cp2.rows_at_mark[slice_unit] > cp1.rows_at_mark[slice_unit]
    db.close()


# ------------------------------------------------------------------------------------------ engines


def _engine_finding(run_id: str) -> Finding:
    path, line, snippet = "app/x.php", 3, "eval($_GET['x']);"
    fp, fp_loc = compute_fingerprints(
        category="code-injection", cwe="CWE-95", path=path, symbol=None, snippet=snippet, start_line=line
    )
    import uuid

    return Finding(
        id=str(uuid.uuid4()), fingerprint=fp, fingerprint_loc=fp_loc, engine=Engine.OPENGREP,
        rule_id="rule.eval", category="code-injection", title="eval", description="eval of input",
        cwe="CWE-95", severity=Severity.HIGH, confidence=Confidence.MEDIUM,
        location=Location(path=path, start_line=line), snippet=snippet, status=FindingStatus.CANDIDATE,
        run_id=run_id,
    )


class _Cfg:
    def __init__(self, runs_dir: Path) -> None:
        self._runs_dir = runs_dir

    def runs_path(self) -> Path:
        return self._runs_dir


class _Target:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.name = "fake"


class _EngineRun:
    def __init__(self, run_dir: Path, target_root: Path) -> None:
        self.run_id = "engine-run"
        self.run_dir = run_dir
        self.target = _Target(target_root)
        self.bus = EventBus(self.run_id, run_dir)
        self.cfg = _Cfg(run_dir.parent / "runs")
        self.checkpoint = Checkpoint.load_or_create(run_dir / "checkpoint.json", self.run_id)

    def save_checkpoint(self) -> None:
        self.checkpoint.save(self.run_dir / "checkpoint.json")


def _scanner(name: str, calls: list[str]):
    class _Adapter:
        pass

    a = _Adapter()
    a.name, a.role, a.languages, a.stacks = name, "scanner", {Language.PHP}, None
    a.available = lambda: (True, "fake")

    async def run(ctx) -> EngineResult:
        calls.append(name)
        return EngineResult(
            run=finish_run(started_run(name, None, 0), exit_code=0, findings=1),
            findings=[_engine_finding(ctx.run_id)],
        )

    a.run = run
    return a


def _aset(root: Path) -> AnalysisSet:
    return AnalysisSet(
        target_root=str(root), stacks=[], entries=[], included_files=0, included_bytes=0,
        included_tokens=0, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )


@pytest.mark.asyncio
async def test_engine_unit_findings_are_on_disk_before_the_unit_is_marked(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    calls: list[str] = []
    engines_cfg = {"engines": {}, "slices": {"max_tokens": 60_000, "max_depth": 6}}

    # Run 1: the engine's findings are written, then the "process dies" before the unit is marked.
    run1 = _EngineRun(run_dir, target)
    cp1 = _install_crashing_checkpoint(run1, run_dir, crash_before="engine:fake_scanner", crash=SimulatedHardCrash)
    with pytest.raises(SimulatedHardCrash):
        await build_index(run=run1, aset=_aset(target), adapters=[_scanner("fake_scanner", calls)],
                          engines_cfg=engines_cfg)
    # Pre-fix, the builder marked the unit before writing (it wrote after the whole wave): 0 rows here.
    assert cp1.rows_at_mark["engine:fake_scanner"] == 1
    assert "engine:fake_scanner" not in _on_disk_units(run_dir)

    # Resume: the engine re-runs; the user-facing set (by fingerprint) has no duplicates; the unit is
    # saved to disk right after its rows (a crash after that point loses nothing).
    run2 = _EngineRun(run_dir, target)
    cp2 = _install_crashing_checkpoint(run2, run_dir, crash_before=None)
    await build_index(run=run2, aset=_aset(target), adapters=[_scanner("fake_scanner", calls)],
                      engines_cfg=engines_cfg)
    assert calls == ["fake_scanner", "fake_scanner"]
    assert cp2.rows_at_mark["engine:fake_scanner"] == 2  # raw rows: one per run (documented above)
    assert "engine:fake_scanner" in _on_disk_units(run_dir)
    assert len(canonical_by_fingerprint(_current(run_dir))) == 1


# ------------------------------------------------------------------------------------------ report


def _approved(i: int) -> Finding:
    f = _engine_finding("report-run")
    return f.model_copy(update={"id": f"a{i}", "fingerprint": f"fp{i}", "status": FindingStatus.APPROVED})


class _ReportAgent:
    def __init__(self, pause_on_call: int | None = None) -> None:
        self.calls: list[list[str]] = []
        self.pause_on_call = pause_on_call

    async def generate_batch(self, approved, note=None, *, run_totals=None) -> ReportResult:
        self.calls.append([f.fingerprint for f in approved])
        if self.pause_on_call is not None and len(self.calls) == self.pause_on_call:
            raise BudgetPaused(spent_usd=1, reserved_usd=0, budget_usd=1, requested_usd=1, agent="report",
                               phase="report")
        items = [ReportItem(fingerprint=f.fingerprint, headline="h", what_happens="w", why_it_matters="y",
                            how_to_fix="x") for f in approved]
        return ReportResult(executive_summary=f"summary of {approved[0].fingerprint}", items=items)


@pytest.mark.asyncio
async def test_report_batches_are_checkpointed_per_batch(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(report_mod, "BATCH_SIZE", 1)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    approved = [_approved(i) for i in range(3)]

    run1 = _EngineRun(run_dir, tmp_path)
    agent1 = _ReportAgent(pause_on_call=2)
    with pytest.raises(BudgetPaused):
        await report_mod.run_report(run1, agent1, approved, [])
    assert "report:0" in _on_disk_units(run_dir)
    assert (run_dir / "agents" / "report" / "batch-0.json").exists()

    # Resume: batch 0 is not billed again; its saved result is reused (incl. the executive summary).
    run2 = _EngineRun(run_dir, tmp_path)
    agent2 = _ReportAgent()
    result = await report_mod.run_report(run2, agent2, approved, [])
    assert agent2.calls == [["fp1"], ["fp2"]]
    assert [i.fingerprint for i in result.items] == ["fp0", "fp1", "fp2"]
    assert result.executive_summary == "summary of fp0"
    assert {"report:0", "report:1", "report:2"} <= set(_on_disk_units(run_dir))
