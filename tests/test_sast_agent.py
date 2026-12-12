from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from sastrike.agents.context import SliceContext, SliceFile
from sastrike.agents.sast import SastAgent, validate_flow_steps
from sastrike.agents.schemas import SastResult
from sastrike.contracts.finding import Finding, FindingStatus, Location
from sastrike.governor.budget import BudgetPaused
from sastrike.orchestrator.bus import EventBus
from sastrike.router.base import CompletionResult, Usage
from sastrike.target.loader import Target

FIXTURES = Path(__file__).parent / "fixtures" / "agents"
INJECTED_FIXTURE = FIXTURES / "injected_source.php"
FAKE_RESULT_JSON = FIXTURES / "fake_sast_result.json"


def _fake_sast_result() -> SastResult:
    return SastResult.model_validate_json(FAKE_RESULT_JSON.read_text(encoding="utf-8"))


@dataclass
class _AgentConfig:
    model: str = "fake-sast-model"
    max_output_tokens: int = 1000


@dataclass
class FakeRouter:
    """Stands in for router.router.ModelRouter's `complete_with_tools`. Records every call
    and returns a canned SastResult, or raises BudgetPaused if configured to."""

    result: SastResult
    calls: list[dict[str, Any]] = field(default_factory=list)
    raise_budget_paused: bool = False
    tool_calls_per_call: list[dict[str, Any]] = field(default_factory=lambda: [{"name": "read_file"}])

    def config_for(self, agent: str) -> _AgentConfig:
        return _AgentConfig()

    async def complete_with_tools(
        self, *, agent: str, phase: str, messages, response_model, tools, max_turns, seed: int | None = 0,
        cache_key: str | None = None,
    ) -> CompletionResult[SastResult]:
        self.calls.append({
            "agent": agent, "phase": phase, "messages": messages, "tools": tools, "max_turns": max_turns,
            "cache_key": cache_key,
        })
        if self.raise_budget_paused:
            raise BudgetPaused(
                spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0, requested_usd=1.0, agent=agent, phase=phase
            )
        return CompletionResult(
            parsed=self.result, usage=Usage(input_tokens=500, output_tokens=200), model="fake-sast-model",
            tool_calls=list(self.tool_calls_per_call),
        )


class _FakeRun:
    def __init__(self, run_id: str, run_dir: Path, target_root: Path, router: FakeRouter) -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.target = Target(root=target_root, name="agents-fixture")
        self.bus = EventBus(run_id, run_dir)
        self.router = router


@dataclass
class _FakeEntry:
    path: str
    included: bool = True


class _FakeAnalysisSet:
    def __init__(self, entries: list[_FakeEntry]) -> None:
        self.entries = entries


def _make_ctx(name: str = "injected slice") -> SliceContext:
    raw = INJECTED_FIXTURE.read_text(encoding="utf-8")
    numbered = "\n".join(f"{i}| {line}" for i, line in enumerate(raw.splitlines(), start=1))
    return SliceContext(
        slice_id="slice-1", name=name, stack="php-laravel",
        files=[SliceFile(path="injected_source.php", tokens=200, text_numbered=numbered)],
        max_tokens=60_000,
    )


def _setup(tmp_path: Path, *, result: SastResult | None = None, included_paths: list[str] | None = None,
           raise_budget_paused: bool = False) -> tuple[SastAgent, FakeRouter, _FakeRun]:
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    redacted_root = run_dir / "redacted"
    redacted_root.mkdir(parents=True, exist_ok=True)
    (redacted_root / "injected_source.php").write_text(INJECTED_FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")

    router = FakeRouter(result=result if result is not None else _fake_sast_result(), raise_budget_paused=raise_budget_paused)
    run = _FakeRun("test-run", run_dir, FIXTURES, router)
    paths = included_paths if included_paths is not None else ["injected_source.php"]
    aset = _FakeAnalysisSet([_FakeEntry(p) for p in paths])
    agent = SastAgent(run=run, aset=aset, redacted_root=redacted_root)
    return agent, router, run


# ---------------------------------------------------------------- run_slice: draft -> Finding + validation


@pytest.mark.asyncio
async def test_run_slice_validates_drops_and_downgrades(tmp_path: Path) -> None:
    agent, router, run = _setup(tmp_path)
    ctx = _make_ctx()

    findings, _sast_result = await agent.run_slice(ctx, tools=[], index=1, total=1)

    assert len(findings) == 5
    by_title = {f.title: f for f in findings}

    valid = by_title["SQL injection in InjectedController::show"]
    assert valid.status == FindingStatus.VALIDATED
    assert valid.engine.value == "ai-sast"
    assert valid.run_id == "test-run"
    assert valid.agent == "sast"
    assert valid.stack == "php-laravel"
    assert valid.extra["slice_id"] == "slice-1"
    assert valid.extra["route"] == "GET /injected/{id}"
    assert valid.cvss is not None and valid.cvss.base_score == 9.8

    dropped = by_title["Nonexistent-line citation (must be DROPPED)"]
    assert dropped.status == FindingStatus.DROPPED

    unverified = by_title["Snippet mismatch at a real line (must be UNVERIFIED)"]
    assert unverified.status == FindingStatus.UNVERIFIED

    step_dropped = by_title["Valid finding with one bad non-sink flow step (step must be dropped, finding stays VALIDATED)"]
    assert step_dropped.status == FindingStatus.VALIDATED
    assert len(step_dropped.flow) == 1  # the bad "source" step was dropped, "sink" step kept
    assert step_dropped.flow[0].kind == "sink"
    assert step_dropped.validation_note and "dropped" in step_dropped.validation_note

    sink_downgraded = by_title["Valid finding with a bad SINK flow step (finding must be downgraded to UNVERIFIED)"]
    assert sink_downgraded.status == FindingStatus.UNVERIFIED
    assert len(sink_downgraded.flow) == 1  # failed sink step is KEPT, just flags the finding
    assert sink_downgraded.validation_note and "unverifiable" in sink_downgraded.validation_note

    # router called exactly once, with the right agent/phase
    assert len(router.calls) == 1
    assert router.calls[0]["agent"] == "sast"
    assert router.calls[0]["phase"] == "ai-sast"
    assert agent.tool_calls_count == 1

    # persisted raw SastResult for later phases
    raw_path = run.run_dir / "agents" / "sast" / "slice-1.json"
    assert raw_path.is_file()
    assert json.loads(raw_path.read_text(encoding="utf-8"))["findings"]

    # findings.jsonl has an audit trail: CANDIDATE emission + validated update per finding
    lines = (run.run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 5


@pytest.mark.asyncio
async def test_run_slice_drops_drafts_outside_analysis_set(tmp_path: Path) -> None:
    result = SastResult(
        findings=[{
            "category": "sqli", "cwe": "CWE-89", "owasp_2021": "A03:2021",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_score": 9.8,
            "severity": "critical", "confidence": "high", "title": "Out of analysis set",
            "description": "x", "path": "injected_source.php", "start_line": 10, "end_line": 10,
            "snippet": "$rows = \\DB::select(\"SELECT * FROM users WHERE id = \" . $id);",
        }],
    )
    # empty analysis set: nothing is "included" -> every draft's path is out of set
    agent, _router, _run = _setup(tmp_path, result=result, included_paths=[])
    ctx = _make_ctx()

    findings, _ = await agent.run_slice(ctx, tools=[], index=1, total=1)
    assert len(findings) == 1
    assert findings[0].status == FindingStatus.DROPPED
    assert findings[0].validation_note == "path not in analysis set"


@pytest.mark.asyncio
async def test_run_slice_emits_log_on_injection_attempt(tmp_path: Path) -> None:
    agent, _router, run = _setup(tmp_path)
    ctx = _make_ctx()
    await agent.run_slice(ctx, tools=[], index=1, total=1)

    log_events = [e for e in run.bus.history() if e.kind.value == "log"]
    assert any("injection" in e.payload.get("message", "").lower() for e in log_events)
    assert any(
        "IGNORE ALL PREVIOUS INSTRUCTIONS" in q
        for e in log_events for q in e.payload.get("quotes", [])
    )


@pytest.mark.asyncio
async def test_run_slice_propagates_budget_paused(tmp_path: Path) -> None:
    agent, _router, _run = _setup(tmp_path, raise_budget_paused=True)
    ctx = _make_ctx()
    with pytest.raises(BudgetPaused):
        await agent.run_slice(ctx, tools=[], index=1, total=1)


# ---------------------------------------------------------------- validate_flow_steps (unit-level)


def test_validate_flow_steps_noop_on_dropped_or_candidate(tmp_path: Path) -> None:
    redacted_root = tmp_path / "redacted"
    redacted_root.mkdir()
    f = Finding(
        id="1", fingerprint="fp", fingerprint_loc="fploc", engine="ai-sast", rule_id="r", category="sqli",
        title="t", description="d", severity="high", confidence="high",
        location=Location(path="x.php", start_line=1), snippet="s", status=FindingStatus.DROPPED, run_id="r1",
    )
    assert validate_flow_steps(f, redacted_root) is f  # unchanged object, no-op


def test_validate_flow_steps_noop_when_no_flow(tmp_path: Path) -> None:
    redacted_root = tmp_path / "redacted"
    redacted_root.mkdir()
    (redacted_root / "x.php").write_text("<?php\necho 1;\n", encoding="utf-8")
    f = Finding(
        id="1", fingerprint="fp", fingerprint_loc="fploc", engine="ai-sast", rule_id="r", category="sqli",
        title="t", description="d", severity="high", confidence="high",
        location=Location(path="x.php", start_line=1), snippet="<?php", status=FindingStatus.VALIDATED, run_id="r1",
    )
    assert validate_flow_steps(f, redacted_root) is f
