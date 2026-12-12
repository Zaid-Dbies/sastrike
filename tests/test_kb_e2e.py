"""End-to-end check for the project memory (kb): drives three consecutive FAKE (no network,
no paid model calls) scans of one tmp target and asserts the whole memory loop works together --
recording the user's own approve/reject decisions, hiding a rejected-and-unchanged finding on the next
scan (labelled in the report), showing a confirmed one again with a "confirmed" label, feeding the
user's past decisions to the SAST agent as a capped lessons block, and re-surfacing a hidden finding
once its code changes.

Design notes:

- The target is a minimal, self-contained PHP/Laravel-shaped fixture (composer.json + artisan +
  routes/web.php + one controller) built fresh under `tmp_path` rather than reusing
  tests/fixtures/sample-polyglot, so it never grows a requirements.txt/composer.lock/etc. that would
  make the `sca` (osv-scanner) engine attempt a real network call.

- Real deterministic *scanner* engines (opengrep, psalm/phpstan+docker, osv-scanner) are never invoked
  at all here: instead of the whole `loop.execute()` pipeline (which would run every registered engine
  via `step_engine`), this test drives the pipeline's *steps* directly -- analysis-set, redaction (both
  real, local, no network), a from-scratch code index built with only the local TreeSitterAdapter (no
  docker, no network -- mirrors tests/test_agent_context.py's `_build()` helper), then the real
  ai-sast/audit/approval/report steps with `run.router` replaced by a FakeRouter, exactly like
  tests/test_pipeline_phase3.py does for the whole loop. This sidesteps the hang
  tests/test_pipeline_phase3.py once hit when a real engine phase reached out to the network,
  while still exercising the real memory wiring end to end (kb/filter.py, kb/hints.py,
  orchestrator/approvals.py, agents/sast_runner.py, report/inventory.py) -- nothing here is mocked.

Two synthetic findings are seeded directly into each run's findings.jsonl (same pattern as
test_pipeline_phase3.py's `_seed_finding`) so the Auditor has something concrete to validate
regardless of what a real engine would or wouldn't flag in this tiny fixture: one the user will
APPROVE (becomes a "confirmed" lesson), one the user will REJECT (becomes a "hidden" verdict).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sastrike.agents.clusters import cluster_findings
from sastrike.agents.schemas import (
    AuditResult,
    AuditVerdict,
    FlowStepDraft,
    ReportItem,
    ReportResult,
    SastResult,
)
from sastrike.config import load_config
from sastrike.contracts.codeindex import Route
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.contracts.index import ScanMode
from sastrike.engine.treesitter.adapter import TreeSitterAdapter
from sastrike.index import coverage as coverage_mod
from sastrike.index import flows as flows_mod
from sastrike.index import slices as slices_mod
from sastrike.index.builder import build_index
from sastrike.index.db import CodeIndexDB
from sastrike.kb.store import open_project_kb
from sastrike.orchestrator import approvals
from sastrike.orchestrator import loop as loop_mod
from sastrike.orchestrator.run import Run, append_jsonl
from sastrike.router.base import CompletionResult, Usage
from sastrike.target.loader import load_target

# ---------------------------------------------------------------- the tmp target

CONTROLLER_PATH = "app/Http/Controllers/UserController.php"

CONTROLLER_PHP = """<?php

namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;

class UserController extends Controller
{
    public function show(Request $request)
    {
        $id = $request->input('id');
        $rows = DB::select("SELECT * FROM users WHERE id = " . $id);
        return response()->json($rows);
    }

    public function profile(Request $request)
    {
        $user = DB::select("SELECT * FROM users WHERE id = " . $request->input('id'));
        return view('profile', ['user' => $user]);
    }
}
"""

# Same content, `show()`'s line 13 changed (still one line -- every other line number is preserved so
# the CONFIRM finding's line-19 code_hash window is untouched).
CONTROLLER_PHP_FIXED = CONTROLLER_PHP.replace(
    '$rows = DB::select("SELECT * FROM users WHERE id = " . $id);',
    '$rows = DB::select("SELECT * FROM users WHERE id = ?", [$id]);',
)

ROUTES_PHP = """<?php

use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\UserController;

Route::get('/user/{id}', [UserController::class, 'show']);
Route::get('/profile', [UserController::class, 'profile']);
"""

COMPOSER_JSON = """{
    "name": "sastrike/e2e-memory-fixture",
    "type": "project",
    "require": {
        "php": "^8.2",
        "laravel/framework": "^11.0"
    }
}
"""

# The REJECT finding: app/Http/Controllers/UserController.php:13, show(). No lockfile/manifest ever
# exists in this target, so the `sca` engine (osv-scanner) would no-op even if it were registered --
# but it is never registered here at all (see module docstring).
REJECT_LINE = 13
REJECT_SYMBOL = "App\\\\Http\\\\Controllers\\\\UserController::show"
REJECT_SNIPPET = '$rows = DB::select("SELECT * FROM users WHERE id = " . $id);'
# The Auditor's evidence_lines must match whatever the *current* redacted source says at that line, so
# run 3's audit call (after the target is edited) must cite the fixed line -- unlike the Finding's own
# `snippet`, which stays the original text so the fingerprint (and thus KB continuity) is unaffected.
REJECT_SNIPPET_FIXED = '$rows = DB::select("SELECT * FROM users WHERE id = ?", [$id]);'

# The CONFIRM finding: app/Http/Controllers/UserController.php:19, profile().
CONFIRM_LINE = 19
CONFIRM_SYMBOL = "App\\\\Http\\\\Controllers\\\\UserController::profile"
CONFIRM_SNIPPET = '$user = DB::select("SELECT * FROM users WHERE id = " . $request->input(\'id\'));'


def _write_target(root: Path, *, fixed: bool = False) -> None:
    (root / "app" / "Http" / "Controllers").mkdir(parents=True, exist_ok=True)
    (root / "routes").mkdir(parents=True, exist_ok=True)
    (root / "composer.json").write_text(COMPOSER_JSON, encoding="utf-8")
    (root / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
    (root / "routes" / "web.php").write_text(ROUTES_PHP, encoding="utf-8")
    (root / "app" / "Http" / "Controllers" / "UserController.php").write_text(
        CONTROLLER_PHP_FIXED if fixed else CONTROLLER_PHP, encoding="utf-8"
    )


# ---------------------------------------------------------------- fake router (records every call)


class RecordingFakeRouter:
    """Same shape as tests/test_pipeline_phase3.py's FakeRouter, plus it keeps every call's `messages`
    so this test can assert on the SAST agent's actual prompt content (the lessons block)."""

    def __init__(self, models_cfg: Any, audit_result: AuditResult, report_result: ReportResult) -> None:
        self.models_cfg = models_cfg
        self.audit_result = audit_result
        self.report_result = report_result
        self.calls: list[tuple[str, str, Any]] = []

    def config_for(self, agent: str):
        return self.models_cfg.agents[agent].to_agent_config()

    async def complete_with_tools(
        self, *, agent, phase, messages, response_model, tools, max_turns=12, seed=0, cache_key=None,
    ):
        self.calls.append((agent, phase, messages))
        if phase == "ai-sast":
            parsed = SastResult(findings=[], flow_verdicts=[], files_examined=[], injection_attempts_seen=[])
        elif phase == "audit":
            parsed = self.audit_result
        else:
            raise AssertionError(f"unexpected phase for complete_with_tools: {phase!r}")
        return CompletionResult(parsed=parsed, usage=Usage(input_tokens=100, output_tokens=50), model="fake")

    async def complete(self, *, agent, phase, messages, response_model, tools=None, seed=0):
        self.calls.append((agent, phase, messages))
        assert phase == "report"
        return CompletionResult(parsed=self.report_result, usage=Usage(input_tokens=50, output_tokens=50), model="fake")

    def ai_sast_calls(self) -> list[Any]:
        return [m for a, p, m in self.calls if p == "ai-sast"]


# ---------------------------------------------------------------- seeded findings + canned audit/report


def _finding(*, uid: str, line: int, symbol: str, snippet: str, run_id: str) -> Finding:
    fp, fp_loc = compute_fingerprints(
        category="sqli", cwe="CWE-89", path=CONTROLLER_PATH, symbol=symbol, snippet=snippet, start_line=line
    )
    return Finding(
        id=uid,
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.OPENGREP,
        rule_id="php.laravel.security.sqli",
        category="sqli",
        title=f"SQL injection in {symbol}",
        description="Raw string concatenation into a SQL query.",
        cwe="CWE-89",
        owasp_2021="A03:2021",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=CONTROLLER_PATH, start_line=line, symbol=symbol),
        snippet=snippet,
        status=FindingStatus.VALIDATED,
        validation_note="seeded for test_kb_e2e",
        run_id=run_id,
        extra={"view": "original"},
    )


def _seed_both(run: Run) -> tuple[Finding, Finding]:
    reject_f = _finding(uid="reject-1", line=REJECT_LINE, symbol=REJECT_SYMBOL, snippet=REJECT_SNIPPET, run_id=run.run_id)
    confirm_f = _finding(uid="confirm-1", line=CONFIRM_LINE, symbol=CONFIRM_SYMBOL, snippet=CONFIRM_SNIPPET, run_id=run.run_id)
    for f in (reject_f, confirm_f):
        append_jsonl(run.run_dir / "findings.jsonl", f.model_dump(mode="json"))
    return reject_f, confirm_f


def _audit_result(reject_f: Finding, confirm_f: Finding, *, reject_fixed: bool = False) -> AuditResult:
    reject_cluster_id = cluster_findings([reject_f])[0].id
    confirm_cluster_id = cluster_findings([confirm_f])[0].id

    def _verdict(f: Finding, cluster_id: str, line: int, snippet: str) -> AuditVerdict:
        return AuditVerdict(
            cluster_id=cluster_id,
            verdict="true_positive",
            confidence=Confidence.HIGH,
            canonical_fingerprint=f.fingerprint,
            duplicates=[],
            severity=Severity.HIGH,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            reasoning="reachable from an unauthenticated route, no binding, no validation rule",
            mitigations_present=[],
            evidence_lines=[FlowStepDraft(kind="sink", path=CONTROLLER_PATH, line=line, snippet=snippet)],
        )

    reject_snippet = REJECT_SNIPPET_FIXED if reject_fixed else REJECT_SNIPPET
    return AuditResult(
        verdicts=[
            _verdict(reject_f, reject_cluster_id, REJECT_LINE, reject_snippet),
            _verdict(confirm_f, confirm_cluster_id, CONFIRM_LINE, CONFIRM_SNIPPET),
        ]
    )


def _report_result(confirm_f: Finding) -> ReportResult:
    return ReportResult(
        executive_summary="1 SQL injection finding was approved this run.",
        items=[
            ReportItem(
                fingerprint=confirm_f.fingerprint,
                headline="Your profile page lets an attacker read any row in the users table",
                what_happens="The id is glued directly into the SQL query text with no binding.",
                why_it_matters="Any attacker can read or corrupt the users table.",
                how_to_fix="Use a parameterized query.",
                references=["CWE-89"],
            )
        ],
    )


# ---------------------------------------------------------------- run construction (no engine phase)


def _new_run(tmp_path: Path, target_root: Path) -> Run:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    settings.openai_api_key = "sk-test"  # enables the AI branch in the phases we drive directly
    target = load_target(target_root)
    return Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL)


async def _build_index_with_route(run: Run, aset: Any) -> None:
    """Builds run_dir/index.sqlite with ONLY the local, network-free TreeSitterAdapter (no opengrep, no
    psalm/phpstan+docker, no osv-scanner -- see the module docstring), then hand-inserts a route to
    UserController::show so a real FeatureSlice covering the whole controller file exists, exactly like
    tests/test_agent_context.py's `_build()` helper (`test_slices_after_hand_inserted_route`)."""
    engines_cfg = {"engines": {"treesitter": {"enabled": True}}, "slices": {"max_tokens": 60_000, "max_depth": 6}}
    await build_index(run=run, aset=aset, adapters=[TreeSitterAdapter()], engines_cfg=engines_cfg)

    db = CodeIndexDB(run.run_dir / "index.sqlite")
    try:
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
        built = slices_mod.build_slices(db, max_tokens=60_000, max_depth=6)
        assert built, "expected at least one FeatureSlice covering UserController.php"
        coverage_mod.compute(db, aset)
    finally:
        db.close()


async def _run_scan(
    tmp_path: Path,
    target_root: Path,
    *,
    run_ai_sast: bool,
    reject_fixed: bool = False,
) -> tuple[Run, Any, RecordingFakeRouter, Finding, Finding]:
    """One full (fake) scan up through the audit phase: real analysis-set + redaction + a from-scratch
    (TreeSitterAdapter-only) index, two freshly-seeded synthetic findings, then real audit -- exactly
    the pipeline steps loop.execute() would run, minus the real scanner-engine phase (see module
    docstring). Returns before the approval step so callers can drive that + report themselves."""
    run = _new_run(tmp_path, target_root)
    aset = await loop_mod._step_analysis_set(run)
    await loop_mod._step_redaction(run, aset)
    await _build_index_with_route(run, aset)

    reject_f, confirm_f = _seed_both(run)
    audit_result = _audit_result(reject_f, confirm_f, reject_fixed=reject_fixed)
    router = RecordingFakeRouter(run.models_cfg, audit_result, _report_result(confirm_f))
    run.router = router  # type: ignore[assignment]

    if run_ai_sast:
        await loop_mod._step_ai_sast(run, aset)
    await loop_mod._step_audit(run, aset)

    return run, aset, router, reject_f, confirm_f


# ---------------------------------------------------------------- the test


@pytest.mark.asyncio
async def test_memory_hides_rejected_confirms_approved_hints_sast_and_reshows_on_code_change(
    tmp_path: Path,
) -> None:
    target_root = tmp_path / "target"
    _write_target(target_root)

    # ---------------------------------------------------------------- run 1: human decides

    run1, _aset1, _router1, reject_f, confirm_f = await _run_scan(tmp_path, target_root, run_ai_sast=False)

    may_continue1 = await loop_mod._step_approval(run1, auto_approve=False)
    assert may_continue1 is False  # paused, awaiting the human

    approval1 = approvals.pending(run1)
    assert approval1 is not None
    assert set(approval1.pending) == {reject_f.fingerprint, confirm_f.fingerprint}

    approvals.apply_decisions(
        run1, approval1.id, {confirm_f.fingerprint: "approve", reject_f.fingerprint: "reject"}
    )
    resolved1 = approvals.pending(run1)
    assert resolved1 is not None and resolved1.is_resolved

    await loop_mod._step_report(run1)
    inventory1 = (run1.run_dir / "FINDINGS-INVENTORY.md").read_text(encoding="utf-8")
    assert "approved" in inventory1.lower()

    # The user's own decisions -- and only those -- were recorded to this project's memory.
    kb1 = open_project_kb(run1)
    verdicts_by_fp = {v.fingerprint: v for v in kb1.latest_all()}
    kb1.close()
    assert verdicts_by_fp[confirm_f.fingerprint].decision == "real"
    assert verdicts_by_fp[reject_f.fingerprint].decision == "not_a_bug"

    # ---------------------------------------------------------------- run 2: same findings resurface

    run2, _aset2, router2, reject_f2, confirm_f2 = await _run_scan(tmp_path, target_root, run_ai_sast=True)
    assert reject_f2.fingerprint == reject_f.fingerprint
    assert confirm_f2.fingerprint == confirm_f.fingerprint

    # The SAST call for the slice containing the confirmed finding's file carries the lesson line.
    expected_lesson = f"real: sqli at {CONTROLLER_PATH}:{CONFIRM_LINE}"
    sast_calls_with_the_file = [m for m in router2.ai_sast_calls() if CONTROLLER_PATH in str(m)]
    assert sast_calls_with_the_file, "expected at least one ai-sast call covering UserController.php"
    assert any(expected_lesson in str(m) for m in sast_calls_with_the_file)

    may_continue2 = await loop_mod._step_approval(run2, auto_approve=False)
    assert may_continue2 is False  # the still-confirmed finding still needs a decision this run

    findings2 = {f.fingerprint: f for f in loop_mod._current_findings(run2)}
    assert findings2[reject_f.fingerprint].status == FindingStatus.REJECTED
    assert findings2[reject_f.fingerprint].extra["kb"]["state"] == "hidden"
    assert findings2[confirm_f.fingerprint].status == FindingStatus.VALIDATED
    assert findings2[confirm_f.fingerprint].extra["kb"]["state"] == "confirmed"

    approval2 = approvals.pending(run2)
    assert approval2 is not None
    assert reject_f.fingerprint not in approval2.pending
    assert confirm_f.fingerprint in approval2.pending

    approvals.apply_decisions(run2, approval2.id, {confirm_f.fingerprint: "approve"})
    await loop_mod._step_report(run2)
    inventory2 = (run2.run_dir / "FINDINGS-INVENTORY.md").read_text(encoding="utf-8")
    assert "## Hidden — you rejected these before" in inventory2
    assert reject_f.fingerprint in inventory2  # it's listed in that section, not silently dropped

    # ---------------------------------------------------------------- run 3: the rejected code changed

    _write_target(target_root, fixed=True)  # only show()'s line changes; profile()'s line is untouched

    run3, _aset3, _router3, reject_f3, _confirm_f3 = await _run_scan(
        tmp_path, target_root, run_ai_sast=False, reject_fixed=True
    )
    assert reject_f3.fingerprint == reject_f.fingerprint  # same synthetic finding, same fingerprint

    may_continue3 = await loop_mod._step_approval(run3, auto_approve=False)
    assert may_continue3 is False

    findings3 = {f.fingerprint: f for f in loop_mod._current_findings(run3)}
    assert findings3[reject_f.fingerprint].status == FindingStatus.VALIDATED
    assert findings3[reject_f.fingerprint].extra["kb"]["state"] == "rejected_code_changed"
    assert findings3[confirm_f.fingerprint].extra["kb"]["state"] == "confirmed"  # unaffected, unchanged code

    approval3 = approvals.pending(run3)
    assert approval3 is not None
    assert reject_f.fingerprint in approval3.pending  # back in pending -- the human gets asked again
