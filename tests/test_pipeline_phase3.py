"""End-to-end AI-phase pipeline test over tests/fixtures/sample-polyglot: the REAL analysis-set,
redaction, engine, and validation steps run for real (same as test_run_pipeline.py /
test_engine_step.py); the AI phases (ai-sast, audit, report) run for real TOO -- `SastAgent`,
`AuditorAgent`, `ReportAgent` and their runners all execute -- but `run.router` is monkeypatched to a
fake that returns canned SastResult/AuditResult/ReportResult per phase instead of calling a real model,
so the whole thing stays network-free and deterministic.

A synthetic engine-style Finding is seeded directly into findings.jsonl before `execute()` runs, so the
Auditor/Report phases always have something concrete and pre-fingerprinted to work with regardless of
whether the real deterministic engines happen to flag anything in this tiny fixture -- exactly the
"engines alone" evaluation path, made deterministic for CI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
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
from sastrike.kb.store import open_project_kb
from sastrike.orchestrator.loop import execute
from sastrike.orchestrator.run import Run, RunStatus, append_jsonl
from sastrike.router.base import CompletionResult, Usage
from sastrike.target.loader import load_target

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"
SCHEMA_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "sastrike" / "engine" / "schemas" / "sarif-schema-2.1.0.json"
)

SEED_PATH = "app/Http/Controllers/UserController.php"
SEED_LINE = 23
SEED_SYMBOL = "App\\Http\\Controllers\\UserController::profile"
SEED_SNIPPET = "$user = DB::select(\"SELECT * FROM users WHERE id = \" . $request->input('id'))[0] ?? null;"


class FakeRouter:
    """Dispatches by `phase`: 'ai-sast' -> empty SastResult (no AI findings added, just exercises the
    plumbing), 'audit' -> the same canned AuditResult for every batch, 'report' -> the same canned
    ReportResult for every batch. Extra clusters in a batch beyond the one verdict we hand back simply
    get no verdict -> UNVERIFIED, per auditor.py's own documented behavior."""

    def __init__(self, models_cfg: Any, audit_result: AuditResult, report_result: ReportResult) -> None:
        self.models_cfg = models_cfg
        self.audit_result = audit_result
        self.report_result = report_result
        self.calls: list[tuple[str, str]] = []

    def config_for(self, agent: str):
        return self.models_cfg.agents[agent].to_agent_config()

    async def complete_with_tools(
        self, *, agent, phase, messages, response_model, tools, max_turns=12, seed=0, cache_key=None,
    ):
        self.calls.append((agent, phase))
        if phase == "ai-sast":
            parsed = SastResult(findings=[], flow_verdicts=[], files_examined=[], injection_attempts_seen=[])
        elif phase == "audit":
            parsed = self.audit_result
        else:
            raise AssertionError(f"unexpected phase for complete_with_tools: {phase!r}")
        return CompletionResult(parsed=parsed, usage=Usage(input_tokens=100, output_tokens=50), model="fake")

    async def complete(self, *, agent, phase, messages, response_model, tools=None, seed=0):
        self.calls.append((agent, phase))
        assert phase == "report"
        return CompletionResult(parsed=self.report_result, usage=Usage(input_tokens=50, output_tokens=50), model="fake")


def _seed_finding(run_id: str) -> Finding:
    fp, fp_loc = compute_fingerprints(
        category="sqli", cwe="CWE-89", path=SEED_PATH, symbol=SEED_SYMBOL, snippet=SEED_SNIPPET, start_line=SEED_LINE
    )
    return Finding(
        id="seed-sqli-1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.OPENGREP,
        rule_id="php.laravel.security.sqli",
        category="sqli",
        title="SQL injection in UserController::profile",
        description="The route id is concatenated directly into a raw DB::select query.",
        cwe="CWE-89",
        owasp_2021="A03:2021",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=SEED_PATH, start_line=SEED_LINE, symbol=SEED_SYMBOL),
        snippet=SEED_SNIPPET,
        status=FindingStatus.VALIDATED,
        validation_note="seeded for test_pipeline_phase3",
        run_id=run_id,
        extra={"view": "original"},
    )


def _isolated_run(tmp_path: Path) -> Run:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    settings.openai_api_key = "sk-test"  # enable the AI branch in loop.execute(); router is faked below
    target = load_target(FIXTURE_ROOT)
    return Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL)


@pytest.mark.asyncio
async def test_phase3_pipeline_reaches_completed_with_inventory(tmp_path: Path) -> None:
    run = _isolated_run(tmp_path)

    seed = _seed_finding(run.run_id)
    append_jsonl(run.run_dir / "findings.jsonl", seed.model_dump(mode="json"))

    cluster_id = cluster_findings([seed])[0].id
    audit_result = AuditResult(
        verdicts=[
            AuditVerdict(
                cluster_id=cluster_id,
                verdict="true_positive",
                confidence=Confidence.HIGH,
                canonical_fingerprint=seed.fingerprint,
                duplicates=[],
                severity=Severity.CRITICAL,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                reasoning="reachable from an unauthenticated route, no binding, no validation rule",
                mitigations_present=[],
                evidence_lines=[FlowStepDraft(kind="sink", path=SEED_PATH, line=SEED_LINE, snippet=SEED_SNIPPET)],
            )
        ]
    )
    report_result = ReportResult(
        executive_summary="1 critical SQL injection finding was approved this run.",
        items=[
            ReportItem(
                fingerprint=seed.fingerprint,
                headline="Your profile page lets an attacker read any row in the users table",
                what_happens="The id is glued directly into the SQL query text with no binding.",
                why_it_matters="Any attacker can read or corrupt the users table.",
                how_to_fix="Use a parameterized query: DB::select('... ?', [$id]).",
                references=["CWE-89"],
            )
        ],
    )

    router = FakeRouter(run.models_cfg, audit_result, report_result)
    run.router = router  # type: ignore[assignment]

    manifest = await execute(
        run, yes=True, dry_run=False, interactive_consent=None, auto_approve_true_positives=True
    )

    assert manifest.status == RunStatus.COMPLETED

    # ai-sast, audit and report phases were all genuinely exercised (not skipped as "no API key").
    phases_called = {phase for _agent, phase in router.calls}
    assert "audit" in phases_called
    assert "report" in phases_called

    inventory_path = run.run_dir / "FINDINGS-INVENTORY.md"
    assert inventory_path.exists()
    inventory_text = inventory_path.read_text(encoding="utf-8")
    assert report_result.items[0].headline in inventory_text
    assert seed.fingerprint in inventory_text
    assert "approved" in inventory_text.lower()

    findings_jsonl = (run.run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()
    finals: dict[str, dict] = {}
    for line in findings_jsonl:
        rec = json.loads(line)
        finals[rec["id"]] = rec
    assert finals["seed-sqli-1"]["status"] == "approved"

    sarif_path = run.run_dir / "findings.sarif"
    assert sarif_path.exists()
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)
    result_statuses = {r["properties"]["status"] for run_doc in doc["runs"] for r in run_doc["results"]}
    assert "approved" in result_statuses

    # --auto-approve-true-positives is never the USER's own decision -- nothing is written
    # to project memory even though the finding above was approved and is now in the report.
    kb = open_project_kb(run)
    assert kb.latest_all() == []
    kb.close()

    for phase_event_kind in ("ai-sast", "audit", "approval", "report"):
        assert any(
            e.kind.value == "phase.started" and e.payload.get("phase") == phase_event_kind
            for e in run.bus.history()
        )


@pytest.mark.asyncio
async def test_phase3_pipeline_skips_ai_phases_when_no_api_key(tmp_path: Path) -> None:
    """Without an OPENAI_API_KEY, the run still completes via the noop agents -- AI phases are
    marked skipped in the event stream rather than attempting a call."""
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    settings.openai_api_key = None
    target = load_target(FIXTURE_ROOT)
    run = Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL)

    manifest = await execute(run, yes=True, dry_run=False, interactive_consent=None)

    assert manifest.status == RunStatus.COMPLETED
    skipped_phases = {
        e.payload.get("phase")
        for e in run.bus.history()
        if e.kind.value == "phase.completed" and e.payload.get("skipped")
    }
    assert {"ai-sast", "audit", "approval", "report"} <= skipped_phases
    assert not (run.run_dir / "FINDINGS-INVENTORY.md").exists()
