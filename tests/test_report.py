from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sastrike.agents.report import BATCH_SIZE, ReportAgent, _unverified_note, run_report
from sastrike.agents.schemas import ReportItem, ReportResult
from sastrike.contracts.finding import (
    CVSS31,
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    FlowStep,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.report.inventory import render_inventory
from sastrike.router.base import CompletionResult, Usage


class _FakeBus:
    def emit(self, *args, **kwargs) -> None:
        pass


class _FakeRouter:
    def __init__(self, results: list[ReportResult]) -> None:
        self.results = list(results)
        self.calls: list[dict[str, Any]] = []

    def config_for(self, agent: str):
        class Cfg:
            model = "fake-report-model"

        return Cfg()

    async def complete(self, *, agent, phase, messages, response_model, tools=None, seed=0):
        self.calls.append({"agent": agent, "phase": phase, "messages": messages, "tools": tools})
        result = self.results[len(self.calls) - 1] if len(self.calls) <= len(self.results) else self.results[-1]
        return CompletionResult(parsed=result, usage=Usage(input_tokens=10, output_tokens=10), model="fake")


class _FakeRun:
    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir


def _finding(uid: str, line: int = 10) -> Finding:
    path = "app/x.php"
    snippet = f"snippet-{uid}"
    fp, fp_loc = compute_fingerprints(category="sqli", cwe="CWE-89", path=path, symbol=None, snippet=snippet, start_line=line)
    return Finding(
        id=uid,
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.OPENGREP,
        rule_id="rule",
        category="sqli",
        title=f"finding {uid}",
        description="desc",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=path, start_line=line),
        snippet=snippet,
        status=FindingStatus.APPROVED,
        run_id="run-1",
    )


def _result(fingerprint: str, headline: str = "headline") -> ReportResult:
    return ReportResult(
        executive_summary=f"summary for {fingerprint[:8]}",
        items=[
            ReportItem(
                fingerprint=fingerprint,
                headline=headline,
                what_happens="what",
                why_it_matters="why",
                how_to_fix="fix",
            )
        ],
    )


# ---------------------------------------------------------------- ReportAgent.generate_batch


@pytest.mark.asyncio
async def test_generate_batch_calls_complete_not_complete_with_tools() -> None:
    f = _finding("a")
    router = _FakeRouter([_result(f.fingerprint)])
    agent = ReportAgent("report", "Report", bus=_FakeBus(), router=router)
    assert not hasattr(router, "complete_with_tools")

    result = await agent.generate_batch([f])

    assert result.items[0].fingerprint == f.fingerprint
    assert len(router.calls) == 1
    assert router.calls[0]["agent"] == "report"
    assert router.calls[0]["phase"] == "report"


@pytest.mark.asyncio
async def test_generate_batch_wraps_findings_as_untrusted() -> None:
    f = _finding("a")
    router = _FakeRouter([_result(f.fingerprint)])
    agent = ReportAgent("report", "Report", bus=_FakeBus(), router=router)

    await agent.generate_batch([f])

    user_msg = router.calls[0]["messages"][1].content
    assert f'<untrusted source="finding:{f.fingerprint}"' in user_msg
    assert f.fingerprint in user_msg


# ---------------------------------------------------------------- _unverified_note


def test_unverified_note_none_when_empty() -> None:
    assert _unverified_note([]) is None


def test_unverified_note_summarizes_by_reason() -> None:
    a = _finding("a")
    a2 = a.model_copy(update={"status": FindingStatus.UNVERIFIED, "extra": {"audit_verdict": "needs_manual"}})
    b = _finding("b")
    b2 = b.model_copy(update={"status": FindingStatus.UNVERIFIED, "extra": {"audit_verdict": "needs_dynamic"}})
    note = _unverified_note([a2, b2])
    assert note is not None
    assert "2 finding(s)" in note
    assert "needs_manual" in note
    assert "needs_dynamic" in note


# ---------------------------------------------------------------- run_report


@pytest.mark.asyncio
async def test_run_report_with_no_approved_findings_returns_default_without_calling_router(tmp_path: Path) -> None:
    router = _FakeRouter([])
    agent = ReportAgent("report", "Report", bus=_FakeBus(), router=router)
    run = _FakeRun(tmp_path)

    result = await run_report(run, agent, [], [])

    assert result.items == []
    assert "No findings were approved" in result.executive_summary
    assert router.calls == []


@pytest.mark.asyncio
async def test_run_report_batches_at_batch_size_and_persists_each_batch(tmp_path: Path) -> None:
    approved = [_finding(f"f{i}", line=i + 1) for i in range(BATCH_SIZE + 3)]
    results = [_result(approved[0].fingerprint, "batch0"), _result(approved[BATCH_SIZE].fingerprint, "batch1")]
    router = _FakeRouter(results)
    agent = ReportAgent("report", "Report", bus=_FakeBus(), router=router)
    run = _FakeRun(tmp_path)

    result = await run_report(run, agent, approved, [])

    assert len(router.calls) == 2  # BATCH_SIZE+3 findings -> two batches
    assert len(router.calls[0]["messages"][1].content.split("fingerprint=")) - 1 == BATCH_SIZE
    assert result.executive_summary == results[0].executive_summary  # first batch's summary wins
    assert len(result.items) == 2  # one item per canned batch result, merged

    assert (run.run_dir / "agents" / "report" / "batch-0.json").exists()
    assert (run.run_dir / "agents" / "report" / "batch-1.json").exists()


@pytest.mark.asyncio
async def test_run_report_passes_unverified_note_only_on_first_batch(tmp_path: Path) -> None:
    approved = [_finding(f"f{i}", line=i + 1) for i in range(BATCH_SIZE + 1)]
    unverified = [approved[0].model_copy(update={"id": "u1", "status": FindingStatus.UNVERIFIED})]
    results = [_result(approved[0].fingerprint), _result(approved[BATCH_SIZE].fingerprint)]
    router = _FakeRouter(results)
    agent = ReportAgent("report", "Report", bus=_FakeBus(), router=router)
    run = _FakeRun(tmp_path)

    await run_report(run, agent, approved, unverified)

    first_batch_msg = router.calls[0]["messages"][1].content
    second_batch_msg = router.calls[1]["messages"][1].content
    assert "not verified yet" in first_batch_msg
    assert "not verified yet" not in second_batch_msg


# ---------------------------------------------------------------- render_inventory (golden sections)


class _FakeMode:
    value = "full"


class _FakeManifest:
    target_name = "sample-app"
    target_root = "/tmp/sample-app"
    mode = _FakeMode()


class _FakeTelemetry:
    def totals(self) -> dict:
        return {"by_agent": {"auditor": 0.05, "report": 0.01, "sast": 0.12}, "total_usd": 0.18}


class _FakeRunForInventory:
    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir
        self.run_id = "20260922-000000-abcdef"
        self.manifest = _FakeManifest()
        self.telemetry = _FakeTelemetry()


def _approved_finding() -> Finding:
    path = "app/Http/Controllers/UserController.php"
    snippet = 'DB::select("SELECT * FROM users WHERE id = " . $id)'
    fp, fp_loc = compute_fingerprints(category="sqli", cwe="CWE-89", path=path, symbol="UserController::show", snippet=snippet, start_line=16)
    return Finding(
        id="approved-1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.OPENGREP,
        rule_id="php.laravel.security.sqli",
        category="sqli",
        title="SQL injection in show()",
        description="fallback description",
        cwe="CWE-89",
        owasp_2021="A03:2021",
        cvss=CVSS31(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", base_score=9.8),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        location=Location(path=path, start_line=16, symbol="UserController::show"),
        snippet=snippet,
        flow=[
            FlowStep(kind="source", location=Location(path=path, start_line=12), snippet="$id = $request->input('id');"),
            FlowStep(kind="sink", location=Location(path=path, start_line=16), snippet=snippet),
        ],
        status=FindingStatus.APPROVED,
        corroborated_by=[Engine.OPENGREP, Engine.AI_SAST],
        run_id="run-1",
    )


def _unverified_finding() -> Finding:
    path = "app/Jobs/SyncJob.php"
    snippet = "shell_exec($cmd)"
    fp, fp_loc = compute_fingerprints(category="command-injection", cwe="CWE-78", path=path, symbol=None, snippet=snippet, start_line=40)
    return Finding(
        id="unverified-1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.AI_SAST,
        rule_id="ai-sast.command-injection",
        category="command-injection",
        title="Possible command injection in SyncJob",
        description="desc",
        cwe="CWE-78",
        severity=Severity.HIGH,
        confidence=Confidence.LOW,
        location=Location(path=path, start_line=40),
        snippet=snippet,
        status=FindingStatus.UNVERIFIED,
        validation_note="the reachability of this job cannot be confirmed without running the queue worker",
        extra={"audit_verdict": "needs_dynamic"},
        run_id="run-1",
    )


def _rejected_finding() -> Finding:
    path = "app/Http/Controllers/UserController.php"
    snippet = 'DB::select("SELECT * FROM users WHERE id = ?", [$id])'
    fp, fp_loc = compute_fingerprints(category="sqli", cwe="CWE-89", path=path, symbol="UserController::profile", snippet=snippet, start_line=23)
    return Finding(
        id="rejected-1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.AI_SAST,
        rule_id="ai-sast.sqli",
        category="sqli",
        title="SQL injection in profile()",
        description="desc",
        cwe="CWE-89",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        location=Location(path=path, start_line=23, symbol="UserController::profile"),
        snippet=snippet,
        status=FindingStatus.REJECTED,
        validation_note="parameter is bound (?), not concatenated -- not exploitable",
        run_id="run-1",
    )


def _fixed_report_result(approved: Finding) -> ReportResult:
    return ReportResult(
        executive_summary="1 critical finding was approved. 1 finding is not verified yet.",
        items=[
            ReportItem(
                fingerprint=approved.fingerprint,
                headline="Your user lookup page lets an attacker read any row in the database",
                what_happens="The id from the URL is glued straight into the SQL query text.",
                why_it_matters="Anyone on the internet can read or corrupt the users table.",
                how_to_fix="Use a parameterized query: DB::select('... ?', [$id]).",
                references=["https://owasp.org/Top10/A03_2021-Injection/", "CWE-89"],
            )
        ],
    )


def test_render_inventory_details_section_is_byte_exact(tmp_path: Path) -> None:
    approved = _approved_finding()
    unverified = _unverified_finding()
    rejected = _rejected_finding()
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved, unverified, rejected], report)

    item = report.items[0]
    expected_detail = "\n".join(
        [
            f"### 1. {item.headline} — CRITICAL",
            "",
            item.what_happens,
            "",
            f"**Why it matters:** {item.why_it_matters}",
            "",
            f"**How to fix:** {item.how_to_fix}",
            "",
            "**Evidence**",
            f"- Location: `{approved.location.path}:{approved.location.start_line}`",
            f"- Sink snippet: `{approved.snippet}`",
            "- Flow:",
            "  - `app/Http/Controllers/UserController.php:12`  $id = $request->input('id');",
            "  - `app/Http/Controllers/UserController.php:16`  " + approved.snippet,
            "- CWE: CWE-89 · OWASP: A03:2021 · CVSS: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)",
            "- Reported by: ai-sast, opengrep",
            f"- Fingerprint: `{approved.fingerprint}`",
            f"- References: {', '.join(item.references)}",
            "",
        ]
    )
    assert expected_detail in text


def test_render_inventory_summary_table_row(tmp_path: Path) -> None:
    approved = _approved_finding()
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved], report)

    expected_row = (
        f"| 1 | critical | {report.items[0].headline} | "
        f"`app/Http/Controllers/UserController.php:16` | approved | high | ai-sast, opengrep |"
    )
    assert expected_row in text
    assert "| # | Severity | Headline | Location | Status | Confidence | Engines |" in text


def test_render_inventory_not_verified_and_rejected_sections(tmp_path: Path) -> None:
    approved = _approved_finding()
    unverified = _unverified_finding()
    rejected = _rejected_finding()
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved, unverified, rejected], report)

    expected_not_verified = (
        "## Not verified\n\n"
        "Sastrike could not fully confirm these without further (manual or dynamic) review — silence "
        "elsewhere in this report does not mean these are safe.\n\n"
        "| Severity | Title | Location | Reason | Note |\n"
        "|---|---|---|---|---|\n"
        f"| high | {unverified.title} | `app/Jobs/SyncJob.php:40` | needs_dynamic | "
        f"{unverified.validation_note} |\n"
    )
    assert expected_not_verified in text

    expected_rejected = (
        "## Rejected as false positive\n\n"
        "| Title | Location | Reason |\n"
        "|---|---|---|\n"
        f"| {rejected.title} | `app/Http/Controllers/UserController.php:23` | {rejected.validation_note} |\n"
    )
    assert expected_rejected in text


def test_render_inventory_spend_table_and_header(tmp_path: Path) -> None:
    approved = _approved_finding()
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved], report)

    assert "- **Target:** sample-app (`/tmp/sample-app`)" in text
    assert f"- **Run ID:** {run.run_id}" in text
    assert "- **Mode:** full" in text
    assert "- **Findings considered:** 1" in text
    expected_spend = (
        "| Agent | USD |\n"
        "|---|---|\n"
        "| auditor | $0.0500 |\n"
        "| report | $0.0100 |\n"
        "| sast | $0.1200 |\n"
        "| **Total** | $0.1800 |"
    )
    assert expected_spend in text
    assert "## Executive summary\n\n" + report.executive_summary in text


def test_render_inventory_writes_file_to_run_dir(tmp_path: Path) -> None:
    approved = _approved_finding()
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved], report)

    written = (tmp_path / "FINDINGS-INVENTORY.md").read_text(encoding="utf-8")
    assert written == text


def test_render_inventory_with_no_approved_findings(tmp_path: Path) -> None:
    unverified = [_unverified_finding()]
    report = ReportResult(executive_summary="Nothing approved this run.", items=[])
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, unverified, report)

    assert "_No findings were approved this run._" in text
    assert "_None._" in text  # rejected section, empty
    assert unverified[0].title in text


# ---------------------------------------------------------------- memory sections/labels


def _hidden_rejected_finding() -> Finding:
    f = _rejected_finding()
    return f.model_copy(
        update={
            "extra": {
                "kb": {
                    "state": "hidden",
                    "decided_at": "2026-09-01T12:00:00+00:00",
                    "note": "confirmed not exploitable, param is bound",
                }
            }
        }
    )


def _confirmed_approved_finding() -> Finding:
    f = _approved_finding()
    return f.model_copy(
        update={
            "extra": {
                "kb": {
                    "state": "confirmed",
                    "decided_at": "2026-09-01T12:00:00+00:00",
                    "note": "yep, real bug",
                }
            }
        }
    )


def test_render_inventory_hidden_section_lists_kb_hidden_findings(tmp_path: Path) -> None:
    hidden = _hidden_rejected_finding()
    report = ReportResult(executive_summary="s", items=[])
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [hidden], report)

    assert "## Hidden — you rejected these before" in text
    assert hidden.fingerprint in text
    assert "sastrike kb forget <fingerprint> --project sample-app" in text  # the real working command
    # Not shown in the ordinary rejected-as-false-positive appendix.
    rejected_idx = text.index("## Rejected as false positive")
    hidden_idx = text.index("## Hidden — you rejected these before")
    rejected_section = text[rejected_idx:hidden_idx]
    assert hidden.fingerprint not in rejected_section


def test_render_inventory_confirmed_label_on_approved_finding(tmp_path: Path) -> None:
    approved = _confirmed_approved_finding()
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved], report)

    assert "confirmed by you on 2026-09-01" in text


def test_render_inventory_rejected_code_changed_label_on_approved_finding(tmp_path: Path) -> None:
    approved = _approved_finding()
    approved = approved.model_copy(
        update={
            "extra": {
                "kb": {
                    "state": "rejected_code_changed",
                    "decided_at": "2026-08-15T09:30:00+00:00",
                    "note": "",
                }
            }
        }
    )
    report = _fixed_report_result(approved)
    run = _FakeRunForInventory(tmp_path)

    text = render_inventory(run, [approved], report)

    assert "you rejected this on 2026-08-15, but the code has changed since; you approved it this time" in text


def test_render_inventory_unverified_label_on_approved_finding(tmp_path: Path) -> None:
    approved = _approved_finding().model_copy(
        update={"extra": {"kb": {"state": "rejected_unverified", "decided_at": "2026-08-15T09:30:00+00:00", "note": ""}}}
    )
    text = render_inventory(_FakeRunForInventory(tmp_path), [approved], _fixed_report_result(approved))
    assert "Sastrike could not verify whether the code changed; you approved it this time" in text
    assert "has changed since" not in text


def test_render_inventory_hidden_section_empty_and_pipe_escaping(tmp_path: Path) -> None:
    report = ReportResult(executive_summary="s", items=[])
    text = render_inventory(_FakeRunForInventory(tmp_path), [], report)
    hidden_part = text[text.index("## Hidden — you rejected these before"):]
    assert "_None._" in hidden_part
    assert "| Fingerprint |" not in hidden_part

    hidden = _hidden_rejected_finding()
    hidden = hidden.model_copy(update={
        "title": "a | b",
        "extra": {"kb": {**hidden.extra["kb"], "note": "safe | bound\nparam"}},
    })
    text = render_inventory(_FakeRunForInventory(tmp_path), [hidden], report)
    row = next(line for line in text.splitlines() if hidden.fingerprint in line and line.startswith("|"))
    assert "a \\| b" in row and "safe \\| bound param" in row
    assert row.count(" | ") == 5  # 6 columns: only the real separators remain unescaped


# ---------------------------------------------------------------- SARIF re-export (final statuses)


def test_sarif_reexport_with_final_statuses_validates_against_schema(tmp_path: Path) -> None:
    """loop.py's `_reexport_sarif_final` calls `export_sarif` on findings that have moved well past
    CANDIDATE (APPROVED/REJECTED/UNVERIFIED) -- the exported SARIF properties.status must reflect that
    final state and the document must still validate."""
    import json

    import jsonschema

    from sastrike.engine.sarif import export_sarif

    approved = _approved_finding()
    rejected = _rejected_finding()
    unverified = _unverified_finding()

    doc = export_sarif(
        [approved, rejected, unverified], run_id="run-1", target_root=tmp_path, engine_runs=[]
    )

    schema_path = (
        Path(__file__).resolve().parents[1] / "src" / "sastrike" / "engine" / "schemas" / "sarif-schema-2.1.0.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)

    statuses = {
        r["properties"]["status"]
        for run_doc in doc["runs"]
        for r in run_doc["results"]
    }
    assert statuses == {"approved", "rejected", "unverified"}


@pytest.mark.asyncio
async def test_executive_summary_gets_whole_run_totals_not_batch_totals(tmp_path):
    """Findings are batched for context size, but the summary that ships is the first batch's. Without
    whole-run totals in the prompt it wrote "15 verified findings" for a 52-finding run (lab run)."""
    from sastrike.agents.report import BATCH_SIZE, ReportAgent, run_report

    seen: list[str] = []

    class _Agent(ReportAgent):
        def __init__(self):
            pass

        async def generate_batch(self, approved, unverified_note=None, *, run_totals=None):
            seen.append(run_totals or "")
            return ReportResult(executive_summary="s", items=[])

    approved = [_finding(uid=f"f{i}", line=i + 1) for i in range(BATCH_SIZE + 3)]
    await run_report(_FakeRun(tmp_path), _Agent(), approved, [])
    assert len(seen) == 2, "should have batched"
    assert all(str(len(approved)) in s for s in seen), f"whole-run total missing from prompt: {seen}"


def test_inventory_collapses_duplicate_findings_of_one_root_cause():
    """Two engines flagging the same sink is corroboration, not two problems. Rendering both is the
    noise that makes people stop reading (observed: 52 rows for ~32 real issues on the lab run)."""
    from sastrike.report.inventory import collapse_duplicates

    a = _finding(uid="og", line=37)
    b = _finding(uid="ai", line=38)
    b = b.model_copy(update={"engine": Engine.AI_SAST, "fingerprint": b.fingerprint + "x"})
    far = _finding(uid="other", line=200)
    canon, merged = collapse_duplicates([a, b, far])
    assert len(canon) == 2, "same sink from two engines must collapse to one row"
    head = next(f for f in canon if f.location.start_line in (37, 38))
    assert set(merged[head.fingerprint]) == {str(Engine.OPENGREP), str(Engine.AI_SAST)}


def test_report_credits_every_engine_that_found_the_same_bug(tmp_path: Path) -> None:
    """Approving a finding approves one record. When the AI agent and a static engine both reported the
    same bug (same fingerprint), the AI's record stays 'validated', and the report used to credit the
    static engine alone, so it looked as if the AI review had found nothing."""
    run = _FakeRunForInventory(tmp_path)
    approved = _approved_finding().model_copy(update={"engine": Engine.OPENGREP, "corroborated_by": []})
    same_bug_from_ai = approved.model_copy(
        update={"id": "ai-copy", "engine": Engine.AI_SAST, "status": FindingStatus.VALIDATED, "corroborated_by": []}
    )
    report = _fixed_report_result(approved)
    text = render_inventory(run, [approved, same_bug_from_ai], report)
    both = ", ".join(sorted({str(approved.engine), str(Engine.AI_SAST)}))
    assert f"| {both} |" in text
    assert f"- Reported by: {both}" in text
