"""SastAgent: the AI SAST agent.

One `run_slice(ctx)` call = one `router.complete_with_tools()` round trip (agent='sast',
phase='ai-sast', response_model=SastResult, tools=build_tools(...)), converting every FindingDraft the
model returns into a real `contracts.Finding` (engine=AI_SAST), then running it through the shared
anti-hallucination validator (validation/validator.py) PLUS this agent's own flow-step validation —
every hop in `finding.flow` must independently cite real text, not just the sink line the top-level
validator checks.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sastrike.agents.base import Agent
from sastrike.agents.context import SliceContext, render_slice_prompt
from sastrike.agents.prompt_loader import compose_system_prompt, load_prompt
from sastrike.agents.schemas import FindingDraft, SastResult
from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import (
    CVSS31,
    Engine,
    Finding,
    FindingStatus,
    FlowStep,
    Location,
    normalize_snippet,
)
from sastrike.index.fingerprint import finalize_fingerprint
from sastrike.logging import get_logger
from sastrike.orchestrator.run import append_jsonl, atomic_write_json, stamp_lifecycle
from sastrike.orchestrator.state import IllegalTransition, transition
from sastrike.redaction.snippets import SnippetSource
from sastrike.validation.validator import validate_and_emit

log = get_logger(__name__)

FLOW_WINDOW = 3  # same window the top-level validator uses (validation/validator.py: WINDOW_LINES)


class SastAgent(Agent):
    """name='sast', role='AI SAST'. Holds no target/redacted state of its own beyond what `run`
    already carries — `run.run_dir`, `run.target.root`, `run.bus`, `run.router` — plus the
    AnalysisSet, needed to enforce "drafts outside the analysis set are DROPPED"."""

    def __init__(
        self, *, run: Any, aset: Any, redacted_root: Path | None = None, max_turns: int = 12,
        db: Any = None,
    ) -> None:
        super().__init__("sast", "AI SAST", bus=run.bus, router=run.router)
        self.run = run
        self.aset = aset
        self.redacted_root = redacted_root if redacted_root is not None else (run.run_dir / "redacted")
        self.db = db  # the code index: names the enclosing symbol for the fingerprint (None → no symbol)
        self.max_turns = max_turns
        self.tool_calls_count = 0

    def system_prompt(self) -> str:
        return compose_system_prompt(load_prompt("sast.md"))

    async def run_slice(
        self, ctx: SliceContext, *, tools: list[Any] | None = None, index: int = 0, total: int = 0,
        global_ctx: Any = None, cache_key: str | None = None,
    ) -> tuple[list[Finding], SastResult]:
        self.set_status("working", task=f"slice {ctx.name} ({index}/{total})")
        messages = render_slice_prompt(ctx, global_ctx)

        result = await self.router.complete_with_tools(
            agent="sast", phase="ai-sast", messages=messages, response_model=SastResult,
            tools=tools or [], max_turns=self.max_turns, cache_key=cache_key,
        )
        self.tool_calls_count += len(getattr(result, "tool_calls", None) or [])
        sast_result: SastResult = result.parsed

        raw_findings = [
            stamp_lifecycle(self._draft_to_finding(d, ctx, sast_result)) for d in sast_result.findings
        ]

        findings_path = self.run.run_dir / "findings.jsonl"
        for f in raw_findings:
            append_jsonl(findings_path, f.model_dump(mode="json"))
            self.bus.emit(EventKind.FINDING_EMITTED, **f.model_dump(mode="json"))

        # Drafts outside the analysis set are DROPPED here, before validate_all ever gets to them:
        # the file may well exist and the snippet may well match (the analysis-set exclusion is an
        # authorization boundary, not a truth check), and validate_all's own IllegalTransition
        # fallback would otherwise overwrite our note with whatever it found on disk while correctly
        # leaving the terminal DROPPED status alone.
        analysis_paths = _analysis_set_paths(self.aset)
        in_set, out_of_set = [], []
        for f in raw_findings:
            if f.location.path in analysis_paths:
                in_set.append(f)
            else:
                out_of_set.append(transition(f, FindingStatus.DROPPED, "path not in analysis set"))

        for f in out_of_set:
            append_jsonl(findings_path, f.model_dump(mode="json"))
            self.bus.emit(EventKind.FINDING_UPDATED, **f.model_dump(mode="json"))

        validated = out_of_set + validate_and_emit(in_set, self.run, redacted_root=self.redacted_root)

        final: list[Finding] = []
        for f in validated:
            f2 = validate_flow_steps(f, self.redacted_root)
            if f2 is not f:
                append_jsonl(findings_path, f2.model_dump(mode="json"))
                self.bus.emit(EventKind.FINDING_UPDATED, **f2.model_dump(mode="json"))
            final.append(f2)

        if sast_result.injection_attempts_seen:
            self.bus.emit(
                EventKind.LOG, level="warning",
                message=f"prompt injection attempt(s) seen while analyzing slice {ctx.slice_id!r}",
                quotes=sast_result.injection_attempts_seen,
            )

        self._persist_raw(ctx.slice_id, sast_result)
        self.set_status("waiting", task=f"slice {ctx.name} ({index}/{total}) done")
        return final, sast_result

    # ---------------------------------------------------------------- internals

    def _draft_to_finding(self, draft: FindingDraft, ctx: SliceContext, result: SastResult) -> Finding:
        flow = [
            FlowStep(
                kind=step.kind,
                location=Location(path=step.path, start_line=step.line, end_line=step.line),
                snippet=step.snippet, note=step.note,
            )
            for step in draft.flow
        ]

        cvss: CVSS31 | None = None
        try:
            cvss = CVSS31(vector=draft.cvss_vector, base_score=draft.cvss_score)
        except ValidationError:
            log.warning("sast.cvss_vector_unusable", vector=draft.cvss_vector, path=draft.path)

        finding = Finding(
            id=str(uuid.uuid4()), fingerprint="", fingerprint_loc="",  # set last, below
            engine=Engine.AI_SAST, rule_id=f"ai-sast.{draft.category}", category=draft.category,
            title=draft.title, description=draft.description, cwe=draft.cwe, owasp_2021=draft.owasp_2021,
            cvss=cvss, severity=draft.severity, confidence=draft.confidence,
            location=Location(path=draft.path, start_line=draft.start_line, end_line=draft.end_line, symbol=draft.symbol),
            snippet=draft.snippet, flow=flow, status=FindingStatus.CANDIDATE,
            run_id=self.run.run_id, agent="sast", stack=ctx.stack,
            extra={
                "view": "redacted", "slice_id": ctx.slice_id, "route": draft.route,
                "corroborates": draft.corroborates,
                "flow_verdicts": [v.model_dump(mode="json") for v in result.flow_verdicts],
            },
        )
        # Applied last: the model's category spelling, symbol and snippet are NOT the identity —
        # the family, the real line from the redacted view and the index's enclosing symbol are.
        return finalize_fingerprint(finding, snippets=SnippetSource(self.redacted_root), db=self.db)

    def _persist_raw(self, slice_id: str, result: SastResult) -> None:
        safe_name = slice_id.replace("/", "_").replace(":", "_")
        path = self.run.run_dir / "agents" / "sast" / f"{safe_name}.json"
        atomic_write_json(path, result.model_dump(mode="json"))


def _analysis_set_paths(aset: Any) -> set[str]:
    return {e.path for e in aset.entries if e.included}


def _safe_resolve(root: Path, rel_path: str) -> Path | None:
    """Same contract as validation/validator.py's private helper, kept local so this module doesn't
    reach into another module's internals: resolve root/rel_path and require it stays under root."""
    resolved_root = root.resolve()
    candidate = resolved_root / rel_path
    try:
        resolved = candidate.resolve()
        resolved.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    return resolved


def _check_flow_step(step: FlowStep, redacted_root: Path) -> tuple[bool, str]:
    resolved = _safe_resolve(redacted_root, step.location.path)
    if resolved is None or not resolved.is_file():
        return False, "file not found in the redacted view"
    text = resolved.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    line = step.location.start_line
    if line < 1 or line > len(lines):
        return False, "line out of range"
    lo, hi = max(1, line - FLOW_WINDOW), min(len(lines), line + FLOW_WINDOW)
    window = normalize_snippet("\n".join(lines[lo - 1 : hi]))
    snippet = normalize_snippet(step.snippet)
    if snippet and snippet in window:
        return True, ""
    return False, f"snippet not found within lines {lo}-{hi}"


def validate_flow_steps(finding: Finding, redacted_root: Path) -> Finding:
    """Every FlowStepDraft-derived hop must independently cite real text within ±FLOW_WINDOW lines of
    where it says it is, in the redacted view (the view the emitter saw). A failed SINK step downgrades
    the whole finding to UNVERIFIED (kept for visibility). A failed non-sink step is just dropped from
    `flow`, with a note — the finding's own top-level status (set by validate_all) is untouched.
    No-op for findings the top-level validator already dropped, or with no `flow` to check."""
    if finding.status not in (FindingStatus.VALIDATED, FindingStatus.UNVERIFIED) or not finding.flow:
        return finding

    kept: list[FlowStep] = []
    notes: list[str] = []
    sink_failed = False
    for step in finding.flow:
        ok, why = _check_flow_step(step, redacted_root)
        if ok:
            kept.append(step)
            continue
        if step.kind == "sink":
            sink_failed = True
            kept.append(step)  # keep for visibility; the finding as a whole gets flagged instead
            notes.append(f"flow sink step {step.location.path}:{step.location.start_line} unverifiable: {why}")
        else:
            notes.append(f"flow step ({step.kind}) {step.location.path}:{step.location.start_line} dropped: {why}")

    if not notes:
        return finding

    note_text = "; ".join(notes)
    if finding.validation_note:
        note_text = f"{finding.validation_note} | {note_text}"

    if sink_failed and finding.status == FindingStatus.VALIDATED:
        try:
            return transition(finding, FindingStatus.UNVERIFIED, note_text).model_copy(update={"flow": kept})
        except IllegalTransition:
            log.warning("sast.flow_downgrade_illegal_transition", fingerprint=finding.fingerprint)

    return finding.model_copy(update={"flow": kept, "validation_note": note_text})
