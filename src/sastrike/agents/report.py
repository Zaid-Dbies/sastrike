"""ReportAgent: supplies the human-facing prose (headline/what_happens/why_it_matters/how_to_fix) for
each approved finding, plus the executive summary. Every OTHER part of the inventory — evidence, flow,
CWE/OWASP/CVSS, fingerprint, the not-verified/rejected appendices — is rendered deterministically by
`report/inventory.py`, never by the model. No tools: `router.complete()`, not `complete_with_tools()`.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from sastrike.agents.base import Agent
from sastrike.agents.boundary import truncate_snippet
from sastrike.agents.prompt_loader import compose_system_prompt, load_prompt
from sastrike.agents.schemas import ReportItem, ReportResult
from sastrike.contracts.finding import Finding
from sastrike.orchestrator.run import atomic_write_json
from sastrike.router.base import ChatMessage

BATCH_SIZE = 15


def _chunks(items: list[Finding], n: int) -> list[list[Finding]]:
    return [items[i : i + n] for i in range(0, len(items), n)]


def _finding_block(f: Finding) -> str:
    """Rendered inside an `<untrusted>` block by the caller; snippets are truncated first."""
    flow = (
        " -> ".join(
            f"{s.kind}@{s.location.path}:{s.location.start_line}: {truncate_snippet(s.snippet)}" for s in f.flow
        )
        or "(no flow recorded)"
    )
    return (
        f"fingerprint={f.fingerprint}\n"
        f"category={f.category} cwe={f.cwe or '-'} severity={f.severity.value} confidence={f.confidence.value}\n"
        f"title={f.title}\n"
        f"location={f.location.path}:{f.location.start_line}\n"
        f"snippet: {truncate_snippet(f.snippet)!r}\n"
        f"description: {f.description}\n"
        f"flow: {flow}\n"
        f"corroborated_by: {[str(e) for e in f.corroborated_by]}\n"
    )


class ReportAgent(Agent):
    def system_prompt(self) -> str:
        return compose_system_prompt(load_prompt("report.md"))

    async def generate_batch(
        self,
        approved: list[Finding],
        unverified_note: str | None = None,
        *,
        run_totals: str | None = None,
    ) -> ReportResult:
        self.set_status("working", task=f"reporting {len(approved)} finding(s)")
        messages = self.build_messages(approved, unverified_note, run_totals=run_totals)
        result = await self.router.complete(
            agent=self.name, phase="report", messages=messages, response_model=ReportResult
        )
        return result.parsed

    def build_messages(
        self, approved: list[Finding], unverified_note: str | None = None, *, run_totals: str | None = None
    ) -> list[ChatMessage]:
        """The exact messages `generate_batch()` sends (also used by `sastrike egress-preview`)."""
        blocks = [self.as_untrusted(_finding_block(f), source=f"finding:{f.fingerprint}") for f in approved]
        header = (
            f"Write one FINDINGS INVENTORY entry for each of the following {len(approved)} approved, "
            "verified finding(s), plus an executive_summary covering the whole run."
        )
        if run_totals:
            # The summary must describe the WHOLE run, not this batch: findings are batched for context
            # size, and the first batch's summary is the one that ships. Without these totals it wrote
            # "15 verified findings" for a 52-finding run (observed on a test run).
            header += "\n" + run_totals
        parts = [header, *blocks]
        if unverified_note:
            parts.append(unverified_note)
        return [
            ChatMessage(role="system", content=self.system_prompt()),
            ChatMessage(role="user", content="\n\n".join(parts)),
        ]


def _unverified_note(unverified: list[Finding]) -> str | None:
    if not unverified:
        return None
    by_reason: dict[str, int] = {}
    for f in unverified:
        reason = f.extra.get("audit_verdict", "unverified")
        by_reason[reason] = by_reason.get(reason, 0) + 1
    return (
        "For your executive_summary ONLY (do not write an item for these — they are not approved): "
        f"{len(unverified)} finding(s) are not verified yet, breakdown by reason: {by_reason}."
    )


def report_batches(
    approved: list[Finding], unverified: list[Finding]
) -> list[tuple[list[Finding], str | None, str]]:
    """(batch, unverified_note, run_totals) per model call — the note goes with the first batch only."""
    note = _unverified_note(unverified)
    sev = Counter(f.severity.value for f in approved)
    run_totals = (
        f"WHOLE-RUN TOTALS for your executive_summary (these cover every batch, not just the "
        f"{min(BATCH_SIZE, len(approved))} findings shown here): {len(approved)} approved findings — "
        + ", ".join(f"{n} {s}" for s, n in sev.most_common())
        + ". Your executive_summary must use these totals."
    )
    return [(batch, note if i == 0 else None, run_totals) for i, batch in enumerate(_chunks(approved, BATCH_SIZE))]


async def run_report(run: Any, agent: ReportAgent, approved: list[Finding], unverified: list[Finding]) -> ReportResult:
    """Batches `approved` findings at `BATCH_SIZE` per model call, persists each batch's raw
    ReportResult under run_dir/agents/report/, and merges into one ReportResult. The first batch's
    executive_summary is used as the run's overall summary — every batch is given the full
    unverified-finding context, so it is written as a whole-run summary regardless of which batch it
    came from."""
    if not approved:
        return ReportResult(executive_summary="No findings were approved this run.", items=[])

    items: list[ReportItem] = []
    executive_summary = ""
    notes_parts: list[str] = []

    # One checkpoint unit per batch, `report:<n>`. Keying by index is safe HERE (unlike the
    # Auditor): batches are a pure function of the approved set, which the report step does not change,
    # so batch n is the same findings on resume. Write before mark: batch-n.json lands first; a done
    # unit whose file is missing (lost in a crash) is simply regenerated.
    checkpoint = getattr(run, "checkpoint", None)
    for i, (batch, note, run_totals) in enumerate(report_batches(approved, unverified)):
        unit = f"report:{i}"
        batch_path = run.run_dir / "agents" / "report" / f"batch-{i}.json"
        if checkpoint is not None and checkpoint.is_done(unit) and batch_path.is_file():
            result = ReportResult.model_validate_json(batch_path.read_text(encoding="utf-8"))
        else:
            result = await agent.generate_batch(batch, note, run_totals=run_totals)
            atomic_write_json(batch_path, result.model_dump(mode="json"))
            if checkpoint is not None:
                checkpoint.mark_done(unit)
                run.save_checkpoint()
        items.extend(result.items)
        if i == 0:
            executive_summary = result.executive_summary
        if result.notes:
            notes_parts.append(result.notes)

    return ReportResult(executive_summary=executive_summary, items=items, notes="; ".join(notes_parts) or None)
