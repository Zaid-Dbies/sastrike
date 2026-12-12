"""Human-in-the-loop checkpoint after the Auditor. `request_approval` lists every VALIDATED, non-duplicate finding
(the Auditor's true positives) for human review, pauses the run, and notifies; `apply_decisions`
(dashboard `POST /api/runs/{id}/approvals/{id}` or `sastrike approve`) turns approve/reject decisions
into VALIDATED -> APPROVED/REJECTED and, once every pending fingerprint is decided, resumes the run so
`loop.execute()` continues on to the Report phase.
"""

from __future__ import annotations

import contextlib
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Finding, FindingStatus
from sastrike.kb.codehash import finding_code_hash
from sastrike.kb.labels import HIDDEN, memory_marker
from sastrike.kb.store import Verdict, open_project_kb
from sastrike.logging import get_logger
from sastrike.notify.macos import notify
from sastrike.orchestrator.run import RunStatus, atomic_write_json
from sastrike.orchestrator.state import IllegalTransition, transition

log = get_logger(__name__)

Decision = Literal["approve", "reject"]


class PendingFinding(BaseModel):
    fingerprint: str
    verdict: str
    severity: str
    title: str
    # Memory: {"state", "decided_at", "note"} from the finding's extra["kb"] (kb/filter.py) when
    # the user decided this fingerprint before, else None. Render with kb.labels.memory_label.
    memory: dict[str, Any] | None = None


class Approval(BaseModel):
    id: str
    kind: str = "audit"
    run_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    pending: dict[str, PendingFinding] = Field(default_factory=dict)
    decisions: dict[str, Decision] = Field(default_factory=dict)
    # Memory: how many findings memory hid from this review (you rejected them before, code unchanged).
    hidden: int = 0
    # Memory: decisions from this session that look general enough to share (kb/share.py).
    share_suggestions: int = 0

    @property
    def is_resolved(self) -> bool:
        return set(self.pending) <= set(self.decisions)


def _approvals_path(run: Any) -> Path:
    return run.run_dir / "approvals.json"


def _load_all_findings(run: Any) -> list[Finding]:
    """Last line per finding `id` in the append-only findings.jsonl — the current state."""
    path = run.run_dir / "findings.jsonl"
    if not path.exists():
        return []
    last: dict[str, Finding] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            f = Finding.model_validate_json(line)
            last[f.id] = f
    return list(last.values())


def persist_findings(findings: list[Finding], run: Any) -> None:
    """Append each Finding's new state to the run's append-only findings.jsonl, and tell any
    listener (the dashboard) via FINDING_UPDATED. Shared by approvals.py and
    kb/filter.py -- both need the exact same atomic-append + notify pattern."""
    path = run.run_dir / "findings.jsonl"
    with path.open("a", encoding="utf-8") as fh:
        for f in findings:
            fh.write(f.model_dump_json() + "\n")
            run.bus.emit(EventKind.FINDING_UPDATED, **f.model_dump(mode="json"))


def _record_verdicts(run: Any, decided: list[Finding]) -> None:
    """Memory: store the USER's decisions only -- `sastrike approve` and the dashboard call
    `apply_decisions` with the default `record_in_kb=True`; `loop.py`'s
    `--auto-approve-true-positives` shortcut passes `record_in_kb=False` and never reaches here.
    Auditor/AI verdicts are never recorded, only what a human approved/rejected here.

    A KB problem must never break the approval flow -- ANY exception (I/O, sqlite, a bad finding
    field, ...) is caught and logged, never raised. Called after approvals.json is written.
    """
    try:
        kb = open_project_kb(run)
    except Exception as exc:
        log.warning("approvals.kb_write_failed", run_id=run.run_id, error=str(exc), exc_info=True)
        return
    try:
        now = datetime.now(UTC)
        for f in decided:
            kb.record(
                Verdict(
                    fingerprint=f.fingerprint,
                    rule_id=f.rule_id,
                    category=f.category,
                    engine=str(f.engine),
                    path=f.location.path,
                    start_line=f.location.start_line,
                    symbol=f.location.symbol,
                    stack=f.stack,
                    decision="real" if f.status == FindingStatus.APPROVED else "not_a_bug",
                    note="",
                    code_hash=finding_code_hash(run, f.location.path, f.location.start_line, f.location.end_line),
                    run_id=run.run_id,
                    decided_at=now,
                )
            )
    except Exception as exc:
        log.warning("approvals.kb_write_failed", run_id=run.run_id, error=str(exc), exc_info=True)
    finally:
        try:
            kb.close()
        except Exception:
            log.warning("approvals.kb_close_failed", run_id=run.run_id, exc_info=True)


def canonical_by_fingerprint(findings: list[Finding]) -> dict[str, Finding]:
    """One Finding per fingerprint, preferring a non-duplicate (canonical) record over one the
    Auditor marked `duplicate_of` -- decisions are made on canonicals; duplicates ride along."""
    by_fp: dict[str, Finding] = {}
    for f in findings:
        current = by_fp.get(f.fingerprint)
        if current is None or (current.duplicate_of is not None and f.duplicate_of is None):
            by_fp[f.fingerprint] = f
    return by_fp


def request_approval(run: Any, findings: list[Finding] | None = None) -> Approval:
    """Lists every currently-VALIDATED, non-duplicate finding for human review; persists
    `run_dir/approvals.json`, emits `approval.requested`, sends a macOS notification, and pauses the
    run (`status=PAUSED`, `phase='approval'`)."""
    all_findings = findings if findings is not None else _load_all_findings(run)
    canonical = canonical_by_fingerprint(all_findings)
    pending_findings = [f for f in canonical.values() if f.status == FindingStatus.VALIDATED and f.duplicate_of is None]
    pending_findings.sort(key=lambda f: (f.severity.value, f.location.path, f.location.start_line))

    approval_id = f"approval-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}"
    pending = {
        f.fingerprint: PendingFinding(
            fingerprint=f.fingerprint,
            verdict=f.extra.get("audit_verdict", "true_positive"),
            severity=f.severity.value,
            title=f.title,
            memory=memory_marker(f.extra),
        )
        for f in pending_findings
    }
    hidden = sum(
        1
        for f in canonical.values()
        if f.status == FindingStatus.REJECTED and (memory_marker(f.extra) or {}).get("state") == HIDDEN
    )
    approval = Approval(id=approval_id, run_id=run.run_id, pending=pending, hidden=hidden)
    atomic_write_json(_approvals_path(run), approval.model_dump(mode="json"))

    counts = Counter(p.severity for p in pending.values())
    run.bus.emit(
        EventKind.APPROVAL_REQUESTED,
        approval_id=approval.id,
        approval_kind=approval.kind,
        run_id=run.run_id,
        counts=dict(counts),
        total=len(pending),
        hidden=hidden,
    )

    run.manifest.status = RunStatus.PAUSED
    run.manifest.phase = "approval"
    run.save()
    run.bus.emit(EventKind.RUN_PAUSED, reason="checkpoint", approval_id=approval.id)

    notify(
        f"Sastrike: {len(pending)} finding(s) await your review",
        f"Run {run.run_id}: {len(pending)} finding(s) ready for approve/reject.",
        enabled=run.cfg.notifications.macos,
        bus=run.bus,
    )
    return approval


def pending(run: Any) -> Approval | None:
    path = _approvals_path(run)
    if not path.exists():
        return None
    return Approval.model_validate_json(path.read_text(encoding="utf-8"))


def apply_decisions(
    run: Any,
    approval_id: str,
    decisions: dict[str, Decision] | None = None,
    *,
    all_true_positives: bool = False,
    record_in_kb: bool = True,
) -> Approval:
    """Applies fingerprint -> approve|reject decisions (VALIDATED -> APPROVED/REJECTED). With
    `all_true_positives=True` every still-pending fingerprint is approved (any explicit `decisions`
    passed alongside still win for their fingerprints, e.g. to reject one out of the batch). Findings
    the Auditor marked `needs_manual`/`needs_dynamic` are never in `approval.pending` in the first
    place (they were never VALIDATED by the Auditor) so they are left UNVERIFIED, untouched, exactly as
    intended for the "approve all true positives" shortcut.

    `record_in_kb` (default True): memory stores only the USER's own decisions (`sastrike
    approve` and the dashboard, which never pass this kwarg). `loop.py`'s
    `--auto-approve-true-positives` shortcut is not a human decision and passes `record_in_kb=False`.

    Once every pending fingerprint has a decision, emits `approval.resolved` and resumes the run
    (PAUSED -> RUNNING) so `loop.execute()`'s resume path continues on to Report.
    """
    approval = pending(run)
    if approval is None or approval.id != approval_id:
        raise ValueError(f"no such approval {approval_id!r} for run {run.run_id!r}")

    was_resolved = approval.is_resolved
    merged: dict[str, Decision] = {}
    if all_true_positives:
        merged.update({fp: "approve" for fp in approval.pending})
    merged.update(decisions or {})

    all_findings = _load_all_findings(run)
    canonical = canonical_by_fingerprint(all_findings)

    updated: list[Finding] = []
    # Other records of the same bug. Two engines reporting one bug gives two records with one
    # fingerprint; the decision is about the bug, so every one of those records gets it.
    siblings: list[Finding] = []
    for fp, decision in merged.items():
        if fp not in approval.pending:
            log.warning("approvals.unknown_fingerprint", run_id=run.run_id, fingerprint=fp)
            continue
        if fp in approval.decisions:
            continue  # already decided -- idempotent re-post
        f = canonical.get(fp)
        if f is None:
            log.warning("approvals.finding_missing", run_id=run.run_id, fingerprint=fp)
            continue
        target = FindingStatus.APPROVED if decision == "approve" else FindingStatus.REJECTED
        try:
            nf = transition(f, target, f"human decision: {decision}")
        except IllegalTransition:
            log.warning(
                "approvals.illegal_transition", fingerprint=fp, from_status=f.status.value, to=target.value
            )
            continue
        updated.append(nf)
        approval.decisions[fp] = decision
        for other in all_findings:
            if other.fingerprint == fp and other.id != f.id and other.status == FindingStatus.VALIDATED:
                with contextlib.suppress(IllegalTransition):
                    siblings.append(transition(other, target, f"human decision: {decision} (same finding as {f.id})"))

    if updated:
        persist_findings(updated + siblings, run)

    atomic_write_json(_approvals_path(run), approval.model_dump(mode="json"))

    if approval.is_resolved:
        run.bus.emit(
            EventKind.APPROVAL_RESOLVED,
            approval_id=approval.id,
            run_id=run.run_id,
            decisions=dict(approval.decisions),
        )
        if run.manifest.status == RunStatus.PAUSED:
            run.manifest.status = RunStatus.RUNNING
            run.manifest.phase = None
            run.save()

    # Memory last: the approval is already persisted and (if complete) resolved above, so no KB problem
    # can ever leave it unresolved. _record_verdicts never raises.
    if updated and record_in_kb:
        _record_verdicts(run, updated)
        if approval.is_resolved and not was_resolved:
            _suggest_sharing(run, approval)

    return approval


def _suggest_sharing(run: Any, approval: Approval) -> None:
    """Memory, after a HUMAN approval session resolves: count this session's decisions that
    look general (kb/share.py heuristic) and point the user at `sastrike kb share` -- a LOG event (the
    dashboard's log panel) plus `approval.share_suggestions` (printed by `sastrike approve`). Never shares
    anything itself, never for a kb.no_share_suggest project, and never raises."""
    try:
        from sastrike.kb.share import suggest_after_session, suggestion_line

        n = suggest_after_session(run, set(approval.decisions))
        if n <= 0:
            return
        approval.share_suggestions = n
        atomic_write_json(_approvals_path(run), approval.model_dump(mode="json"))
        run.bus.emit(EventKind.LOG, level="info", message=f"memory: {suggestion_line(n)}", share_suggestions=n)
    except Exception as exc:
        log.warning("approvals.share_suggest_failed", run_id=run.run_id, error=str(exc), exc_info=True)
