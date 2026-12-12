"""Memory filter: before a run asks the human to review VALIDATED findings, check whether
the *same person* already decided this exact fingerprint on this exact code in a previous run.

Only the USER's own decisions are ever consulted here (see kb/store.py, orchestrator/approvals.py
`_record_verdicts`) -- Auditor/AI verdicts and `--auto-approve-true-positives` are never stored, so
they can never surface through this filter either.

Rules:
  - latest verdict `not_a_bug` AND the code around the finding is byte-identical to what was hashed
    when the user decided -> HIDE (VALIDATED -> REJECTED, `extra["kb"]["state"] = "hidden"`).
  - latest verdict `not_a_bug` but the code changed -> SHOW, unchanged status, labelled
    `"rejected_code_changed"`; if a hash could not be computed (now or when the user decided) -> SHOW,
    labelled `"rejected_unverified"` ("Sastrike could not verify whether the code changed").
  - latest verdict `real` -> SHOW, unchanged status, labelled `"confirmed"`.
  - no verdict for this fingerprint, or the finding already carries `extra["kb"]` (already processed
    by a previous call for this run -- resume safety) -> left alone entirely.
  - no project KB file on disk for this target -> no-op. This module never creates one (unlike
    `open_project_kb`, which does) -- a run that has never recorded a human decision must not grow a
    kb/ directory just because a report was rendered.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Finding, FindingStatus, normalize_snippet
from sastrike.index.db import CodeIndexDB, enclosing_symbol
from sastrike.kb.codehash import finding_code_hash
from sastrike.kb.labels import REJECTED_CODE_CHANGED, REJECTED_UNVERIFIED
from sastrike.kb.store import ProjectKB, project_kb_path
from sastrike.logging import get_logger
from sastrike.orchestrator.approvals import canonical_by_fingerprint, persist_findings
from sastrike.orchestrator.state import transition
from sastrike.redaction.snippets import SnippetSource

log = get_logger(__name__)


def apply_memory_filter(run: Any, findings: list[Finding]) -> list[Finding]:
    """Marks/hides findings the user already decided on, for findings this exact fingerprint has a
    verdict for in `run`'s project KB. Returns only the findings that were changed (already-persisted
    to findings.jsonl and emitted as FINDING_UPDATED) -- findings with no matching verdict, or that
    were already processed (carry `extra["kb"]`), are returned as-is by the caller, not by this
    function."""
    kb_path = project_kb_path(run.cfg.kb_path(), run.target.name, Path(run.target.root))
    if not kb_path.exists():
        return []

    canonical = canonical_by_fingerprint(findings)
    candidates = [
        f
        for f in canonical.values()
        if f.status == FindingStatus.VALIDATED and f.duplicate_of is None and "kb" not in f.extra
    ]
    if not candidates:
        return []

    try:
        kb = ProjectKB.open(kb_path)
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.filter_open_failed", run_id=run.run_id, error=str(exc))
        return []

    updated: list[Finding] = []
    hidden = changed = confirmed = 0
    view = SnippetSource(Path(run.run_dir) / "redacted")
    index_db = _open_index(run)
    try:
        for f in candidates:
            try:
                verdict = _latest_verdict(kb, f, view, index_db)
            except sqlite3.Error as exc:
                log.warning("kb.filter_read_failed", run_id=run.run_id, error=str(exc))
                continue
            if verdict is None:
                continue

            current_hash = finding_code_hash(run, f.location.path, f.location.start_line, f.location.end_line)
            decided_at_iso = verdict.decided_at.isoformat()

            if verdict.decision == "not_a_bug":
                if current_hash is not None and current_hash == verdict.code_hash:
                    nf = transition(
                        f,
                        FindingStatus.REJECTED,
                        _hidden_note(verdict),
                    )
                    kb_marker = {"state": "hidden", "decided_at": decided_at_iso, "note": verdict.note}
                    hidden += 1
                else:
                    nf = f
                    # A missing hash (either side) means we could not verify -- never claim it changed.
                    state = (
                        REJECTED_UNVERIFIED
                        if current_hash is None or verdict.code_hash is None
                        else REJECTED_CODE_CHANGED
                    )
                    kb_marker = {"state": state, "decided_at": decided_at_iso, "note": verdict.note}
                    changed += 1
            else:  # "real"
                nf = f
                kb_marker = {"state": "confirmed", "decided_at": decided_at_iso, "note": verdict.note}
                confirmed += 1

            nf = nf.model_copy(update={"extra": {**nf.extra, "kb": kb_marker}})
            updated.append(nf)
    finally:
        kb.close()
        if index_db is not None:
            index_db.close()

    if updated:
        persist_findings(updated, run)

    log.info("kb.filter_applied", run_id=run.run_id, hidden=hidden, changed=changed, confirmed=confirmed)
    run.bus.emit(
        EventKind.LOG,
        level="info",
        message=f"memory: {hidden} hidden (you rejected before, code unchanged), "
        f"{changed} shown (you rejected before, code changed since or could not be verified), "
        f"{confirmed} confirmed by you before",
        hidden=hidden,
        changed=changed,
        confirmed=confirmed,
    )

    return updated


def _latest_verdict(kb: ProjectKB, f: Finding, view: SnippetSource, db: Any = None) -> Any:
    """Exact fingerprint first; on a miss, the one-release legacy fallback (kb/store.py
    `latest_legacy`) on (path, family, normalized real line from this run's redacted view) — only for
    verdicts recorded before the fingerprint recipe change — and, when the code index `db` is available,
    only if the verdict's recorded line sits in the same enclosing symbol as the finding."""
    verdict = kb.latest(f.fingerprint)
    if verdict is not None or not view.in_view(f.location.path):
        return verdict
    path = f.location.path
    symbol_at = None
    if db is not None:
        def symbol_at(n: int) -> str | None:
            sym = enclosing_symbol(db, path, n)
            return (sym.qualified_name or sym.name) if sym is not None else None
    return kb.latest_legacy(
        path=path, category=f.category,
        normalized_line=normalize_snippet(view.line(path, f.location.start_line)),
        line_at=lambda n: view.line(path, n),
        symbol=symbol_at(f.location.start_line) if symbol_at is not None else None,
        symbol_at=symbol_at,
    )


def _open_index(run: Any) -> CodeIndexDB | None:
    """This run's code index, if it has one — never created here."""
    path = Path(run.run_dir) / "index.sqlite"
    if not path.is_file():
        return None
    try:
        return CodeIndexDB(path)
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.filter_index_open_failed", run_id=run.run_id, error=str(exc))
        return None


def _hidden_note(verdict: Any) -> str:
    return f"hidden: you rejected this on {verdict.decided_at.strftime('%Y-%m-%d')}"


def reconcile_carried_rejections(run: Any, carried: list[Finding], user_rejected: set[str]) -> list[Finding]:
    """INCREMENTAL carry-forward (orchestrator/loop.py `_step_carry_forward`): a baseline finding the
    USER rejected (by an approval decision, or hidden by this memory) is copied forward REJECTED --
    without this it would bypass memory entirely: `kb forget` could never bring it back, and it would
    land in "Rejected as false positive" instead of "Hidden".

    For each carried finding that is REJECTED and whose fingerprint is in `user_rejected`:
      - latest verdict `not_a_bug` AND this run's code hash is known and equals the stored one ->
        carried REJECTED and marked hidden exactly like `apply_memory_filter` does;
      - otherwise (verdict forgotten, the user later said `real`, code changed, or a hash could not be
        computed) -> carried as VALIDATED with no `kb` marker, so it reaches this run's approval step,
        where `apply_memory_filter` labels it (or not, if forgotten) and the user reviews it again.
    The carried copy is a NEW record in this run (new id) -- a fresh lifecycle, not a transition out of
    the terminal REJECTED state, so `state.transition` is not involved.

    Read-only: no project KB file -> `carried` is returned unchanged (today's behaviour), and any KB
    open/read error also leaves the affected findings unchanged."""
    kb_path = project_kb_path(run.cfg.kb_path(), run.target.name, Path(run.target.root))
    if not kb_path.exists():
        return carried
    targets = [f for f in carried if f.status == FindingStatus.REJECTED and f.fingerprint in user_rejected]
    if not targets:
        return carried
    try:
        kb = ProjectKB.open(kb_path)
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.carry_open_failed", run_id=run.run_id, error=str(exc))
        return carried

    replaced: dict[str, Finding] = {}
    hidden = reopened = 0
    try:
        for f in targets:
            try:
                verdict = kb.latest(f.fingerprint)
            except sqlite3.Error as exc:
                log.warning("kb.carry_read_failed", run_id=run.run_id, error=str(exc))
                continue
            current_hash = finding_code_hash(run, f.location.path, f.location.start_line, f.location.end_line)
            extra = {k: v for k, v in f.extra.items() if k != "kb"}
            if (
                verdict is not None
                and verdict.decision == "not_a_bug"
                and current_hash is not None
                and current_hash == verdict.code_hash
            ):
                extra["kb"] = {"state": "hidden", "decided_at": verdict.decided_at.isoformat(), "note": verdict.note}
                replaced[f.id] = f.model_copy(update={"validation_note": _hidden_note(verdict), "extra": extra})
                hidden += 1
            else:
                replaced[f.id] = f.model_copy(
                    update={
                        "status": FindingStatus.VALIDATED,
                        "validation_note": "memory: re-opened for your review (no matching unchanged rejection)",
                        "extra": extra,
                    }
                )
                reopened += 1
    finally:
        kb.close()

    log.info("kb.carry_reconciled", run_id=run.run_id, hidden=hidden, reopened=reopened)
    return [replaced.get(f.id, f) for f in carried]
