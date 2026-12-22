"""Orchestrates the Auditor over every cluster of a run's findings: cluster -> batch -> AuditorAgent.audit()
-> apply_audit_result() -> persist + checkpoint."""

from __future__ import annotations

from collections import deque
from typing import Any

from sastrike.agents.auditor import AuditorAgent, apply_audit_result, batch_clusters
from sastrike.agents.clusters import Cluster, cluster_findings
from sastrike.agents.schemas import AuditResult
from sastrike.agents.tools import build_tools
from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Engine, Finding
from sastrike.governor.budget import BudgetPaused
from sastrike.logging import get_logger
from sastrike.orchestrator.checkpoint import append_lines_durably
from sastrike.orchestrator.run import atomic_write_json
from sastrike.redaction.redactor import redacted_reason
from sastrike.router.common import ModelRefusedError, NoAnswerError

log = get_logger(__name__)


def _load_findings(run: Any) -> list[Finding]:
    """Last line per finding `id` in the append-only findings.jsonl — the current state."""
    path = run.run_dir / "findings.jsonl"
    if not path.exists():
        return []
    last_by_id: dict[str, Finding] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        f = Finding.model_validate_json(line)
        last_by_id[f.id] = f
    return list(last_by_id.values())


def _persist(findings: list[Finding], run: Any) -> None:
    """Durable append (fsync) — the batch's cluster units are marked done only after this returns."""
    append_lines_durably(run.run_dir / "findings.jsonl", [f.model_dump_json() for f in findings])
    for f in findings:
        run.bus.emit(EventKind.FINDING_UPDATED, **f.model_dump(mode="json"))


# Engines whose findings the Auditor does not re-check. A dependency advisory is a database fact matched
# to an exact package version: there is no code to weigh, so a model call adds cost and no judgement.
# These findings keep their status and still go to the person's review like any other.
NOT_AUDITED: frozenset[Engine] = frozenset({Engine.SCA})


def auditable(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.engine not in NOT_AUDITED]


async def run_auditor(run: Any, db: Any, aset: Any) -> list[Finding]:
    """Runs every audit batch not already checkpointed, applies verdicts, and returns the current view
    of every finding (already-VALIDATED/UNVERIFIED ones the Auditor never saw are passed through
    unchanged). Propagates BudgetPaused so loop.py can pause the run like any other phase."""
    bus = run.bus
    agent = AuditorAgent("auditor", "Auditor", bus=bus, router=run.router)
    agent.spawn()

    findings = _load_findings(run)
    findings_by_fp = {f.fingerprint: f for f in findings}
    clusters = cluster_findings(auditable(findings))
    if not clusters:
        log.info("auditor.no_clusters", run_id=run.run_id)
        agent.set_status("done")
        agent.done()
        return findings

    redacted_root = run.run_dir / "redacted"
    tools = build_tools(run, db, redacted_root, aset)
    # Checkpoint per cluster id, never per batch position: only clusters not yet audited are
    # batched, so a rejection before a pause cannot shift which clusters a resumed run skips.
    batches = batch_clusters([c for c in clusters if not run.checkpoint.is_done(c.unit)])

    # A queue, not a plain loop: a batch the Auditor cannot answer for is cut in half and put back, so
    # one unreadable answer costs the verdict of one cluster and not of the whole scan.
    queue: deque[list[Cluster]] = deque(batches)
    done = 0
    unanswered: list[Cluster] = []
    while queue:
        batch = queue.popleft()
        done += 1
        task = f"audit batch {done}/{done + len(queue)}"
        agent.set_status("working", task=task)
        clusters_by_id: dict[str, Cluster] = {c.id: c for c in batch}

        try:
            result = await agent.audit(
                batch, db, redacted_root, tools=tools, cache_key=f"sastrike:{run.run_id}:audit"
            )
        except BudgetPaused:
            agent.set_status("paused", task=task)
            raise
        except (NoAnswerError, ModelRefusedError) as exc:
            reason = redacted_reason(exc, getattr(getattr(run, "cfg", None), "redaction", None))
            log.warning("auditor.batch_failed", run_id=run.run_id, clusters=len(batch), reason=reason)
            if len(batch) > 1:
                middle = len(batch) // 2
                queue.extendleft([batch[middle:], batch[:middle]])
                continue
            # Alone and still no answer: the finding stays for the person to judge. Its cluster is
            # checkpointed only when the whole audit is over (below), so a scan cut short before
            # that asks the Auditor about it once more.
            unanswered.append(batch[0])
            updated, warnings = apply_audit_result(clusters_by_id, AuditResult(verdicts=[]), redacted_root=redacted_root)
            for w in warnings:
                log.warning("auditor.verdict_warning", run_id=run.run_id, detail=w)
            for f in updated:
                findings_by_fp[f.fingerprint] = f
            _persist(updated, run)
            continue

        # Named by the batch's first cluster id: positions restart at 0 on resume and would overwrite.
        atomic_write_json(
            run.run_dir / "agents" / "auditor" / f"batch-{batch[0].id[:12]}.json", result.model_dump(mode="json")
        )

        updated, warnings = apply_audit_result(clusters_by_id, result, redacted_root=redacted_root)
        for w in warnings:
            log.warning("auditor.verdict_warning", run_id=run.run_id, detail=w)
            bus.emit(EventKind.LOG, level="warning", message=w)
        for f in updated:
            findings_by_fp[f.fingerprint] = f
        _persist(updated, run)

        if result.injection_attempts_seen:
            bus.emit(
                EventKind.LOG,
                level="warning",
                message=f"auditor saw possible prompt injection: {result.injection_attempts_seen}",
            )

        for c in batch:
            run.checkpoint.mark_done(c.unit)
        run.save_checkpoint()

    if unanswered:
        # The audit is over: no verdict is now these groups' result. Asking again on a later resume
        # (the one that follows the person's approval, say) would confirm a finding after the
        # approval step, where nobody is shown it and no report lists it.
        for cluster in unanswered:
            run.checkpoint.mark_done(cluster.unit)
        run.save_checkpoint()
        bus.emit(
            EventKind.LOG,
            level="warning",
            message=(
                f"The Auditor could not give a verdict for {len(unanswered)} finding group(s): the model's "
                "answer could not be read. They are marked unverified for you to judge, and the report "
                "lists them as not verified."
            ),
        )

    agent.set_status("done")
    agent.done()
    return list(findings_by_fp.values())
