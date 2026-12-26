"""The scan pipeline: analysis-set -> estimate -> consent -> redaction -> engines -> validation ->
carry-forward -> AI phases (ai-sast -> validation -> audit -> approval -> report) -> completed.

Every step emits phase.started/phase.completed and checkpoints its units so a killed/resumed run
skips whatever it already finished (see checkpoint.py). Without an API key no step makes a model call
(the NoopAgents are pure status theatre) and BudgetPaused can only originate from the estimate step's
own budget check; the whole body is wrapped so every model-calling step degrades the same way:
run.paused + a macOS notification.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sastrike.agents.noop import NoopAgent
from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Finding, FindingStatus
from sastrike.contracts.index import AnalysisSet, ExclusionReason, ScanMode
from sastrike.governor.budget import BudgetPaused
from sastrike.governor.calibration import load_calibration, update_calibration
from sastrike.governor.estimator import CostEstimate, estimate
from sastrike.logging import get_logger
from sastrike.notify.macos import notify
from sastrike.orchestrator.engine_step import step_engine
from sastrike.orchestrator.run import (
    Run,
    RunManifest,
    RunStatus,
    append_jsonl,
    atomic_write_json,
    stamp_lifecycle,
)
from sastrike.redaction.consent import (
    ConsentRecord,
    consent_digest,
    has_consent,
    record_consent,
    render_banner,
)
from sastrike.redaction.redactor import Redactor
from sastrike.redaction.snippets import NOT_IN_ANALYSIS_SET, VIEW_NOT_IN_SET
from sastrike.target.analysis_set import build_analysis_set, is_text_file_in_target, iter_included
from sastrike.target.baseline import load_baseline, update_baseline_from_run
from sastrike.target.stack_detect import detect_stacks
from sastrike.validation.validator import validate_and_emit

log = get_logger(__name__)

NOOP_AGENTS = [("sast", "SAST"), ("auditor", "Auditor"), ("report", "Report")]


def _pause_for_budget(run: Run, **reason_payload) -> None:
    manifest = run.manifest
    manifest.status = RunStatus.PAUSED
    run.save()
    run.bus.emit(EventKind.RUN_PAUSED, reason="budget", **reason_payload)
    notify(
        "Sastrike: run paused — budget",
        f"Run {run.run_id} paused: {reason_payload}",
        enabled=run.cfg.notifications.macos,
        bus=run.bus,
    )


async def execute(
    run: Run,
    *,
    yes: bool = False,
    dry_run: bool = False,
    interactive_consent: Callable[[str], bool] | None = None,
    auto_approve_true_positives: bool = False,
    proceed_over_estimate: bool = False,
) -> RunManifest:
    manifest = run.manifest
    bus = run.bus

    manifest.status = RunStatus.RUNNING
    run.save()

    try:
        aset = await _step_analysis_set(run)
        bus.emit(
            EventKind.RUN_STARTED,
            mode=aset.mode.value,
            changed_files=aset.changed_files,
            included_files=aset.included_files,
        )
        cost_estimate = await _step_estimate(run, aset)

        if not cost_estimate.within_budget and proceed_over_estimate:
            # The operator chose the cap knowing the estimate exceeds it: the governor still hard-stops
            # at budget_usd mid-run; only the up-front gate is waived.
            bus.emit(
                EventKind.LOG,
                level="warning",
                message=f"proceeding over estimate: estimate ${cost_estimate.total_usd:.2f} > cap ${manifest.budget_usd:.2f}; the run will pause at the cap",
            )
        elif not cost_estimate.within_budget:
            _pause_for_budget(
                run,
                spent_usd=run.governor.spent_usd,
                budget_usd=manifest.budget_usd,
                estimate_usd=cost_estimate.total_usd,
            )
            return manifest

        consented = await _step_consent(run, aset, yes=yes, dry_run=dry_run, interactive_consent=interactive_consent)
        if dry_run:
            return manifest
        if not consented:
            manifest.status = RunStatus.FAILED
            manifest.phase = None
            run.save()
            bus.emit(EventKind.RUN_FAILED, reason="consent-declined")
            return manifest

        await _step_redaction(run, aset)
        await _step_engine(run, aset)
        await _step_validation(run, aset)
        await _step_carry_forward(run, aset)

        # AI phases: ai-sast -> validation (AI findings) -> audit -> approval -> report. `dry_run` never
        # reaches here (it returns above); the other skip condition is no configured
        # OPENAI_API_KEY, in which case the noop agents still cycle for the dashboard and every
        # AI phase name is marked skipped in the event stream rather than silently vanishing.
        if not run.settings.has_model_key():
            log.info("loop.ai_phases_skipped", run_id=run.run_id, reason="no API key configured")
            for phase in ("ai-sast", "validation", "audit", "approval", "report"):
                bus.emit(EventKind.PHASE_STARTED, phase=phase)
                bus.emit(EventKind.PHASE_COMPLETED, phase=phase, skipped=True, reason="no API key configured")
            await _step_agents_noop(run)
        else:
            await _step_ai_sast(run, aset)
            await _step_ai_validation(run)
            if manifest.no_audit:
                bus.emit(EventKind.PHASE_STARTED, phase="audit")
                bus.emit(EventKind.PHASE_COMPLETED, phase="audit", skipped=True, reason="--no-audit")
            else:
                await _step_audit(run, aset)
            may_continue = await _step_approval(run, auto_approve=auto_approve_true_positives)
            if not may_continue:
                return manifest
            await _step_report(run)
    except BudgetPaused as exc:
        _pause_for_budget(
            run,
            spent_usd=exc.spent_usd,
            reserved_usd=exc.reserved_usd,
            budget_usd=exc.budget_usd,
            requested_usd=exc.requested_usd,
            agent=exc.agent,
            phase=exc.phase,
        )
        return manifest
    except asyncio.CancelledError:
        # Stopped on purpose (the web UI's Stop button, or Ctrl+C). Leave the run paused on disk so it
        # reads as "stopped, can be resumed" and not as still running. Checkpoints already written stay.
        manifest.status = RunStatus.PAUSED
        run.save()
        bus.emit(EventKind.RUN_PAUSED, reason="stopped", phase=manifest.phase)
        raise
    except Exception as exc:
        # Never leave the manifest RUNNING: record FAILED + run.failed, then let the caller see the error.
        failed_phase = manifest.phase
        manifest.status = RunStatus.FAILED
        manifest.phase = None
        run.save()
        from sastrike.redaction.redactor import redacted_reason

        bus.emit(EventKind.RUN_FAILED, reason=redacted_reason(exc, run.cfg.redaction), phase=failed_phase)
        log.error("loop.run_failed", run_id=run.run_id, phase=failed_phase, error=type(exc).__name__)
        raise

    manifest.status = RunStatus.COMPLETED
    manifest.phase = None
    run.save()
    bus.emit(EventKind.RUN_COMPLETED)

    try:
        update_calibration(run.cfg.runs_path(), run.run_dir)
    except Exception:
        log.warning("calibration.update_failed", run_id=run.run_id, exc_info=True)

    try:
        update_baseline_from_run(run.cfg.runs_path(), run)
    except Exception:
        log.warning("baseline.update_failed", run_id=run.run_id, exc_info=True)

    return manifest


def _merged_analysis_cfg(run: Run):
    """Target-specific extra exclude rules (config/targets.yaml) are appended after the global ones
    from config/sastrike.yaml — the global rules still win on a first-match basis."""
    extra = run.target_override.exclude
    if not extra:
        return run.cfg.analysis_set
    return run.cfg.analysis_set.model_copy(update={"exclude": [*run.cfg.analysis_set.exclude, *extra]})


async def _step_analysis_set(run: Run):
    unit = "analysis-set:main"
    bus = run.bus
    manifest = run.manifest

    bus.emit(EventKind.PHASE_STARTED, phase="analysis-set")
    manifest.phase = "analysis-set"
    run.save()

    if run.checkpoint.is_done(unit) and (run.run_dir / "aset.json").exists():
        aset = AnalysisSet.model_validate_json((run.run_dir / "aset.json").read_text(encoding="utf-8"))
        stacks = aset.stacks
    else:
        stacks = detect_stacks(run.target.root)
        baseline = load_baseline(run.cfg.runs_path(), run.target) if manifest.mode == ScanMode.INCREMENTAL else None
        aset = build_analysis_set(
            run.target, _merged_analysis_cfg(run), stacks, baseline=baseline, mode=manifest.mode
        )
        atomic_write_json(run.run_dir / "aset.json", aset.model_dump(mode="json"))
        run.checkpoint.mark_done(unit)
        run.save_checkpoint()
        # The analysis set adds the languages that have files but no manifest file.
        stacks = aset.stacks

    manifest.stacks = stacks
    manifest.mode = aset.mode
    manifest.baseline_run_id = aset.baseline_run_id
    run.save()
    bus.emit(
        EventKind.PHASE_COMPLETED,
        phase="analysis-set",
        stacks=[s.model_dump(mode="json") for s in stacks],
        included_files=aset.included_files,
        included_bytes=aset.included_bytes,
        included_tokens=aset.included_tokens,
        excluded_files=aset.excluded_files,
        excluded_by_reason=aset.excluded_by_reason,
        mode=aset.mode.value,
        changed_files=aset.changed_files,
        changed_tokens=aset.changed_tokens,
        baseline_run_id=aset.baseline_run_id,
    )
    return aset


async def _step_estimate(run: Run, aset):
    """Once this run's estimate is checkpointed, resume does NOT recompute
    it -- the estimate is a token-count guess of the FULL scan and recomputing it on every resume is
    what let a resumed run's budget check ignore the money already spent (the real enforcement point
    is BudgetGovernor.reserve(), which resume now hydrates from spend.jsonl -- see Run.load).

    The one thing that IS refreshed on resume is the budget COMPARISON: `sastrike resume --budget X`
    calls `governor.raise_budget()` and sets `manifest.budget_usd = X` before `execute()` runs again,
    and the cached estimate must be re-checked against that new ceiling -- not the stale one baked
    into estimate.json -- or a run paused for being over budget could never be un-paused by raising
    the budget."""
    unit = "estimate:main"
    bus = run.bus
    manifest = run.manifest
    estimate_path = run.run_dir / "estimate.json"

    if run.checkpoint.is_done(unit) and estimate_path.exists():
        cost_estimate = CostEstimate.model_validate_json(estimate_path.read_text(encoding="utf-8"))
        if cost_estimate.budget_usd != manifest.budget_usd:
            cost_estimate = cost_estimate.model_copy(
                update={
                    "budget_usd": manifest.budget_usd,
                    "within_budget": cost_estimate.total_usd <= manifest.budget_usd,
                }
            )
        return cost_estimate

    bus.emit(EventKind.PHASE_STARTED, phase="estimate")
    manifest.phase = "estimate"
    manifest.status = RunStatus.ESTIMATING
    run.save()

    calibration = load_calibration(run.cfg.runs_path())
    tokens_override = aset.changed_tokens if aset.mode == ScanMode.INCREMENTAL else None
    cost_estimate = estimate(
        aset,
        run.models_cfg,
        manifest.budget_usd,
        run.cfg.budget.estimator_safety_factor,
        calibration,
        run_id=run.run_id,
        tokens_override=tokens_override,
        # Not counted at all, so a scan that skips the audit needs no price for the Auditor's model.
        leave_out=frozenset({"auditor"}) if manifest.no_audit else frozenset(),
    )
    if manifest.no_audit:
        cost_estimate = _without_auditor(cost_estimate)
    atomic_write_json(estimate_path, cost_estimate.model_dump(mode="json"))
    run.checkpoint.mark_done(unit)
    run.save_checkpoint()
    bus.emit(EventKind.RUN_ESTIMATED, **cost_estimate.model_dump(mode="json"))
    bus.emit(EventKind.PHASE_COMPLETED, phase="estimate", total_usd=cost_estimate.total_usd)
    return cost_estimate


def _without_auditor(est: CostEstimate) -> CostEstimate:
    """`--no-audit`: the Auditor pass never runs, so its row must not count toward the budget check."""
    rows = [r for r in est.per_agent if r.agent != "auditor"]
    subtotal = sum(r.usd for r in rows)
    if all(r.expected_usd is not None for r in rows):
        total = round(sum(r.expected_usd or 0.0 for r in rows), 6)  # each step with its own correction
    else:
        scale = (est.total_usd / est.subtotal_usd) if est.subtotal_usd else 1.0
        total = round(subtotal * scale, 6)
    return est.model_copy(
        update={
            "per_agent": rows,
            "subtotal_usd": round(subtotal, 6),
            "total_usd": total,
            "within_budget": total <= est.budget_usd,
            "explanation": [*est.explanation, "--no-audit: Auditor pass skipped; its row removed from the estimate"],
        }
    )


async def _step_consent(
    run: Run,
    aset,
    *,
    yes: bool,
    dry_run: bool,
    interactive_consent: Callable[[str], bool] | None,
) -> bool:
    bus = run.bus
    manifest = run.manifest
    bus.emit(EventKind.PHASE_STARTED, phase="consent")
    manifest.phase = "consent"
    manifest.status = RunStatus.AWAITING_CONSENT
    run.save()

    from sastrike.router.providers import egress_targets

    provider, host = egress_targets(run.models_cfg, run.settings)
    base_url = run.settings.base_url_for() if provider == run.settings.provider_name() else None
    models = sorted({entry.model for entry in run.models_cfg.agents.values()})
    digest = consent_digest(aset, provider)

    if dry_run:
        # Show what WOULD be asked, but don't record/require an actual decision — nothing is sent.
        render_banner(aset, provider, base_url, models, host)
        bus.emit(EventKind.PHASE_COMPLETED, phase="consent", dry_run=True)
        run.save()
        return False

    consented = yes or has_consent(run.cfg.redaction, digest)
    if not consented:
        banner = render_banner(aset, provider, base_url, models, host)
        consented = interactive_consent(banner) if interactive_consent is not None else False
        if consented:
            record_consent(
                run.cfg.redaction,
                ConsentRecord(
                    accepted_at=datetime.now(UTC),
                    provider=provider,
                    base_url=base_url,
                    analysis_set_digest=digest,
                    version="1",
                ),
            )

    if consented:
        manifest.status = RunStatus.RUNNING
        run.save()
        bus.emit(EventKind.PHASE_COMPLETED, phase="consent")
    return consented


async def _step_redaction(run: Run, aset) -> None:
    bus = run.bus
    manifest = run.manifest
    bus.emit(EventKind.PHASE_STARTED, phase="redaction")
    manifest.phase = "redaction"
    run.save()

    is_full = aset.mode != ScanMode.INCREMENTAL

    redactor = Redactor(run.cfg.redaction)
    findings_path = run.run_dir / "findings.jsonl"
    redacted_root = run.run_dir / "redacted"

    for entry in iter_included(aset):
        # FULL mode (or no digest to compare against): scan everything. INCREMENTAL: only files that
        # actually changed since the baseline — unchanged findings are carried forward, not re-detected.
        if not is_full and not entry.changed:
            continue
        unit = f"redaction:{entry.path}"
        if run.checkpoint.is_done(unit):
            continue
        result = redactor.redact_file(run.target.root, entry.path)
        out_path = redacted_root / entry.path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(result.redacted_text, encoding="utf-8")
        if result.redactions:
            findings = redactor.to_findings(result.redactions, run_id=run.run_id, target_root=run.target.root)
            for f in findings:
                f = stamp_lifecycle(f)
                append_jsonl(findings_path, f.model_dump(mode="json"))
                bus.emit(EventKind.FINDING_EMITTED, **f.model_dump(mode="json"))
        run.checkpoint.mark_done(unit)
        run.save_checkpoint()

    # Secrets both ways: files the model never sees are still scanned for hardcoded secrets.
    # Secret files (.env, *.pem) get the secret-file scanner; other excluded text files (tests, seeders,
    # migrations, lang, too-large, and files in a language that is not analysed: Dockerfile, Terraform,
    # shell, Java, Go ...) get the normal line redactor, but nothing is written to redacted/.
    scan_reasons = set(run.cfg.analysis_set.secret_scan_excluded_reasons)
    for e in aset.entries:
        if e.included or e.reason is None:
            continue
        # Same incremental filter as above, but only when we actually have a digest to compare — an
        # entry with digest=None (huge/binary/structural buckets) can't prove it's unchanged, so it's
        # always (re)scanned.
        if not is_full and e.digest is not None and not e.changed:
            continue
        if e.reason == ExclusionReason.SECRET_FILE:
            unit = f"redaction-secret:{e.path}"
            scanner = redactor.scan_secret_file
        elif e.reason in scan_reasons:
            # Whatever the language. What is skipped is a binary file, and a link that leaves the target.
            if not is_text_file_in_target(run.target.root, e.path):
                continue
            unit = f"secret-scan:{e.path}"
            scanner = lambda root, rel: redactor.redact_file(root, rel).redactions
        else:
            continue
        if run.checkpoint.is_done(unit):
            continue
        try:
            redactions = scanner(run.target.root, e.path)
        except (UnicodeDecodeError, OSError) as exc:
            log.warning("secret_scan.skipped", path=e.path, error=str(exc))
            redactions = []
        if redactions:
            if e.reason == ExclusionReason.TESTS:
                for r in redactions:
                    r.in_test_code = True
            findings = redactor.to_findings(redactions, run_id=run.run_id, target_root=run.target.root)
            for f in findings:
                f = stamp_lifecycle(f)
                append_jsonl(findings_path, f.model_dump(mode="json"))
                bus.emit(EventKind.FINDING_EMITTED, **f.model_dump(mode="json"))
        run.checkpoint.mark_done(unit)
        run.save_checkpoint()

    bus.emit(EventKind.PHASE_COMPLETED, phase="redaction")


async def _step_engine(run: Run, aset) -> None:
    """Deterministic indexers/scanners/SCA (sastrike.orchestrator.engine_step.step_engine) —
    builds index.sqlite, findings.sarif and coverage.json. Own internal phase.started/completed
    (phase='engine') and per-engine checkpoint units live in engine_step.py/build_index; this is just
    the pipeline slot, matching every other `_step_*` here."""
    await step_engine(run, aset)


async def _step_validation(run: Run, aset) -> None:
    """Anti-hallucination gate: every CANDIDATE finding is checked against the real source (via the
    view its emitter saw) before it can be shown as anything but a candidate. Idempotent + checkpointed."""
    bus = run.bus
    unit = "validation:all"
    if run.checkpoint.is_done(unit):
        return
    bus.emit(EventKind.PHASE_STARTED, phase="validation")
    run.manifest.phase = "validation"
    run.save()

    findings_path = run.run_dir / "findings.jsonl"
    candidates: list[Finding] = []
    if findings_path.exists():
        for line in findings_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                f = Finding.model_validate_json(line)
                if f.status == FindingStatus.CANDIDATE:
                    candidates.append(f)

    redactor = Redactor(run.cfg.redaction)
    secret_paths = {e.path for e in aset.entries if e.reason == ExclusionReason.SECRET_FILE}
    redacted_root = run.run_dir / "redacted"

    def original_text(rel_path: str) -> str | None:
        """The real file, path-safe under the target root — read locally, never sent anywhere."""
        resolved_root = run.target.root.resolve()
        try:
            resolved = (resolved_root / rel_path).resolve()
            resolved.relative_to(resolved_root)
        except (OSError, ValueError):
            return None
        if not resolved.is_file():
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")

    def view_loader(rel_path: str, finding: Finding) -> str | None:
        view = finding.extra.get("view")
        if view == "original":
            # Findings stored by older versions carry the original line as their snippet.
            return original_text(rel_path)
        if view == VIEW_NOT_IN_SET:
            # An engine finding in a file outside the analysis set: its snippet is the placeholder, so
            # the view it was taken from is "every line is the placeholder" (line count preserved).
            text = original_text(rel_path)
            return None if text is None else "\n".join(NOT_IN_ANALYSIS_SET for _ in text.split("\n"))
        copy = redacted_root / rel_path
        if copy.is_file():
            return copy.read_text(encoding="utf-8", errors="replace")
        return redactor.redacted_view(run.target.root, rel_path, secret_file=rel_path in secret_paths)

    validated = validate_and_emit(candidates, run, view_loader=view_loader)
    counts = Counter(f.status.value for f in validated)
    log.info("validation.done", **counts)
    bus.emit(EventKind.PHASE_COMPLETED, phase="validation", counts=dict(counts))
    run.checkpoint.mark_done(unit)
    run.save_checkpoint()


async def _step_carry_forward(run: Run, aset) -> None:
    """INCREMENTAL only: findings on files that did NOT change are copied forward from the baseline
    run instead of being re-detected. The baseline's findings.jsonl is append-only (a status update is
    a new line with the same `id`), so the last line per id is that finding's current state.
    Checkpointed as one unit — either the whole carry-forward happened or none of it did."""
    bus = run.bus
    unit = "carry-forward:all"
    if aset.mode != ScanMode.INCREMENTAL or not aset.baseline_run_id:
        return
    if run.checkpoint.is_done(unit):
        return

    bus.emit(EventKind.PHASE_STARTED, phase="carry-forward")
    run.manifest.phase = "carry-forward"
    run.save()

    baseline_run_dir = run.cfg.runs_path() / aset.baseline_run_id
    baseline_findings_path = baseline_run_dir / "findings.jsonl"
    baseline_manifest_path = baseline_run_dir / "manifest.json"
    baseline_created_at = datetime.now(UTC)
    if baseline_manifest_path.exists():
        try:
            baseline_manifest = RunManifest.model_validate_json(baseline_manifest_path.read_text(encoding="utf-8"))
            baseline_created_at = baseline_manifest.created_at
        except (OSError, ValueError):
            log.warning("carry_forward.baseline_manifest_unreadable", baseline_run_id=aset.baseline_run_id)

    last_by_id: dict[str, Finding] = {}
    if baseline_findings_path.exists():
        for line in baseline_findings_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            f = Finding.model_validate_json(line)
            last_by_id[f.id] = f  # append-only status updates: the last line per id wins

    entry_by_path = {e.path: e for e in aset.entries}
    findings_path = run.run_dir / "findings.jsonl"
    to_carry: list[Finding] = []

    for f in last_by_id.values():
        entry = entry_by_path.get(f.location.path)
        if entry is None or entry.changed:
            continue  # file changed (or gone) since the baseline -> re-detected, not carried
        now = datetime.now(UTC)
        extra = dict(f.extra)
        extra["carried_forward"] = True
        to_carry.append(
            f.model_copy(
                update={
                    "id": str(uuid.uuid4()),
                    "run_id": run.run_id,
                    "last_seen": now,
                    "first_seen": f.first_seen or baseline_created_at,
                    "created_at": now,
                    "extra": extra,
                }
            )
        )

    # Memory: a finding the user rejected in the baseline must still go through memory -- hidden
    # again only if its verdict is still "not a bug" on byte-identical code, otherwise re-opened for review.
    from sastrike.kb.filter import reconcile_carried_rejections

    to_carry = reconcile_carried_rejections(run, to_carry, _user_rejected_fingerprints(baseline_run_dir, last_by_id))
    # Memory above matched on the BASELINE fingerprints; only now is each copy refreshed for this run.
    to_carry = _rescrub_carried(run, aset, to_carry)

    for new_finding in to_carry:
        append_jsonl(findings_path, new_finding.model_dump(mode="json"))
        bus.emit(EventKind.FINDING_EMITTED, **new_finding.model_dump(mode="json"), carried_forward=True)
    carried = len(to_carry)

    run.checkpoint.mark_done(unit)
    run.save_checkpoint()
    bus.emit(EventKind.PHASE_COMPLETED, phase="carry-forward", carried=carried)
    log.info("carry_forward.done", run_id=run.run_id, carried=carried)


def _rescrub_carried(run: Run, aset, carried: list[Finding]) -> list[Finding]:
    """A baseline may come from an older version (old-recipe fingerprints, `view="original"` snippets holding the
    original source text) or an older redactor. Every carried finding is therefore re-scrubbed against THIS
    run's redacted view and re-fingerprinted with the current recipe on load — exactly what the index
    builder does to a fresh engine finding — so it collapses with the copy the engines emit again this run
    and no original text is carried into this run's records. The redactor's own findings keep their shape:
    their snippet already IS a redacted line (for .env/*.pem there is no view to re-take it from), so it is
    only re-passed through the current redactor and re-hashed the way `Redactor.to_findings` does."""
    if not carried:
        return carried
    from sastrike.contracts.finding import Engine
    from sastrike.index.builder import _snippet_source
    from sastrike.index.fingerprint import finalize_fingerprint

    snippets = _snippet_source(run, aset)
    db = _open_index_db(run) if (run.run_dir / "index.sqlite").is_file() else None
    out: list[Finding] = []
    try:
        for f in carried:
            if f.engine == Engine.SECRETS:
                path, line = f.location.path, f.location.start_line
                snippet = snippets.line(path, line) if snippets.in_view(path) else snippets.redact_free_text(f.snippet)
                f = f.model_copy(update={
                    "snippet": snippet,
                    "title": snippets.redact_free_text(f.title),
                    "description": snippets.redact_free_text(f.description),
                })
                out.append(finalize_fingerprint(f))
                continue
            prior_sha = f.extra.get("original_snippet_sha256")
            bare = f.model_copy(update={
                "extra": {k: v for k, v in f.extra.items() if k != "original_snippet_sha256"},
            })
            scrubbed = snippets.scrub_finding(bare)  # re-takes the snippet from this run's view
            if prior_sha is not None:  # already a redacted snippet: keep the hash of the ORIGINAL line
                scrubbed = scrubbed.model_copy(update={"extra": {**scrubbed.extra, "original_snippet_sha256": prior_sha}})
            out.append(finalize_fingerprint(scrubbed, snippets=snippets, db=db))
    finally:
        if db is not None:
            db.close()
    return out


def _user_rejected_fingerprints(baseline_run_dir: Path, baseline_findings: dict[str, Finding]) -> set[str]:
    """Fingerprints the USER rejected in the baseline run: an explicit "reject" in its approvals.json, a
    finding carrying the human-decision note `apply_decisions` writes, or one memory hid (which itself
    only ever happens for a user's own earlier rejection). Auditor-only rejections are not included."""
    out: set[str] = set()
    approvals_path = baseline_run_dir / "approvals.json"
    if approvals_path.exists():
        try:
            decisions = json.loads(approvals_path.read_text(encoding="utf-8")).get("decisions") or {}
            out |= {fp for fp, d in decisions.items() if d == "reject"}
        except (OSError, ValueError, AttributeError):
            log.warning("carry_forward.baseline_approvals_unreadable", path=str(approvals_path))
    for f in baseline_findings.values():
        if f.status != FindingStatus.REJECTED:
            continue
        if (f.validation_note or "").startswith("human decision: reject") or f.extra.get("kb", {}).get("state") == "hidden":
            out.add(f.fingerprint)
    return out


async def _step_agents_noop(run: Run) -> None:
    bus = run.bus
    manifest = run.manifest
    bus.emit(EventKind.PHASE_STARTED, phase="agents-noop")
    manifest.phase = "agents-noop"
    run.save()

    for name, role in NOOP_AGENTS:
        unit = f"agents-noop:{name}"
        if run.checkpoint.is_done(unit):
            continue
        agent = NoopAgent(name, role, bus=bus, router=run.router)
        await agent.run(task_id=f"{run.run_id}-{name}")
        run.checkpoint.mark_done(unit)
        run.save_checkpoint()

    bus.emit(EventKind.PHASE_COMPLETED, phase="agents-noop")


# ------------------------------------------------------------------------------------------- AI phases


def _current_findings(run: Run) -> list[Finding]:
    """Last line per finding `id` in the append-only findings.jsonl -- the current state of every
    finding this run has produced so far, across engines, redaction/secrets, AI SAST and the Auditor."""
    path = run.run_dir / "findings.jsonl"
    if not path.exists():
        return []
    last: dict[str, Finding] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            f = Finding.model_validate_json(line)
            last[f.id] = f
    return list(last.values())


def _open_index_db(run: Run):
    from sastrike.index.db import CodeIndexDB

    return CodeIndexDB(run.run_dir / "index.sqlite")


async def _step_ai_sast(run: Run, aset) -> None:
    """Runs `agents.sast_runner.run_sast`. Wrapped in try/except ImportError so this pipeline is
    exercisable (with fakes, in tests) even without that module; when it is importable this
    always calls the real thing -- there is no separate "use the noop" fallback once AI is enabled."""
    bus = run.bus
    try:
        from sastrike.agents.sast_runner import run_sast
    except ImportError as exc:
        log.warning("loop.ai_sast_unavailable", run_id=run.run_id, error=str(exc))
        bus.emit(
            EventKind.LOG,
            level="warning",
            message=f"ai-sast phase skipped: sastrike.agents.sast_runner not importable ({exc})",
        )
        bus.emit(EventKind.PHASE_STARTED, phase="ai-sast")
        bus.emit(EventKind.PHASE_COMPLETED, phase="ai-sast", skipped=True)
        return

    bus.emit(EventKind.PHASE_STARTED, phase="ai-sast")
    run.manifest.phase = "ai-sast"
    run.save()
    db = _open_index_db(run)
    try:
        await run_sast(run, db, aset)
    finally:
        db.close()
    bus.emit(EventKind.PHASE_COMPLETED, phase="ai-sast")


async def _step_ai_validation(run: Run) -> None:
    """The AI SAST agent already runs `validate_all` per slice inside `run_slice` before a
    Finding is ever persisted -- there is nothing left to validate here. This step exists purely so the
    pipeline's phase timeline shows a second `validation` phase covering the AI findings
    ("ai-sast -> validation (AI findings) -> audit")."""
    bus = run.bus
    bus.emit(EventKind.PHASE_STARTED, phase="validation")
    counts = Counter(
        f.status.value for f in _current_findings(run) if str(f.engine) == "ai-sast"
    )
    bus.emit(EventKind.PHASE_COMPLETED, phase="validation", counts=dict(counts), scope="ai-sast")


async def _step_audit(run: Run, aset) -> None:
    """Runs `agents.auditor_runner.run_auditor` -- always importable within this codebase, but
    still guarded like the other AI steps so a broken module degrades instead of crashing
    the whole run."""
    bus = run.bus
    try:
        from sastrike.agents.auditor_runner import run_auditor
    except ImportError as exc:
        log.warning("loop.auditor_unavailable", run_id=run.run_id, error=str(exc))
        bus.emit(
            EventKind.LOG,
            level="warning",
            message=f"audit phase skipped: sastrike.agents.auditor_runner not importable ({exc})",
        )
        bus.emit(EventKind.PHASE_STARTED, phase="audit")
        bus.emit(EventKind.PHASE_COMPLETED, phase="audit", skipped=True)
        return

    bus.emit(EventKind.PHASE_STARTED, phase="audit")
    run.manifest.phase = "audit"
    run.save()
    db = _open_index_db(run)
    try:
        await run_auditor(run, db, aset)
    finally:
        db.close()
    bus.emit(EventKind.PHASE_COMPLETED, phase="audit")


async def _step_approval(run: Run, *, auto_approve: bool) -> bool:
    """The human-in-the-loop checkpoint (orchestrator/approvals.py). Returns True if the pipeline may
    continue on to Report right now (nothing was pending, or `--auto-approve-true-positives` resolved
    everything, or a prior CLI/dashboard decision already resolved a pending approval on a resumed
    run) -- False if it must stop here, paused, awaiting a human decision."""
    from sastrike.orchestrator import approvals

    bus = run.bus
    existing = approvals.pending(run)
    if existing is not None:
        if existing.is_resolved:
            return True
        run.manifest.status = RunStatus.PAUSED
        run.manifest.phase = "approval"
        run.save()
        bus.emit(EventKind.RUN_PAUSED, reason="checkpoint", approval_id=existing.id)
        return False

    bus.emit(EventKind.PHASE_STARTED, phase="approval")
    run.manifest.phase = "approval"
    run.save()

    findings = _current_findings(run)

    # Memory: only on this first entry (never on a resumed run, handled above) -- hide
    # findings the user already rejected on unchanged code, and label ones they've seen before.
    from sastrike.kb.filter import apply_memory_filter

    filtered = {f.id: f for f in apply_memory_filter(run, findings)}
    findings = [filtered.get(f.id, f) for f in findings]

    canonical = approvals.canonical_by_fingerprint(findings)
    has_pending = any(
        f.status == FindingStatus.VALIDATED and f.duplicate_of is None for f in canonical.values()
    )
    if not has_pending:
        bus.emit(EventKind.PHASE_COMPLETED, phase="approval", total=0)
        run.manifest.status = RunStatus.RUNNING
        run.save()
        return True

    approval = approvals.request_approval(run, findings)  # pauses + notifies + emits approval.requested

    if auto_approve:
        log.warning("loop.auto_approve_true_positives", run_id=run.run_id, total=len(approval.pending))
        # Memory: --auto-approve-true-positives is not the user's own decision -- never record it.
        approvals.apply_decisions(run, approval.id, {}, all_true_positives=True, record_in_kb=False)
        bus.emit(EventKind.PHASE_COMPLETED, phase="approval", auto_approved=True, total=len(approval.pending))
        return True

    bus.emit(EventKind.PHASE_COMPLETED, phase="approval", total=len(approval.pending), awaiting_human=True)
    return False


async def _step_report(run: Run) -> None:
    unit = "report"
    bus = run.bus
    if run.checkpoint.is_done(unit):
        return
    bus.emit(EventKind.PHASE_STARTED, phase="report")
    run.manifest.phase = "report"
    run.save()

    from sastrike.agents.report import ReportAgent, run_report
    from sastrike.report.inventory import render_inventory

    findings = _current_findings(run)
    approved = [f for f in findings if f.status == FindingStatus.APPROVED]
    unverified = [f for f in findings if f.status == FindingStatus.UNVERIFIED]

    agent = ReportAgent("report", "Report", bus=bus, router=run.router)
    agent.spawn()
    result = await run_report(run, agent, approved, unverified)
    agent.set_status("done")
    agent.done()

    inventory_path = run.run_dir / "FINDINGS-INVENTORY.md"
    render_inventory(run, findings, result)
    _reexport_sarif_final(run)

    run.checkpoint.mark_done(unit)
    run.save_checkpoint()
    bus.emit(
        EventKind.PHASE_COMPLETED,
        phase="report",
        approved=len(approved),
        unverified=len(unverified),
        inventory_path=str(inventory_path),
    )


def _reexport_sarif_final(run: Run) -> None:
    """Re-exports findings.sarif with every finding's FINAL status (APPROVED/REJECTED/UNVERIFIED/…)
    now that the Auditor and human approval have run — the copy written at the end of the engine step
    only has engine-candidate statuses."""
    from sastrike.engine.sarif import export_sarif

    findings = _current_findings(run)
    engine_runs: list[Any] = []
    db_path = run.run_dir / "index.sqlite"
    if db_path.exists():
        db = _open_index_db(run)
        try:
            engine_runs = db.engine_runs()
        finally:
            db.close()
    doc = export_sarif(findings, run_id=run.run_id, target_root=Path(run.target.root), engine_runs=engine_runs)
    atomic_write_json(run.run_dir / "findings.sarif", doc)
