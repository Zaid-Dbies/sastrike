"""Engine step: builds engine adapters from `config/engines.yaml` (sastrike.engine.registry),
runs the deterministic index/scan pipeline (sastrike.index.builder.build_index), and exports the
combined `findings.sarif` (every finding recorded so far this run, including secrets from the earlier
redaction step — engine.sarif.export_sarif tags each SARIF `run` by engine).

Checkpointed as a single `engine:all` unit so a resumed run skips the whole engine phase once it has
completed; `build_index` itself additionally checkpoints per-engine `engine:<name>` units, so even a run
that was killed partway through engine execution resumes cleanly without re-running engines that already
finished (this file just wraps that in one outer unit, since `build_index` doesn't take a
`skip_engines` parameter).

If `sastrike.index.builder.build_index` is ever unavailable (e.g. this module is exercised in isolation
without the index builder), the whole step is skipped with a logged warning rather than raising —
consistent with "one broken piece never kills the pipeline".
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sastrike.config import DEFAULT_CONFIG_DIR
from sastrike.contracts.codeindex import IndexSummary
from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Finding
from sastrike.engine.registry import build_adapters, load_engines_config
from sastrike.engine.sarif import export_sarif
from sastrike.logging import get_logger
from sastrike.orchestrator.run import atomic_write_json

log = get_logger(__name__)

ENGINE_ALL_UNIT = "engine:all"


def _config_dir(run: Any) -> Path:
    configured = getattr(run.settings, "sastrike_config_dir", None)
    return Path(configured) if configured else DEFAULT_CONFIG_DIR


async def step_engine(run: Any, aset: Any, *, engines_cfg: dict[str, Any] | None = None) -> IndexSummary | None:
    """Runs the engine pipeline once per run (checkpointed) and (re)exports findings.sarif every call
    (cheap/idempotent) so a missing/partial export from an earlier interrupted run self-heals.

    `engines_cfg`: pass a pre-built/overridden config (e.g. `sastrike index --engines`/`--no-sca`
    toggling `enabled` flags) to use instead of loading `config/engines.yaml` fresh from disk."""
    try:
        from sastrike.index.builder import build_index
    except ImportError as exc:
        log.warning("engine_step.builder_unavailable", error=str(exc))
        run.bus.emit(
            EventKind.LOG,
            level="warning",
            message=f"engine step skipped: sastrike.index.builder.build_index not importable ({exc})",
        )
        return None

    if engines_cfg is None:
        engines_cfg = load_engines_config(_config_dir(run))
    stacks_present = {s.stack for s in aset.stacks}
    adapters = build_adapters(engines_cfg, stacks_present)

    summary: IndexSummary | None = None
    if run.checkpoint.is_done(ENGINE_ALL_UNIT):
        summary_path = run.run_dir / "index-summary.json"
        if summary_path.exists():
            try:
                summary = IndexSummary.model_validate_json(summary_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                log.warning("engine_step.summary_unreadable", error=str(exc))
    else:
        summary = await build_index(run=run, aset=aset, adapters=adapters, engines_cfg=engines_cfg)
        run.checkpoint.mark_done(ENGINE_ALL_UNIT)
        run.save_checkpoint()

    _export_findings_sarif(run)
    return summary


def _export_findings_sarif(run: Any) -> None:
    findings_path = run.run_dir / "findings.jsonl"
    findings: list[Finding] = []
    if findings_path.exists():
        for line in findings_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                findings.append(Finding.model_validate_json(line))

    engine_runs = []
    db_path = run.run_dir / "index.sqlite"
    if db_path.exists():
        from sastrike.index.db import CodeIndexDB

        db = CodeIndexDB(db_path)
        try:
            engine_runs = db.engine_runs()
        finally:
            db.close()

    doc = export_sarif(findings, run_id=run.run_id, target_root=Path(run.target.root), engine_runs=engine_runs)
    atomic_write_json(run.run_dir / "findings.sarif", doc)
    log.info("engine_step.sarif_exported", run_id=run.run_id, findings=len(findings), runs=len(doc.get("runs", [])))
