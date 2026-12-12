"""build_index: the engine pipeline.

Order: (1) indexers in parallel (bounded) → upsert into SQLite; (2) resolve references; (3) scanners +
SCA in parallel → findings.jsonl + taint nodes/flows; (4) structural edges; (5) intraprocedural
heuristic join; (6) feature slices; (7) coverage; (8) index-summary.json + coverage.json
({"files": [...], "index_health": {stack: ...}} — see index/health.py).

`run` is a `sastrike.orchestrator.run.Run` (duck-typed here so a minimal test double works too): needs
`.run_id`, `.run_dir`, `.target.root`, `.bus.emit(...)`, `.checkpoint.is_done/mark_done` (optional —
treated as a no-op if absent), `.cfg.runs_path()`.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from sastrike.config import RedactionConfig
from sastrike.contracts.codeindex import IndexSummary
from sastrike.contracts.events import EventKind
from sastrike.contracts.index import AnalysisSet
from sastrike.engine.base import (
    EngineAdapter,
    EngineContext,
    EngineResult,
    failed_run,
    select_files,
)
from sastrike.index import coverage as coverage_mod
from sastrike.index import flows as flows_mod
from sastrike.index import resolver as resolver_mod
from sastrike.index import slices as slices_mod
from sastrike.index.db import CodeIndexDB
from sastrike.index.fingerprint import finalize_fingerprint
from sastrike.index.health import index_health, warn_if_low
from sastrike.logging import get_logger
from sastrike.orchestrator.checkpoint import append_lines_durably
from sastrike.orchestrator.run import atomic_write_json, stamp_lifecycle
from sastrike.redaction.redactor import Redactor
from sastrike.redaction.snippets import SnippetSource

log = get_logger(__name__)

_INDEXER_CONCURRENCY = 4


def _target_key(run: Any) -> str:
    try:
        from sastrike.target.baseline import target_key as _tk

        return _tk(run.target)
    except Exception:  # noqa: BLE001 - fall back to an inline equivalent computation
        import hashlib

        root = str(Path(run.target.root).resolve())
        digest = hashlib.sha256(root.encode("utf-8")).hexdigest()[:16]
        name = getattr(run.target, "name", Path(root).name)
        return f"{digest}-{name}"


def _checkpoint_done(run: Any, unit: str) -> bool:
    cp = getattr(run, "checkpoint", None)
    is_done = getattr(cp, "is_done", None)
    if callable(is_done):
        try:
            return bool(is_done(unit))
        except Exception:  # noqa: BLE001 - checkpointing must never break the build
            return False
    return False


def _mark_checkpoint(run: Any, unit: str) -> None:
    """Mark + save. Callers must have merged/written the unit's data first (write before mark)."""
    cp = getattr(run, "checkpoint", None)
    mark = getattr(cp, "mark_done", None)
    if callable(mark):
        try:
            mark(unit)
            save = getattr(run, "save_checkpoint", None)
            if callable(save):
                save()
        except Exception as exc:  # noqa: BLE001 - checkpointing must never break the build
            log.debug("checkpoint.mark_failed", unit=unit, error=str(exc))


def _topo_waves(adapters: list[EngineAdapter]) -> list[list[EngineAdapter]]:
    """Group adapters into dependency waves: wave N+1 only starts after every adapter in waves
    1..N has finished. An adapter opts in with an optional duck-typed `depends_on: set[str]`
    attribute (names of other adapters, by `.name`, in the SAME role group — indexers depend on
    indexers, scanners on scanners); adapters without the attribute (or with an empty one) have no
    dependencies and run in the first wave they're eligible for. A dependency on a name not present
    in this adapter list (disabled/unavailable engine) is ignored rather than deadlocking the
    build. A dependency cycle (should never happen) is broken by dumping all remaining adapters
    into one final wave rather than hanging forever.

    This exists because `laravel` reads `php_parser`'s own dump.jsonl straight off disk (by
    design — see engine/php/laravel.py's module docstring) rather than through the DB, so it must
    not start until php_parser's `run()` has actually returned and written that file. Plain
    `asyncio.gather()` over all indexers runs them concurrently with no such guarantee — this is
    exactly the "dump.jsonl not found" failure seen when indexing a Laravel app.
    """
    by_name = {a.name for a in adapters}
    remaining = list(adapters)
    done: set[str] = set()
    waves: list[list[EngineAdapter]] = []

    while remaining:
        wave = [a for a in remaining if (getattr(a, "depends_on", None) or set()) & by_name <= done]
        if not wave:  # unsatisfiable/cyclic dependency — never hang the build
            log.warning("builder.dependency_cycle", remaining=[a.name for a in remaining])
            wave = remaining
        waves.append(wave)
        done |= {a.name for a in wave}
        remaining = [a for a in remaining if a not in wave]

    return waves


def _merge_result(db: CodeIndexDB, result: EngineResult) -> None:
    if result.symbols:
        db.upsert_symbols(result.symbols)
    if result.references:
        db.upsert_references(result.references)
    if result.routes:
        db.upsert_routes(result.routes)
    if result.middleware:
        db.upsert_middleware(result.middleware)
    if result.taint_nodes:
        db.upsert_taint_nodes(result.taint_nodes)
    if result.edges:
        db.upsert_edges(result.edges)
    if result.flows:
        db.upsert_flows(result.flows)
    if result.coverage:
        db.upsert_coverage(result.coverage)


def _snippet_source(run: Any, aset: AnalysisSet) -> SnippetSource:
    redaction_cfg = getattr(getattr(run, "cfg", None), "redaction", None) or RedactionConfig()
    return SnippetSource(
        Path(run.run_dir) / "redacted",
        target_root=Path(run.target.root),
        included=(e.path for e in aset.entries if e.included),
        redactor=Redactor(redaction_cfg),
    )


def _scrub_result(result: EngineResult, snippets: SnippetSource) -> EngineResult:
    """The redaction wall for engine output: engines read the ORIGINAL tree, so every finding / taint
    node snippet is re-taken from the redacted view (and finding text redacted) before it is stored."""
    if not result.findings and not result.taint_nodes:
        return result
    return result.model_copy(update={
        "findings": [snippets.scrub_finding(f) for f in result.findings],
        "taint_nodes": [snippets.scrub_taint_node(t) for t in result.taint_nodes],
    })


def _finalize_fingerprints(result: EngineResult, snippets: SnippetSource, db: CodeIndexDB) -> EngineResult:
    """Applied last: every engine finding's fingerprint is (re)computed from its FINAL fields — after
    the adapter settled category/CWE and after `_scrub_result` re-took the snippet from the redacted
    view — with the real redacted line and the index's enclosing symbol (indexers ran in earlier waves,
    so the symbol table is complete when non-indexer findings get here). Whatever an adapter computed
    itself is provisional and overwritten here, before the finding is appended."""
    if not result.findings:
        return result
    return result.model_copy(update={
        "findings": [finalize_fingerprint(f, snippets=snippets, db=db) for f in result.findings],
    })


def _write_findings(run: Any, result: EngineResult) -> int:
    if not result.findings:
        return 0
    lines = [json.dumps(stamp_lifecycle(f).model_dump(mode="json"), default=str) for f in result.findings]
    append_lines_durably(Path(run.run_dir) / "findings.jsonl", lines)  # one flush + fsync per engine
    return len(lines)



def engine_outcome(run: Any, *, findings: int) -> tuple[EventKind, dict]:
    """How one engine's run is reported. An engine that produced its output file ran; if it also has
    something to say (Psalm fell back to its bundled tools, some files were skipped) that is a note on a
    completed run. Only a run with an error and no output is a failure."""
    if run.error and not run.output_path:
        return EventKind.TASK_FAILED, {"error": run.error}
    if run.error:
        return EventKind.TASK_COMPLETED, {"findings": findings, "note": run.error}
    return EventKind.TASK_COMPLETED, {"findings": findings}


async def build_index(*, run: Any, aset: AnalysisSet, adapters: list[EngineAdapter], engines_cfg: dict | None) -> IndexSummary:
    engines_cfg = engines_cfg or {}
    engines_section: dict[str, Any] = engines_cfg.get("engines", engines_cfg) if isinstance(engines_cfg, dict) else {}
    docker_section: dict[str, Any] = engines_cfg.get("docker", {}) if isinstance(engines_cfg, dict) else {}
    slices_section: dict[str, Any] = engines_cfg.get("slices", {}) if isinstance(engines_cfg, dict) else {}
    max_tokens = int(slices_section.get("max_tokens", 60_000))
    max_depth = int(slices_section.get("max_depth", 6))
    shared_file_threshold = int(getattr(run.cfg, "shared_file_threshold", 3))

    run_dir = Path(run.run_dir)
    db = CodeIndexDB(run_dir / "index.sqlite")
    db.set_meta("target_root", str(run.target.root))

    bus = run.bus
    bus.emit(EventKind.PHASE_STARTED, phase="engine")

    file_rows = [
        (e.path, e.language.value, e.stack.value if e.stack else None, e.digest, e.est_tokens)
        for e in aset.entries if e.included
    ]
    db.upsert_files(file_rows)

    tkey = _target_key(run)
    snippets = _snippet_source(run, aset)
    secret_files = list(getattr(getattr(getattr(run, "cfg", None), "analysis_set", None), "secret_files", None) or [])
    sem = asyncio.Semaphore(_INDEXER_CONCURRENCY)
    total_findings = 0

    async def run_one(adapter: EngineAdapter) -> EngineResult | None:
        task_id = f"engine:{adapter.name}"
        if _checkpoint_done(run, task_id):
            bus.emit(EventKind.LOG, level="info", message=f"{adapter.name} skipped (checkpoint)", engine=adapter.name)
            return None

        cfg = engines_section.get(adapter.name, {}) if isinstance(engines_section, dict) else {}
        if isinstance(cfg, dict) and not cfg.get("enabled", True):
            bus.emit(EventKind.LOG, level="info", message=f"{adapter.name} disabled by config", engine=adapter.name)
            return None

        ok, reason = adapter.available()
        if not ok:
            run_rec = failed_run(adapter.name, None, 0, reason)
            db.record_engine_run(run_rec)
            bus.emit(EventKind.LOG, level="warning", message=f"{adapter.name} unavailable: {reason}", engine=adapter.name)
            return EngineResult(run=run_rec)

        files = select_files(aset.entries, adapter.languages, adapter.stacks)
        out_dir = run_dir / "engines" / adapter.name
        cache_dir = Path(run.cfg.runs_path()) / "cache" / tkey
        engine_cfg = dict(cfg) if isinstance(cfg, dict) else {}
        if secret_files:
            engine_cfg.setdefault("secret_files", secret_files)
        ctx = EngineContext(
            run_id=run.run_id, target_root=Path(run.target.root), run_dir=run_dir, out_dir=out_dir,
            cache_dir=cache_dir, aset=aset, files=files, stacks=aset.stacks, config=engine_cfg,
            docker=docker_section if isinstance(docker_section, dict) else {},
        )

        bus.emit(EventKind.TASK_CREATED, task=task_id, engine=adapter.name, role=adapter.role, files=len(files))
        async with sem:
            try:
                result = await adapter.run(ctx)
            except Exception as exc:  # noqa: BLE001 - an adapter must never break the build
                log.warning("engine.crashed", engine=adapter.name, error=str(exc))
                result = EngineResult(run=failed_run(adapter.name, None, len(files), str(exc)))
        result = _scrub_result(result, snippets)
        result = _finalize_fingerprints(result, snippets, db)

        db.record_engine_run(result.run)
        kind, outcome = engine_outcome(result.run, findings=len(result.findings))
        bus.emit(kind, task=task_id, engine=adapter.name, **outcome)
        bus.emit(EventKind.LOG, level="info", message=f"{adapter.name} finished", engine=adapter.name)
        # Write before mark: this adapter's index rows and findings (durable append) land before its
        # unit is checkpointed — not after the whole wave, where a crash lost a marked engine's findings.
        # No await in between, so merging here (in completion order) cannot interleave with another task.
        nonlocal total_findings
        _merge_result(db, result)
        if adapter.role != "indexer":
            total_findings += _write_findings(run, result)
        _mark_checkpoint(run, task_id)
        return result

    indexers = [a for a in adapters if a.role == "indexer"]
    others = [a for a in adapters if a.role != "indexer"]

    for wave in _topo_waves(indexers):
        await asyncio.gather(*[run_one(a) for a in wave])

    resolver_mod.resolve_references(db)

    for wave in _topo_waves(others):
        await asyncio.gather(*[run_one(a) for a in wave])

    flows_mod.build_structural_edges(db)
    flows_mod.join_intraprocedural(db)
    slices_mod.build_slices(
        db, max_tokens=max_tokens, max_depth=max_depth, shared_file_threshold=shared_file_threshold,
    )
    coverage_mod.compute(db, aset)

    summary = db.summary()
    atomic_write_json(run_dir / "index-summary.json", summary.model_dump(mode="json"))
    health = index_health(db)
    warn_if_low(health, run_id=run.run_id)
    atomic_write_json(
        run_dir / "coverage.json",
        {"files": [c.model_dump(mode="json") for c in db.coverage()], "index_health": health},
    )

    bus.emit(EventKind.PHASE_COMPLETED, phase="engine", findings=total_findings, symbols=summary.symbols,
              routes=summary.routes, slices=summary.slices)
    db.close()
    return summary
