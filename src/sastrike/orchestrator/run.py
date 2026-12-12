"""Run: owns run_dir=runs/<run_id>/ and wires the bus/telemetry/governor/router for one scan.

Note on laziness: `ModelRouter.__init__` (router/router.py) does not itself construct any provider
backend — `OpenAIBackend` is only built lazily inside `ModelRouter.complete()`/`list_models()`, which
a no-op (no-AI) pipeline never calls. So a plain `ModelRouter(...)` here already satisfies "dry-run /
no-op works without OPENAI_API_KEY" with no extra wrapper needed; verified by reading
`router/router.py` and `router/openai_backend.py` before wiring this up.
"""

from __future__ import annotations

import json
import os
import secrets
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sastrike.config import (
    SastrikeConfig,
    ModelsConfig,
    Settings,
    TargetOverride,
    load_targets_config,
)
from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Finding
from sastrike.contracts.index import ScanMode, StackDetection
from sastrike.governor.budget import BudgetGovernor
from sastrike.governor.telemetry import Telemetry
from sastrike.logging import get_logger
from sastrike.orchestrator.bus import EventBus
from sastrike.orchestrator.checkpoint import Checkpoint, append_lines_durably
from sastrike.router.router import ModelRouter
from sastrike.target.loader import Target

log = get_logger(__name__)


class RunStatus(StrEnum):
    CREATED = "created"
    ESTIMATING = "estimating"
    AWAITING_CONSENT = "awaiting_consent"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


class RunManifest(BaseModel):
    run_id: str
    target_root: str
    target_name: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    status: RunStatus = RunStatus.CREATED
    budget_usd: float
    smoke: bool = False
    stacks: list[StackDetection] = Field(default_factory=list)
    models: dict[str, str] = Field(default_factory=dict)
    phase: str | None = None
    mode: ScanMode = ScanMode.FULL
    baseline_run_id: str | None = Field(default=None, description="Baseline this run diffed against, if incremental")
    no_audit: bool = Field(default=False, description="Skip the Auditor pass; validated findings go straight to approval")


def _new_run_id() -> str:
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return f"{ts}-{secrets.token_hex(3)}"


def atomic_write_json(path: Path, data: Any) -> None:
    """tmp file in the same dir, then os.replace — never leaves a partially-written file at `path`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)


def append_jsonl(path: Path, obj: dict) -> None:
    """Durable append (flush + fsync): callers mark checkpoint units done only after this returns."""
    append_lines_durably(path, [json.dumps(obj, default=str)])


def stamp_lifecycle(f: Finding) -> Finding:
    """Every NEWLY emitted finding gets first_seen == last_seen == now if not already set (a carried-
    forward finding sets these explicitly itself and must not be touched here). Central choke point so
    every finding-emitting step — redaction now, AI agents later — gets this for free."""
    if f.first_seen is not None and f.last_seen is not None:
        return f
    now = datetime.now(UTC)
    return f.model_copy(update={"first_seen": f.first_seen or now, "last_seen": f.last_seen or now})


class Run:
    """Owns run_dir and every long-lived object a pipeline step needs: bus, telemetry, governor,
    router, checkpoint, manifest."""

    def __init__(
        self,
        *,
        run_id: str,
        run_dir: Path,
        target: Target,
        cfg: SastrikeConfig,
        models_cfg: ModelsConfig,
        settings: Settings,
        manifest: RunManifest,
        bus: EventBus,
        telemetry: Telemetry,
        governor: BudgetGovernor,
        router: ModelRouter,
        checkpoint: Checkpoint,
        target_override: TargetOverride | None = None,
    ) -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.target = target
        self.cfg = cfg
        self.models_cfg = models_cfg
        self.settings = settings
        self.manifest = manifest
        self.bus = bus
        self.telemetry = telemetry
        self.governor = governor
        self.router = router
        self.checkpoint = checkpoint
        self.target_override = target_override or TargetOverride()

    @classmethod
    def create(
        cls,
        target: Target,
        *,
        cfg: SastrikeConfig,
        models_cfg: ModelsConfig,
        settings: Settings,
        budget_usd: float,
        smoke: bool = False,
        mode: ScanMode = ScanMode.FULL,
        baseline_run_id: str | None = None,
        no_audit: bool = False,
    ) -> Run:
        run_id = _new_run_id()
        run_dir = cfg.runs_path() / run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        bus = EventBus(run_id, run_dir)
        telemetry = Telemetry(run_dir)
        governor = BudgetGovernor(budget_usd, cfg.budget.warn_at_fraction, bus, run_id)
        router = ModelRouter(models_cfg, settings, telemetry, governor, bus=bus, redaction_cfg=cfg.redaction)
        target_override = load_targets_config().for_target(target.name, str(target.root))

        models = {name: entry.model for name, entry in models_cfg.agents.items()}
        manifest = RunManifest(
            run_id=run_id,
            target_root=str(target.root),
            target_name=target.name,
            budget_usd=budget_usd,
            smoke=smoke,
            models=models,
            mode=mode,
            baseline_run_id=baseline_run_id if mode == ScanMode.INCREMENTAL else None,
            no_audit=no_audit,
        )
        checkpoint = Checkpoint(run_id=run_id)

        run = cls(
            run_id=run_id,
            run_dir=run_dir,
            target=target,
            cfg=cfg,
            models_cfg=models_cfg,
            settings=settings,
            manifest=manifest,
            bus=bus,
            telemetry=telemetry,
            governor=governor,
            router=router,
            checkpoint=checkpoint,
            target_override=target_override,
        )
        run.save()
        run.save_checkpoint()
        bus.emit(EventKind.RUN_CREATED, target=target.name, budget_usd=budget_usd, smoke=smoke, mode=mode.value)
        log.info("run.created", run_id=run_id, target=target.name, budget_usd=budget_usd, mode=mode.value)
        return run

    @classmethod
    def load(cls, run_id: str, cfg: SastrikeConfig, models_cfg: ModelsConfig, settings: Settings) -> Run:
        run_dir = cfg.runs_path() / run_id
        manifest_path = run_dir / "manifest.json"
        if not manifest_path.exists():
            raise FileNotFoundError(f"no such run: {run_id} (expected {manifest_path})")

        manifest = RunManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        target = Target(root=Path(manifest.target_root), name=manifest.target_name)

        # A resumed run's bus/governor must reflect what is actually on disk, not
        # start over. The bus resumes event numbering from events.jsonl (see EventBus.from_run_dir);
        # the governor's spent_usd comes from the telemetry already recorded in spend.jsonl, so a
        # resume never gets the full budget again on top of what was already spent.
        bus = EventBus.from_run_dir(run_id, run_dir)
        telemetry = Telemetry(run_dir)
        spent_usd = telemetry.totals()["total_usd"]
        governor = BudgetGovernor(
            manifest.budget_usd, cfg.budget.warn_at_fraction, bus, run_id, spent_usd=spent_usd
        )
        router = ModelRouter(models_cfg, settings, telemetry, governor, bus=bus, redaction_cfg=cfg.redaction)
        checkpoint = Checkpoint.load_or_create(run_dir / "checkpoint.json", run_id)
        target_override = load_targets_config().for_target(target.name, str(target.root))

        run = cls(
            run_id=run_id,
            run_dir=run_dir,
            target=target,
            cfg=cfg,
            models_cfg=models_cfg,
            settings=settings,
            manifest=manifest,
            bus=bus,
            telemetry=telemetry,
            governor=governor,
            router=router,
            checkpoint=checkpoint,
            target_override=target_override,
        )
        log.info(
            "run.loaded",
            run_id=run_id,
            completed_units=len(checkpoint.completed_units),
            spent_usd=spent_usd,
            next_seq=bus.next_seq,
        )
        return run

    def save(self) -> None:
        atomic_write_json(self.run_dir / "manifest.json", self.manifest.model_dump(mode="json"))

    def save_checkpoint(self) -> None:
        self.checkpoint.save(self.run_dir / "checkpoint.json")
