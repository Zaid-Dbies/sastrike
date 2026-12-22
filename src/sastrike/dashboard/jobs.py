"""The web UI's scan manager.

`sastrike scan` creates a run and drives the pipeline itself. With the web UI it is the long-lived server
that does this: `ScanManager` creates runs, estimates them, and runs the same `execute()` pipeline as an
asyncio task, one scan at a time.

Rules it keeps:

* **One active scan.** One user, one machine, one bill. A second start gets `ScanBusyError`.
* **One process per run.** It takes the run's lock (see `orchestrator/lock.py`) before executing, and
  refuses a run another process holds.
* **Fresh state on every start.** A run is always reloaded from disk before it is executed; in-memory
  run objects from an earlier attempt are not reused.
* **A run waiting for approval stays live** (registered, lock held) after the pipeline pauses, so the
  approve/reject calls reach it, but it no longer occupies the active slot.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from sastrike import config as config_mod
from sastrike.logging import get_logger
from sastrike.orchestrator import lock
from sastrike.orchestrator import loop as loop_mod
from sastrike.orchestrator.run import Run, RunStatus

log = get_logger(__name__)


class ScanBusyError(RuntimeError):
    """Another scan is running."""

    def __init__(self, run_id: str) -> None:
        super().__init__("another scan is already running; stop it or wait for it to finish")
        self.run_id = run_id


class ScanStateError(RuntimeError):
    """The request does not fit the run's state; `str(exc)` is safe to show the user."""


class ScanManager:
    def __init__(
        self,
        registry: Any,
        *,
        load_config: Callable[[], tuple[Any, Any, Any]] | None = None,
        execute: Callable[..., Any] | None = None,
        prepare_run: Callable[[Run], None] | None = None,
    ) -> None:
        self.registry = registry
        self._load_config = load_config or config_mod.load_config
        self._execute = execute or loop_mod.execute
        # Called on every run this manager creates or loads, before it is used (the tests swap in a
        # fake model router here; nothing in the product sets it).
        self._prepare_run = prepare_run
        self._task: asyncio.Task | None = None
        self._active: str | None = None

    # ------------------------------------------------------------------------------------- state

    @property
    def active_run_id(self) -> str | None:
        return self._active

    async def wait_idle(self) -> None:
        """Wait for the active scan's task to end (however it ends). Returns at once when idle."""
        task = self._task
        if task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.shield(task)

    def _load(self, run_id: str) -> Run:
        cfg, models_cfg, settings = self._load_config()
        try:
            run = Run.load(run_id, cfg, models_cfg, settings)
        except FileNotFoundError as exc:
            raise ScanStateError("no such run") from exc
        if self._prepare_run is not None:
            self._prepare_run(run)
        return run

    # ------------------------------------------------------------------------------------ create

    async def create_scan(
        self,
        target_path: Path,
        *,
        budget_usd: float | None,
        mode: Literal["auto", "full"],
        no_audit: bool,
    ) -> str:
        """Create a run for `target_path` and do the free part: work out what would be analysed and what
        it would cost. No code is sent anywhere; the server reads the public price list of a service
        that publishes one (OpenRouter) just before. Returns the run id."""
        from sastrike.config import load_targets_config
        from sastrike.orchestrator.modes import resolve_budget, resolve_scan_mode
        from sastrike.target.baseline import load_baseline
        from sastrike.target.loader import TargetError, load_target

        cfg, models_cfg, settings = self._load_config()
        try:
            target = load_target(target_path)
        except TargetError as exc:
            raise ScanStateError(str(exc)) from exc
        override = load_targets_config().for_target(target.name, str(target.root))
        baseline = load_baseline(cfg.runs_path(), target)
        scan_mode = resolve_scan_mode("full" if mode == "full" else None, override.scan_mode, baseline)
        budget, _source = resolve_budget(budget_usd, False, override, cfg)

        run = Run.create(
            target,
            cfg=cfg,
            models_cfg=models_cfg,
            settings=settings,
            budget_usd=budget,
            mode=scan_mode,
            baseline_run_id=baseline.run_id if baseline is not None else None,
            no_audit=no_audit,
        )
        with lock.held(run.run_dir):
            await self._execute(run, yes=False, dry_run=True, interactive_consent=None)
        return run.run_id

    def consent_text(self, run_id: str) -> str:
        """What the user is agreeing to send, in the same words the command line prints."""
        from sastrike.contracts.index import AnalysisSet
        from sastrike.redaction.consent import render_banner

        run = self._load(run_id)
        aset_path = run.run_dir / "aset.json"
        if not aset_path.exists():
            raise ScanStateError("this run has not been estimated yet")
        aset = AnalysisSet.model_validate_json(aset_path.read_text(encoding="utf-8"))
        models = sorted({entry.model for entry in run.models_cfg.agents.values()})
        from sastrike.router.providers import egress_targets

        provider, host = egress_targets(run.models_cfg, run.settings)
        return render_banner(aset, provider, None, models, host)

    # ------------------------------------------------------------------------------- start / stop

    async def start(
        self, run_id: str, *, budget_usd: float | None = None, proceed_over_estimate: bool = False
    ) -> None:
        """The user clicked "Start scan": that click is the consent, recorded exactly as an interactive
        "yes" on the command line is."""
        self._launch(
            run_id,
            budget_usd=budget_usd,
            resumed=False,
            execute_kwargs={
                "yes": False,
                "dry_run": False,
                "interactive_consent": lambda _banner: True,
                "proceed_over_estimate": proceed_over_estimate,
            },
        )

    async def resume(self, run_id: str, *, budget_usd: float | None = None) -> None:
        """Continue a paused, stopped or interrupted run. No consent callback: the consent recorded at
        the first start covers the same code; without one the pipeline refuses, as it should."""
        self._launch(
            run_id,
            budget_usd=budget_usd,
            resumed=True,
            execute_kwargs={"yes": False, "dry_run": False, "interactive_consent": None},
        )

    def _launch(self, run_id: str, *, budget_usd: float | None, resumed: bool, execute_kwargs: dict) -> None:
        if self._active is not None:
            raise ScanBusyError(self._active)
        # Drop any earlier in-memory copy (e.g. one kept live for approvals) and start from disk.
        self.registry.unregister(run_id)
        run = self._load(run_id)
        try:
            lock.acquire(run.run_dir)
        except lock.RunLockedError as exc:
            raise ScanStateError(str(exc)) from exc

        if budget_usd is not None:
            run.governor.raise_budget(budget_usd)
            run.manifest.budget_usd = budget_usd
            run.save()
        if resumed:
            from sastrike.contracts.events import EventKind

            run.bus.emit(EventKind.RUN_RESUMED)

        self.registry.register(run)
        self._active = run_id
        self._task = asyncio.create_task(self._drive(run, execute_kwargs))

    async def _drive(self, run: Run, execute_kwargs: dict) -> None:
        try:
            await self._execute(run, **execute_kwargs)
        except asyncio.CancelledError:
            raise
        except Exception:
            # execute() has already recorded the failure on the run; the server must stay up.
            log.exception("jobs.scan_failed", run_id=run.run_id)
        finally:
            self._finished(run)

    def _finished(self, run: Run) -> None:
        self._active = None
        self._task = None
        waiting_for_approval = run.manifest.status == RunStatus.PAUSED and run.manifest.phase == "approval"
        if waiting_for_approval:
            return  # stays registered with its lock held, so approve/reject reach it
        self.registry.unregister(run.run_id)
        lock.release(run.run_dir)

    async def stop(self, run_id: str) -> None:
        task = self._task
        if self._active != run_id or task is None:
            raise ScanStateError("that scan is not running")
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task

    # ---------------------------------------------------------------------------------- approvals

    def ensure_live(self, run_id: str) -> Run:
        """The live run object for an approve/reject call. After a server restart nothing is live, so a
        run paused on disk is reloaded and locked here; a run another process is executing is refused."""
        live = self.registry.get_live(run_id)
        if live is not None:
            return live
        run = self._load(run_id)
        try:
            lock.acquire(run.run_dir)
        except lock.RunLockedError as exc:
            raise ScanStateError(str(exc)) from exc
        self.registry.register(run)
        return run

    async def after_decision(self, run_id: str) -> None:
        """Called when the last pending finding has been decided: carry on to the report by itself.
        Does nothing if a scan is already executing (the pipeline will see the decisions itself)."""
        if self._active is not None:
            if self._active == run_id:
                return
            raise ScanBusyError(self._active)
        await self.resume(run_id)

    async def shutdown(self) -> None:
        task = self._task
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
