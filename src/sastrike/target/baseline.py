"""Baseline: per-target snapshot of file digests from the last completed run, used to resolve
INCREMENTAL scans (see orchestrator/modes.py:resolve_scan_mode). One baseline per target, keyed by
`target_key`, persisted at ``runs_dir/baselines/<key>.json`` and updated only when a run COMPLETES —
paused/failed runs must never move the baseline forward.
"""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

from sastrike.contracts.index import AnalysisSet, ScanMode
from sastrike.logging import get_logger
from sastrike.target.loader import Target

if TYPE_CHECKING:
    from sastrike.orchestrator.run import Run

log = get_logger(__name__)


def target_key(target: Target) -> str:
    """Stable, filesystem-safe id for a target: sha256(resolved root path)[:16] + '-' + basename."""
    root = str(Path(target.root).resolve())
    digest = hashlib.sha256(root.encode("utf-8")).hexdigest()[:16]
    return f"{digest}-{target.name}"


class Baseline(BaseModel):
    target_root: str
    target_name: str
    run_id: str = Field(description="The run that produced this baseline")
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    digests: dict[str, str] = Field(default_factory=dict, description="included path -> sha256 of its content")
    mode: ScanMode = Field(description="mode of the run that produced this baseline")


def _baselines_dir(runs_dir: Path) -> Path:
    return Path(runs_dir) / "baselines"


def _baseline_path(runs_dir: Path, target: Target) -> Path:
    return _baselines_dir(runs_dir) / f"{target_key(target)}.json"


def load_baseline(runs_dir: Path, target: Target) -> Baseline | None:
    path = _baseline_path(runs_dir, target)
    if not path.exists():
        return None
    try:
        return Baseline.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("baseline.load_failed", path=str(path), error=str(exc))
        return None


def save_baseline(runs_dir: Path, target: Target, baseline: Baseline) -> None:
    """Atomic write: tmp file in the same directory, then os.replace over the target."""
    path = _baseline_path(runs_dir, target)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(baseline.model_dump_json(indent=2), encoding="utf-8")
    os.replace(tmp, path)
    log.info("baseline.saved", target=target.name, run_id=baseline.run_id, files=len(baseline.digests))


def reset_baseline(runs_dir: Path, target: Target) -> bool:
    """Delete the stored baseline for `target`, if any. Returns True if a file was removed."""
    path = _baseline_path(runs_dir, target)
    if not path.exists():
        return False
    path.unlink()
    log.info("baseline.reset", target=target.name)
    return True


def update_baseline_from_run(runs_dir: Path, run: Run) -> Baseline | None:
    """After a run COMPLETES:
      - FULL run     -> baseline = every included entry's digest (a fresh snapshot).
      - INCREMENTAL  -> the previous baseline, with changed included entries' digests overwritten and
                        any path no longer included/present removed.
    No-op (returns None, baseline untouched) for any run that isn't COMPLETED.
    """
    from sastrike.orchestrator.run import RunStatus  # local import: avoid a module-level cycle

    if run.manifest.status != RunStatus.COMPLETED:
        log.debug("baseline.update_skipped_not_completed", run_id=run.run_id, status=run.manifest.status)
        return None

    aset_path = run.run_dir / "aset.json"
    if not aset_path.exists():
        log.warning("baseline.update_skipped_no_aset", run_id=run.run_id)
        return None
    aset = AnalysisSet.model_validate_json(aset_path.read_text(encoding="utf-8"))

    # Every path this run put a digest on — not just `included` ones: the redaction step also needs to
    # diff excluded-but-secret-scanned files (.env, tests/, generated/, ...) against the baseline to
    # know whether *they* changed, so the baseline has to track them too.
    current_digests = {e.path: e.digest for e in aset.entries if e.digest is not None}

    if aset.mode == ScanMode.FULL:
        digests = current_digests
    else:
        previous = load_baseline(runs_dir, run.target)
        digests = dict(previous.digests) if previous is not None else {}
        current_paths = {e.path for e in aset.entries}
        digests = {path: digest for path, digest in digests.items() if path in current_paths}
        digests.update(current_digests)

    baseline = Baseline(
        target_root=aset.target_root,
        target_name=run.target.name,
        run_id=run.run_id,
        completed_at=datetime.now(UTC),
        digests=digests,
        mode=aset.mode,
    )
    save_baseline(runs_dir, run.target, baseline)
    return baseline
