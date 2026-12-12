"""Resumable checkpointing. A unit is "<phase>:<file-or-flow-id>"; once recorded, the pipeline skips
it on resume. Writes are atomic (tmp file + os.replace) so a crash mid-write never corrupts the file."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from sastrike.logging import get_logger

log = get_logger(__name__)


def append_lines_durably(path: Path, lines: list[str]) -> None:
    """Append `lines` (each without its trailing newline) to `path`, then flush + fsync before returning.

    The ordering rule for every checkpointed unit that produces data is: append the data with this
    helper, THEN `mark_done()` + `save()`. A crash before the mark re-runs the unit; a crash after it
    can no longer lose rows, because they are already on disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())


class Checkpoint(BaseModel):
    run_id: str
    completed_units: list[str] = Field(default_factory=list)
    current_phase: str | None = None
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def is_done(self, unit: str) -> bool:
        return unit in self.completed_units

    def mark_done(self, unit: str) -> None:
        if unit not in self.completed_units:
            self.completed_units.append(unit)
        self.updated_at = datetime.now(UTC)

    def save(self, path: Path) -> None:
        """Atomic write: tmp file in the same directory, then os.replace over the target."""
        self.updated_at = datetime.now(UTC)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp, path)
        log.debug("checkpoint.saved", run_id=self.run_id, units=len(self.completed_units))

    @classmethod
    def load(cls, path: Path) -> Checkpoint:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))

    @classmethod
    def load_or_create(cls, path: Path, run_id: str) -> Checkpoint:
        if path.exists():
            return cls.load(path)
        return cls(run_id=run_id)
