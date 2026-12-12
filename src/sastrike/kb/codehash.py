"""Hash of the code around a finding, so memory can tell whether the code changed since the user decided."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from sastrike.logging import get_logger

log = get_logger(__name__)


def code_hash_text(text: str, start: int, end: int | None, window: int = 3) -> str | None:
    lines = text.splitlines()
    if start < 1 or start > len(lines):
        return None
    lo = max(1, start - window)
    hi = min(len(lines), (end or start) + window)
    norm = "\n".join(" ".join(line.split()) for line in lines[lo - 1 : hi])
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def code_hash(root: Path, path: str, start: int, end: int | None, window: int = 3) -> str | None:
    fp = Path(root) / path
    try:
        text = fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return code_hash_text(text, start, end, window)


def finding_code_hash(run: Any, path: str, start: int, end: int | None) -> str | None:
    """The code hash of `path` as THIS run's redacted view shows it -- the one hash every memory
    reader/writer (kb/filter.py, orchestrator/approvals.py, the incremental carry-forward in
    orchestrator/loop.py) must agree on.

    A FULL run writes every included file under `run_dir/redacted/`; an INCREMENTAL run only writes the
    files that changed, so for an unchanged file the same view is recomputed here with the run's own
    Redactor (identical text: `_step_redaction` writes exactly `redact_file(...).redacted_text`).
    Anything that goes wrong -> None ("could not verify"), never an exception."""
    hashed = code_hash(Path(run.run_dir) / "redacted", path, start, end)
    if hashed is not None:
        return hashed
    try:
        from sastrike.redaction.redactor import Redactor

        root = Path(run.target.root).resolve()
        full = (root / path).resolve()
        full.relative_to(root)  # never hash anything outside the target
        if not full.is_file():
            return None
        text = Redactor(run.cfg.redaction).redact_file(root, path).redacted_text
    except Exception as exc:  # noqa: BLE001 - any failure only means "could not verify"
        log.debug("kb.code_hash_unavailable", path=path, error=str(exc))
        return None
    return code_hash_text(text, start, end)
