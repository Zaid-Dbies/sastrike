"""Anti-hallucination validator. Never trust a finding's location/snippet on the emitter's
word: re-open the file, confirm the line range exists, and confirm the (normalized) snippet actually
appears within a small window around it."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel

from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Finding, FindingStatus, normalize_snippet
from sastrike.logging import get_logger
from sastrike.orchestrator.checkpoint import append_lines_durably
from sastrike.orchestrator.state import IllegalTransition, transition

if TYPE_CHECKING:
    from sastrike.orchestrator.run import Run

log = get_logger(__name__)

WINDOW_LINES = 3


class ValidationOutcome(BaseModel):
    status: FindingStatus
    note: str


def _safe_resolve(root: Path, rel_path: str) -> Path | None:
    """Resolve `root / rel_path` and require the result stays inside `root`. Returns None (never
    raises, never opens anything outside root) on any escape attempt, symlink or otherwise."""
    resolved_root = root.resolve()
    candidate = resolved_root / rel_path
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        return None
    return resolved


ViewLoader = Callable[[str, Finding], str | None]
"""(rel_path, finding) -> the text the emitter saw, or None to fall back to disk. The finding is passed
through so a loader can branch per-finding — e.g. `extra["view"] == "original"` (an engine finding,
whose snippet was read from the real source) vs. the redacted view (an AI/secrets finding) — even
though both may share the same rel_path within one validation batch."""


def validate_finding(
    f: Finding,
    *,
    target_root: Path,
    redacted_root: Path | None,
    view_loader: ViewLoader | None = None,
) -> ValidationOutcome:
    """DROPPED if the path escapes target_root, doesn't exist, or the line range is out of bounds.
    Otherwise VALIDATED if the normalized snippet is found within ±WINDOW_LINES of the location in the
    view the emitter saw — `view_loader(rel_path)` if given, else the redacted copy under redacted_root
    if present, else the original file; UNVERIFIED if not found."""
    rel_path = f.location.path

    resolved_target = _safe_resolve(target_root, rel_path)
    if resolved_target is None:
        return ValidationOutcome(status=FindingStatus.DROPPED, note="path escapes target")
    if not resolved_target.exists() or not resolved_target.is_file():
        return ValidationOutcome(status=FindingStatus.DROPPED, note="file does not exist")

    text: str | None = None
    if view_loader is not None:
        try:
            text = view_loader(rel_path, f)
        except (OSError, UnicodeDecodeError) as exc:
            return ValidationOutcome(status=FindingStatus.DROPPED, note=f"file could not be read: {exc}")
    if text is None:
        view_path = None
        if redacted_root is not None:
            view_path = _safe_resolve(redacted_root, rel_path)
            if view_path is None or not view_path.is_file():
                view_path = None
        view_path = view_path or resolved_target
        try:
            text = view_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return ValidationOutcome(status=FindingStatus.DROPPED, note=f"file could not be read: {exc}")
    lines = text.splitlines()

    start = f.location.start_line
    end = f.location.end_line or f.location.start_line
    if start < 1 or start > len(lines) or end < start:
        return ValidationOutcome(status=FindingStatus.DROPPED, note="line out of range")

    lo = max(1, start - WINDOW_LINES)
    hi = min(len(lines), end + WINDOW_LINES)
    window_text = "\n".join(lines[lo - 1 : hi])
    normalized_window = normalize_snippet(window_text)
    normalized_snippet = normalize_snippet(f.snippet)

    if normalized_snippet and normalized_snippet in normalized_window:
        return ValidationOutcome(
            status=FindingStatus.VALIDATED, note=f"snippet matched within lines {lo}-{hi}"
        )
    return ValidationOutcome(status=FindingStatus.UNVERIFIED, note=f"snippet not found within lines {lo}-{hi}")


def validate_all(
    findings: list[Finding],
    *,
    target_root: Path,
    redacted_root: Path | None = None,
    view_loader: ViewLoader | None = None,
) -> list[Finding]:
    """Return copies of `findings` with status/validation_note set per validate_finding."""
    results: list[Finding] = []
    for f in findings:
        outcome = validate_finding(
            f, target_root=target_root, redacted_root=redacted_root, view_loader=view_loader
        )
        try:
            if outcome.status == f.status:
                updated = f.model_copy(update={"validation_note": outcome.note})
            else:
                updated = transition(f, outcome.status, outcome.note)
        except IllegalTransition:
            log.warning(
                "validator.illegal_transition", fingerprint=f.fingerprint, from_status=f.status, to=outcome.status
            )
            updated = f.model_copy(update={"validation_note": outcome.note})
        results.append(updated)
    return results


def validate_and_emit(
    findings: list[Finding],
    run: Run,
    *,
    target_root: Path | None = None,
    redacted_root: Path | None = None,
    view_loader: ViewLoader | None = None,
) -> list[Finding]:
    """validate_all(), then append each result to run_dir/findings.jsonl and emit finding.updated."""
    root = target_root if target_root is not None else run.target.root
    redir = redacted_root
    if redir is None:
        candidate = run.run_dir / "redacted"
        redir = candidate if candidate.exists() else None

    validated = validate_all(findings, target_root=root, redacted_root=redir, view_loader=view_loader)

    # Durable (fsync) so a caller's checkpoint mark that follows can never outrun these rows.
    append_lines_durably(run.run_dir / "findings.jsonl", [f.model_dump_json() for f in validated])
    for f in validated:
        run.bus.emit(EventKind.FINDING_UPDATED, **f.model_dump(mode="json"))
    return validated
