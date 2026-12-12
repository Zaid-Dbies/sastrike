"""Memory: which of the user's own decisions "look general" enough to suggest sharing across
projects.

Heuristic: a verdict is a candidate when
  - the same `rule_id` + `category` + `stack` appears in at least two of the project's decisions (the
    user keeps meeting the same framework-level pattern, not one app-specific spot), AND
  - the user's note, if there is one, names no app-specific symbol: no identifier taken from the
    finding's `location.symbol` or its file's stem (e.g. `UserController`, `show`).

Nothing here writes anything: suggestions are only ever a hint to run `sastrike kb share`, where the
user approves each lesson individually. Projects listed in `kb.no_share_suggest` (by name or by full
store stem) are never suggested -- their candidates appear only via `sastrike kb share --project X`."""

from __future__ import annotations

import re
import sqlite3
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from sastrike.kb.store import GlobalKB, ProjectKB, Verdict, project_kb_path
from sastrike.logging import get_logger

log = get_logger(__name__)

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MIN_IDENT = 3  # `id`, `db`, ... are too generic to count as app-specific


def app_specific_symbols(v: Verdict) -> set[str]:
    """Identifiers (lowercased) from the finding's symbol and its file's stem."""
    out: set[str] = set()
    sources = [v.symbol or "", PurePosixPath(v.path).stem]
    for src in sources:
        out |= {m.group(0).lower() for m in _IDENT_RE.finditer(src) if len(m.group(0)) >= _MIN_IDENT}
    return out


def note_is_general(v: Verdict) -> bool:
    if not v.note:
        return True
    words = {m.group(0).lower() for m in _IDENT_RE.finditer(v.note)}
    return not (words & app_specific_symbols(v))


def _pattern_key(v: Verdict) -> tuple[str, str, str | None]:
    return (v.rule_id, v.category, v.stack)


def share_candidates(verdicts: list[Verdict]) -> list[Verdict]:
    """`verdicts` = one project's latest verdict per fingerprint. Returns the ones that look general,
    in the given order."""
    seen = Counter(_pattern_key(v) for v in verdicts)
    return [v for v in verdicts if seen[_pattern_key(v)] >= 2 and note_is_general(v)]


def is_no_share_project(no_share: list[str], name: str, stem: str) -> bool:
    return name in no_share or stem in no_share


def suggest_after_session(run: Any, decided: set[str]) -> int:
    """How many of this approval session's decided fingerprints look general and aren't shared yet.
    Read-only (never creates a KB file); 0 for a no-share project or on any KB problem."""
    if not decided:
        return 0
    kb_root = run.cfg.kb_path()
    path = project_kb_path(kb_root, run.target.name, Path(run.target.root))
    if is_no_share_project(list(run.cfg.kb.no_share_suggest), run.target.name, path.stem):
        return 0
    if not path.exists():
        return 0
    try:
        kb = ProjectKB.open(path)
        try:
            verdicts = kb.latest_all()
        finally:
            kb.close()
        candidates = [v for v in share_candidates(verdicts) if v.fingerprint in decided]
        global_path = kb_root / "global.sqlite"
        if candidates and global_path.exists():
            gkb = GlobalKB.open(global_path)
            try:
                candidates = [v for v in candidates if not gkb.is_shared(path.stem, v.fingerprint)]
            finally:
                gkb.close()
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.share_suggest_failed", run_id=getattr(run, "run_id", None), error=str(exc))
        return 0
    return len(candidates)


def suggestion_line(n: int) -> str:
    return f"{n} decision(s) look general — run `sastrike kb share` to review"
