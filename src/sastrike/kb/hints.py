"""Memory hints: turn the user's own past decisions into a capped list of prompt lines the
SAST agent sees alongside a slice's own module message (never inside the Global Security Context).

Two sources, both read-only here and both exact matching only (no embeddings):
  - ProjectKB (this target's own history): the user's verdicts on findings in files this request is
    about to show the model again, then verdicts elsewhere in the project for the same stack and defect
    family as something this request's code contains.
  - GlobalKB (lessons shared, by explicit user command, across projects): verdicts for the same stack
    and defect family, from other projects.

`load_lessons(run)` never creates a KB file -- it only reads ones that already exist (mirrors
kb/filter.py's `apply_memory_filter`: a run that never recorded a human decision must not grow a kb/
directory just because a prompt was built)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from sastrike.agents.boundary import render_single_line, wrap_untrusted
from sastrike.agents.context import CHARS_PER_TOKEN, SliceContext
from sastrike.eval.families import family_name
from sastrike.kb.labels import canonical_stack
from sastrike.kb.store import GlobalKB, Lesson, ProjectKB, Verdict, project_kb_path
from sastrike.logging import get_logger

log = get_logger(__name__)


def _decision_label(decision: str) -> str:
    return "real" if decision == "real" else "not a bug"


def _project_line(v: Verdict) -> str:
    note = f' — "{render_single_line(v.note)}"' if v.note else ""
    return (
        f"- {_decision_label(v.decision)}: {render_single_line(v.category)} at "
        f"{render_single_line(v.path)}:{v.start_line}{note} (you, {v.decided_at.date().isoformat()})"
    )


EXAMPLE_PROMPT_CHARS = 1200  # per example; the whole lessons block is still capped by hints_max_tokens


def _global_line(lesson: Lesson) -> str:
    note = f' — "{render_single_line(lesson.note)}"' if lesson.note else ""
    line = (
        f"- {_decision_label(lesson.decision)} (shared lesson): {render_single_line(lesson.category)} in "
        f"{render_single_line(canonical_stack(lesson.stack))}{note}"
    )
    content = (lesson.content or "").strip()
    if content:
        # A research example's code (vulnerable + safe): research output is untrusted material.
        line += "\n  example:\n" + wrap_untrusted(content[:EXAMPLE_PROMPT_CHARS], source=f"research-example:{lesson.id}")
    return line


def lessons_for(ctx: SliceContext, project: list[Verdict], global_: list[Lesson], max_tokens: int) -> list[str]:
    """Rendered lesson lines for `ctx`, capped at `max_tokens`, ranked in this order:
      1. project verdicts on one of this request's own files;
      2. other project verdicts whose (stack, defect family) matches this request's stack and a
         category its code has a tagged engine finding / sink for;
      3. global (shared) lessons matching the same (stack, defect family).
    Newest first within each group. Stops adding as soon as the running token estimate would exceed the
    cap; `max_tokens <= 0` yields no lines at all."""
    if max_tokens <= 0:
        return []

    request_files = {f.path for f in ctx.files}
    request_categories = {family_name(e["category"]) for e in ctx.engine_findings}
    request_categories |= {family_name(n["sub_kind"]) for n in ctx.taint_nodes if n["role"] == "sink"}

    def _matches_request(stack: str | None, category: str) -> bool:
        return (
            stack is not None and canonical_stack(stack) == canonical_stack(ctx.stack)
            and family_name(category) in request_categories
        )

    same_file = sorted((v for v in project if v.path in request_files), key=lambda v: v.decided_at, reverse=True)
    same_project = sorted(
        (v for v in project if v.path not in request_files and _matches_request(v.stack, v.category)),
        key=lambda v: v.decided_at, reverse=True,
    )
    project_hits = same_file + same_project
    global_hits = sorted(
        (g for g in global_ if _matches_request(g.stack, g.category)),
        key=lambda g: g.shared_at, reverse=True,
    )

    lines = [_project_line(v) for v in project_hits] + [_global_line(g) for g in global_hits]

    out: list[str] = []
    total_tokens = 0.0
    for line in lines:
        total_tokens += len(line) / CHARS_PER_TOKEN
        if total_tokens > max_tokens:
            break
        out.append(line)
    return out


def _load_project(path: Path, run: Any) -> list[Verdict]:
    """`path`'s verdicts, or `[]` on any (OSError, sqlite3.Error) -- a locked (dashboard writing an
    approval concurrently), corrupt or otherwise unreadable KB file must degrade the AI's hints, never
    crash the run (same failure mode as kb/filter.py and orchestrator/approvals.py)."""
    if not path.exists():
        return []
    try:
        kb = ProjectKB.open(path)
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.hints_load_failed", run_id=getattr(run, "run_id", None), store="project", error=str(exc))
        return []
    try:
        return kb.latest_all()
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.hints_load_failed", run_id=getattr(run, "run_id", None), store="project", error=str(exc))
        return []
    finally:
        kb.close()


def _load_global(path: Path, run: Any) -> list[Lesson]:
    """Same degrade-on-failure contract as `_load_project`, for the shared global lessons store."""
    if not path.exists():
        return []
    try:
        gkb = GlobalKB.open(path)
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.hints_load_failed", run_id=getattr(run, "run_id", None), store="global", error=str(exc))
        return []
    try:
        return gkb.active()
    except (OSError, sqlite3.Error) as exc:
        log.warning("kb.hints_load_failed", run_id=getattr(run, "run_id", None), store="global", error=str(exc))
        return []
    finally:
        gkb.close()


def load_lessons(run: Any) -> tuple[list[Verdict], list[Lesson]]:
    """This target's project verdicts and every active global lesson, read once per run. Reads a store
    only if its file already exists on disk; never creates one (`run` is duck-typed: `cfg.kb_path()`,
    `target.name`, `target.root`, matching `kb.store.open_project_kb`). A store that exists but can't be
    opened or read (locked, corrupt, permission-denied, ...) contributes `[]` instead of raising --
    whatever the *other* store loaded is still returned."""
    kb_root = run.cfg.kb_path()
    project_path = project_kb_path(kb_root, run.target.name, Path(run.target.root))
    global_path = kb_root / "global.sqlite"

    return _load_project(project_path, run), _load_global(global_path, run)
