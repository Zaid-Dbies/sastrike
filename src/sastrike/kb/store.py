"""SQLite stores for memory. Exact-match lookups only (no embeddings).

ProjectKB — one file per project: the USER's approve/reject verdicts, append-only, latest row per
fingerprint wins. GlobalKB — lessons the user explicitly shared across projects."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from sastrike.contracts.finding import FINGERPRINT_RECIPE, normalize_snippet
from sastrike.eval.families import family_name
from sastrike.kb.sqlite_private import connect_private

# The fingerprint recipe changed. For ONE release,
# a verdict lookup that misses by fingerprint falls back to (path, family, normalized line). Set to False
# (and delete ProjectKB.latest_legacy) in the release after.
LEGACY_FINGERPRINT_FALLBACK = True

_PROJECT_SCHEMA = """
CREATE TABLE IF NOT EXISTS verdicts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL, rule_id TEXT NOT NULL, category TEXT NOT NULL, engine TEXT NOT NULL,
    path TEXT NOT NULL, start_line INTEGER NOT NULL, symbol TEXT, stack TEXT,
    decision TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', code_hash TEXT,
    run_id TEXT NOT NULL, decided_at TEXT NOT NULL, recipe TEXT
);
CREATE INDEX IF NOT EXISTS idx_verdicts_fp ON verdicts(fingerprint);
CREATE INDEX IF NOT EXISTS idx_verdicts_path ON verdicts(path);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

LESSON_STATUSES = ("active", "undone")

_GLOBAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS lessons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_project TEXT NOT NULL, fingerprint TEXT NOT NULL, category TEXT NOT NULL, stack TEXT,
    rule_id TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', decision TEXT NOT NULL,
    shared_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', content TEXT NOT NULL DEFAULT ''
);
"""


def project_kb_path(kb_root: Path, target_name: str, target_root: Path) -> Path:
    digest = hashlib.sha256(str(target_root).encode("utf-8")).hexdigest()[:8]
    return Path(kb_root) / "projects" / f"{target_name}-{digest}.sqlite"


def open_project_kb(run: Any) -> ProjectKB:
    """The project KB for `run`'s target. `run` is orchestrator.run.Run, duck-typed here (`cfg`,
    `target`) so kb/store.py does not need to import the orchestrator package. Records
    `target_root`/`target_name` in the store's `meta` table so a later
    fine-tuning export can find the project's source files -- a project kb opened only via
    `ProjectKB.open(path)` directly (e.g. `sastrike kb show`) never gets this, which is why export
    treats a missing `target_root` as "code unavailable" rather than an error."""
    kb = ProjectKB.open(project_kb_path(run.cfg.kb_path(), run.target.name, Path(run.target.root)))
    try:
        kb.set_meta("target_root", str(run.target.root))
        kb.set_meta("target_name", run.target.name)
    except BaseException:
        kb.close()
        raise
    return kb


class Verdict(BaseModel):
    fingerprint: str
    rule_id: str
    category: str
    engine: str
    path: str
    start_line: int
    symbol: str | None = None
    stack: str | None = None
    decision: Literal["real", "not_a_bug"]
    note: str = ""
    code_hash: str | None = None
    run_id: str
    decided_at: datetime
    # Fingerprint recipe this verdict's fingerprint was computed with. None = recorded before recipe
    # versions existed (legacy) — the only rows `latest_legacy` may match.
    recipe: str | None = FINGERPRINT_RECIPE


class Lesson(BaseModel):
    id: int | None = None
    source_project: str
    fingerprint: str
    category: str
    stack: str | None = None
    rule_id: str
    note: str = ""
    decision: Literal["real", "not_a_bug"]
    shared_at: datetime
    status: Literal["active", "undone"] = "active"
    content: str = ""  # a research example's code (vulnerable + safe), shown to the AI wrapped as untrusted


_VERDICT_COLS = ("fingerprint", "rule_id", "category", "engine", "path", "start_line", "symbol", "stack",
                 "decision", "note", "code_hash", "run_id", "decided_at", "recipe")


def _verdict(row: sqlite3.Row) -> Verdict:
    d = {k: row[k] for k in _VERDICT_COLS}
    d["decided_at"] = datetime.fromisoformat(d["decided_at"])
    return Verdict(**d)


class ProjectKB:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    @classmethod
    def open(cls, path: Path) -> ProjectKB:
        conn = connect_private(path, _PROJECT_SCHEMA)
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(verdicts)").fetchall()}
        if "recipe" not in cols:  # a KB written before recipe versions: its rows stay NULL = legacy
            with conn:
                conn.execute("ALTER TABLE verdicts ADD COLUMN recipe TEXT")
        return cls(conn)

    def close(self) -> None:
        self.conn.close()

    def record(self, v: Verdict) -> None:
        vals = [getattr(v, c) for c in _VERDICT_COLS]
        vals[_VERDICT_COLS.index("decided_at")] = v.decided_at.isoformat()
        with self.conn:
            self.conn.execute(
                f"INSERT INTO verdicts ({', '.join(_VERDICT_COLS)}) VALUES ({', '.join('?' * len(_VERDICT_COLS))})",
                vals,
            )

    def latest(self, fingerprint: str) -> Verdict | None:
        row = self.conn.execute(
            "SELECT * FROM verdicts WHERE fingerprint = ? ORDER BY decided_at DESC, seq DESC LIMIT 1",
            (fingerprint,),
        ).fetchone()
        return _verdict(row) if row else None

    def latest_legacy(
        self,
        *,
        path: str,
        category: str,
        normalized_line: str,
        line_at: Callable[[int], str | None],
        symbol: str | None = None,
        symbol_at: Callable[[int], str | None] | None = None,
    ) -> Verdict | None:
        """Migration fallback (one release — remove with LEGACY_FINGERPRINT_FALLBACK):
        verdicts recorded before the fingerprint recipe changed are keyed by the OLD fingerprint, so an
        exact `latest(fingerprint)` misses them. This matches on `(path, family, normalized line)`
        instead: a verdict on the same `path`, whose category is in the same family, whose recorded
        `start_line` shows — in the CURRENT redacted view, via `line_at(n)` — the same normalized line
        as the finding. Latest such verdict wins. `normalized_line` empty → no match (never match on
        nothing). Dependency (SCA) verdicts never match: under the old recipe every advisory in one
        lockfile shared one fingerprint, so an old SCA verdict does not say which advisory it was about.
        Only LEGACY rows (`recipe IS NULL`) are considered — a verdict recorded under the current recipe
        is matched by its exact fingerprint or not at all. When the caller has the code index
        (`symbol_at(n)` = the enclosing symbol at line n), the verdict's recorded line must also sit in
        the finding's `symbol`, so the same line text in two methods never shares a verdict.
        Callers still apply their own code-hash check before hiding anything."""
        if not LEGACY_FINGERPRINT_FALLBACK or not normalized_line:
            return None
        fam = family_name(category)
        if fam == "dependency":
            return None
        rows = self.conn.execute(
            "SELECT v.* FROM verdicts v WHERE v.path = ? AND v.recipe IS NULL "
            "ORDER BY v.decided_at DESC, v.seq DESC",
            (path,),
        ).fetchall()
        seen: set[str] = set()
        for row in rows:
            v = _verdict(row)
            if v.fingerprint in seen:
                continue  # only the latest verdict per (old) fingerprint counts, as in latest()
            seen.add(v.fingerprint)
            if family_name(v.category) != fam:
                continue
            line = line_at(v.start_line)
            if line is None or normalize_snippet(line) != normalized_line:
                continue
            if symbol_at is not None and symbol_at(v.start_line) != symbol:
                continue
            return v
        return None

    def latest_all(self) -> list[Verdict]:
        rows = self.conn.execute(
            "SELECT v.* FROM verdicts v WHERE v.seq = (SELECT v2.seq FROM verdicts v2 WHERE v2.fingerprint = "
            "v.fingerprint ORDER BY v2.decided_at DESC, v2.seq DESC LIMIT 1) ORDER BY v.decided_at DESC, v.seq DESC"
        ).fetchall()
        return [_verdict(r) for r in rows]

    def forget(self, fingerprint: str) -> int:
        with self.conn:
            return self.conn.execute("DELETE FROM verdicts WHERE fingerprint = ?", (fingerprint,)).rowcount

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_note(self, fingerprint: str, note: str) -> bool:
        latest = self.conn.execute(
            "SELECT seq FROM verdicts WHERE fingerprint = ? ORDER BY decided_at DESC, seq DESC LIMIT 1",
            (fingerprint,),
        ).fetchone()
        if latest is None:
            return False
        with self.conn:
            self.conn.execute("UPDATE verdicts SET note = ? WHERE seq = ?", (note, latest["seq"]))
        return True


class GlobalKB:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    @classmethod
    def open(cls, path: Path) -> GlobalKB:
        conn = connect_private(path, _GLOBAL_SCHEMA)
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(lessons)").fetchall()}
        if "content" not in cols:  # an older KB: examples stored only title + reason
            with conn:
                conn.execute("ALTER TABLE lessons ADD COLUMN content TEXT NOT NULL DEFAULT ''")
        return cls(conn)

    def close(self) -> None:
        self.conn.close()

    def share(self, lesson: Lesson) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO lessons (source_project, fingerprint, category, stack, rule_id, note, decision, "
                "shared_at, status, content) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (lesson.source_project, lesson.fingerprint, lesson.category, lesson.stack, lesson.rule_id,
                 lesson.note, lesson.decision, lesson.shared_at.isoformat(), lesson.status, lesson.content),
            )
            return int(cur.lastrowid)

    def is_shared(self, source_project: str, fingerprint: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM lessons WHERE source_project = ? AND fingerprint = ? AND status = 'active'",
            (source_project, fingerprint),
        ).fetchone() is not None

    def set_status(self, lesson_id: int, status: str) -> bool:
        """`kb/adopt.py`'s `undo_change` calls this to mark an example-kind change's lesson
        `undone` -- the lesson row is kept (undo never deletes history), just excluded
        from `active()` from then on. Unknown id -> False."""
        if status not in LESSON_STATUSES:
            raise ValueError(f"invalid lesson status '{status}' -- use one of: {', '.join(LESSON_STATUSES)}")
        with self.conn:
            rowcount = self.conn.execute(
                "UPDATE lessons SET status = ? WHERE id = ?", (status, lesson_id)
            ).rowcount
        return rowcount > 0

    def active(self, stack: str | None = None) -> list[Lesson]:
        q = "SELECT * FROM lessons WHERE status = 'active'"
        args: list[str] = []
        if stack is not None:
            q += " AND stack = ?"
            args.append(stack)
        rows = self.conn.execute(q + " ORDER BY shared_at DESC, id DESC", args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["shared_at"] = datetime.fromisoformat(d["shared_at"])
            out.append(Lesson(**d))
        return out
