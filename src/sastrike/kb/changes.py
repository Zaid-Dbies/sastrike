"""Change registry: every adopted (or attempted) research suggestion -- a tested rule, a
lesson turned into a GlobalKB example, or a prompt overlay -- gets one `Change` row here, in the same
sqlite file as `kb/store.py`'s `GlobalKB` (`cfg.kb_path() / "global.sqlite"`), in its own table
(`kb_changes`) so the stores never collide.

This is the single source of truth `kb history` reads, `kb undo` (via `kb/adopt.py`'s `undo_change`)
reverses, and `load_prompt` reads through `active_overlays` -- never deleted, only marked
`undone` or `failed_test` (undo never deletes history).

`activated_at`: the moment a row's `status` actually became `active`,
distinct from `created_at` (when the row was FIRST INSERTED, which for a `rule`/`example` is when
`kb/adopt.py` writes the non-active `ADOPTING_MARKER` placeholder -- possibly long before the row is
ever flipped active, if that adoption is interrupted and only finishes on a LATER `sastrike kb adopt`
run). `kb/verify.py` needs the true activation moment, not the insertion moment, to tell whether a scan
was taken before or after a change went live -- see its own module docstring. `ChangeStore.activate()`
is the ONE place that stamps it, used by every adopt/resume path in `kb/adopt.py` that flips a row
active; `set_status(..., "active", ...)` (used e.g. by `kb/verify.py` to refresh an already-active
change's reason after a "kept" verify) deliberately leaves `activated_at` untouched, the same reasoning
`verify.py` already applies to `updated_at`. `NULL` for a row created before this column existed, or
one never yet activated -- `kb/verify.py` falls back to `created_at` for those, documented at its own
call site."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from sastrike.kb.sqlite_private import connect_private
from sastrike.logging import get_logger

log = get_logger(__name__)

UNIQUE_SOURCE_INDEX = "uq_kb_changes_source"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS kb_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL, source TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL,
    target TEXT NOT NULL, stack TEXT, status TEXT NOT NULL DEFAULT 'active',
    reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    activated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_kb_changes_status ON kb_changes(status);
CREATE INDEX IF NOT EXISTS idx_kb_changes_source ON kb_changes(source);
CREATE INDEX IF NOT EXISTS idx_kb_changes_target ON kb_changes(kind, status, target);
"""


def _ensure_activated_at_column(conn: sqlite3.Connection) -> None:
    """Idempotent migration for a `kb_changes` table created before `activated_at` existed: `CREATE
    TABLE IF NOT EXISTS` (in `_SCHEMA`, applied by `connect_private` on every `open()`) is a no-op
    against an already-existing table, so it never adds a column an older database is
    missing. Checked via `PRAGMA table_info` rather than a version table -- cheap, and correct even if
    this runs against a database from before any migration mechanism existed at all.

    The check-then-`ALTER` above is not atomic, and sqlite has no `ADD COLUMN IF
    NOT EXISTS`. Two processes (or two `ChangeStore.open()` calls in the same process, e.g. two
    concurrent `sastrike` CLI invocations) opening the SAME pre-migration database can both see the
    column missing before either has added it; whichever `ALTER TABLE` runs second then fails with
    `sqlite3.OperationalError: duplicate column name: activated_at` -- a real, reproduced crash,
    not a hypothetical. That specific failure means "someone else already finished this
    exact migration", which is the outcome this function exists to reach either way, so it's treated as
    success; any OTHER `OperationalError` (a locked database, a genuinely different schema problem, ...)
    is a real failure and is re-raised unchanged."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(kb_changes)").fetchall()}
    if "activated_at" not in cols:
        try:
            with conn:
                conn.execute("ALTER TABLE kb_changes ADD COLUMN activated_at TEXT")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise


def _ensure_unique_source_index(conn: sqlite3.Connection) -> bool:
    """Idempotent migration: one `kb_changes` row per research suggestion, enforced
    by a UNIQUE index on `source`, so two concurrent `sastrike kb adopt` processes that both saw
    `by_source(...) is None` cannot both insert -- the loser gets `sqlite3.IntegrityError`, which
    `kb/adopt.py` reports as "already being adopted elsewhere". An existing database that ALREADY holds
    a duplicate `source` (possible only from before this index) cannot take the index: that is logged
    as a warning and index creation is skipped, never a crash and never a data rewrite. Returns True if
    the index exists afterwards."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?", (UNIQUE_SOURCE_INDEX,)
    ).fetchone()
    if exists:
        return True
    dup = conn.execute(
        "SELECT source FROM kb_changes GROUP BY source HAVING COUNT(*) > 1 LIMIT 1"
    ).fetchone()
    if dup is not None:
        log.warning(
            "kb_changes has duplicate rows for one source -- not adding the unique-source index "
            "(concurrent double-adoption is not prevented on this database)", source=dup[0],
        )
        return False
    try:
        with conn:
            conn.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS {UNIQUE_SOURCE_INDEX} ON kb_changes(source)")
    except sqlite3.IntegrityError:
        # A concurrent writer inserted a duplicate between the check above and CREATE INDEX.
        log.warning("kb_changes gained a duplicate source while indexing -- unique-source index skipped")
        return False
    return True


class Change(BaseModel):
    id: int | None = None
    kind: Literal["rule", "example", "prompt"]
    source: str  # research suggestion id, e.g. "20260925-101500-abc123:2"
    title: str
    content: str
    target: str  # rule: file path; example: "lesson:<lesson id>"; prompt: prompt file name e.g. "sast.md"
    stack: str | None = None
    status: Literal["active", "undone", "failed_test"]
    reason: str = ""  # test outcome / undo reason
    created_at: datetime
    updated_at: datetime
    activated_at: datetime | None = None  # see module docstring; set only by `ChangeStore.activate()`


_CHANGE_COLS = (
    "kind", "source", "title", "content", "target", "stack", "status", "reason", "created_at", "updated_at",
)

CHANGE_STATUSES = ("active", "undone", "failed_test")


def _change(row: sqlite3.Row) -> Change:
    d: dict[str, object] = {k: row[k] for k in _CHANGE_COLS}
    d["id"] = row["id"]
    d["created_at"] = datetime.fromisoformat(row["created_at"])
    d["updated_at"] = datetime.fromisoformat(row["updated_at"])
    # `activated_at` always exists by the time any row is read here -- `ChangeStore.open()` runs
    # `_ensure_activated_at_column` before any query -- so a plain lookup (not `.keys()` membership,
    # which on `sqlite3.Row` tests VALUES, not column names) is enough; `NULL` means "not stamped yet".
    d["activated_at"] = datetime.fromisoformat(row["activated_at"]) if row["activated_at"] else None
    return Change(**d)


class ChangeStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    @classmethod
    def open(cls, path: Path, *, timeout: float = 5.0) -> ChangeStore:
        """`timeout` bounds how long sqlite retries a locked database before raising -- see
        `connect_private`. Defaults to sqlite3's own default (unchanged for every existing caller);
        `agents.prompt_loader`'s overlay read passes a shorter one so a concurrent writer's lock can't
        stall a scan for long."""
        conn = connect_private(path, _SCHEMA, timeout=timeout)
        try:
            _ensure_activated_at_column(conn)
            _ensure_unique_source_index(conn)
        except BaseException:
            conn.close()
            raise
        return cls(conn)

    def close(self) -> None:
        self.conn.close()

    def add(self, c: Change) -> int:
        """Inserts `c` as a new row. `activated_at` is passed through as given (`None` for the normal
        case -- a fresh row is never active yet, or a `prompt` change that goes active immediately and
        relies on `created_at` as its activation moment, per `_activated_at()` in `kb/verify.py`) rather
        than always forced to `NULL`, so a caller that already knows the real activation instant (e.g. a
        test simulating a resumed row) can set it directly; `ChangeStore.activate()` remains the normal
        way a row transitions to active."""
        vals = [getattr(c, col) for col in _CHANGE_COLS]
        vals[_CHANGE_COLS.index("created_at")] = c.created_at.isoformat()
        vals[_CHANGE_COLS.index("updated_at")] = c.updated_at.isoformat()
        vals.append(c.activated_at.isoformat() if c.activated_at else None)
        with self.conn:
            cur = self.conn.execute(
                f"INSERT INTO kb_changes ({', '.join(_CHANGE_COLS)}, activated_at) "
                f"VALUES ({', '.join('?' * len(_CHANGE_COLS))}, ?)",
                vals,
            )
            return int(cur.lastrowid)

    def get(self, change_id: int) -> Change | None:
        row = self.conn.execute("SELECT * FROM kb_changes WHERE id = ?", (change_id,)).fetchone()
        return _change(row) if row else None

    def by_source(self, source: str) -> Change | None:
        row = self.conn.execute(
            "SELECT * FROM kb_changes WHERE source = ? ORDER BY id DESC LIMIT 1", (source,)
        ).fetchone()
        return _change(row) if row else None

    def list(self, status: str | None = None) -> list[Change]:
        if status is None:
            rows = self.conn.execute("SELECT * FROM kb_changes ORDER BY created_at DESC, id DESC").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM kb_changes WHERE status = ? ORDER BY created_at DESC, id DESC", (status,)
            ).fetchall()
        return [_change(r) for r in rows]

    def set_status(self, change_id: int, status: str, reason: str) -> bool:
        if status not in CHANGE_STATUSES:
            raise ValueError(f"invalid change status '{status}' -- use one of: {', '.join(CHANGE_STATUSES)}")
        now = datetime.now(UTC).isoformat()
        with self.conn:
            rowcount = self.conn.execute(
                "UPDATE kb_changes SET status = ?, reason = ?, updated_at = ? WHERE id = ?",
                (status, reason, now, change_id),
            ).rowcount
        return rowcount > 0

    def set_reason_if_active(self, change_id: int, reason: str) -> bool:
        """Re-affirm an ALREADY-active row's `reason` (e.g. `kb/verify.py`'s "kept" bookkeeping) in ONE
        guarded UPDATE: it only touches the row while it is still `status='active'`, so a change undone
        by someone else between the caller's read and this write is never resurrected. `activated_at`
        is left untouched. Returns False if the row is unknown or no longer active."""
        now = datetime.now(UTC).isoformat()
        with self.conn:
            rowcount = self.conn.execute(
                "UPDATE kb_changes SET reason = ?, updated_at = ? WHERE id = ? AND status = 'active'",
                (reason, now, change_id),
            ).rowcount
        return rowcount > 0

    def activate(self, change_id: int, reason: str) -> bool:
        """Flip `change_id` to `active`, recording `reason` and stamping `activated_at` to now -- the
        ONE place `kb/adopt.py`'s adopt/resume paths call when a row transitions to active, so
        `activated_at` always reflects the real moment the effect went live (which, for a
        `rule`/`example` resumed after an interrupted adoption, can be well after `created_at` -- see
        the module docstring). Re-affirming an ALREADY-active row's reason (e.g. `kb/verify.py`'s "kept"
        bookkeeping) must use `set_status` instead, which leaves `activated_at` untouched -- calling
        this here would silently move the goalposts on every future `kb verify`. Unknown `change_id` ->
        `False`, like `set_status`."""
        now = datetime.now(UTC).isoformat()
        with self.conn:
            rowcount = self.conn.execute(
                "UPDATE kb_changes SET status = 'active', reason = ?, updated_at = ?, activated_at = ? "
                "WHERE id = ?",
                (reason, now, now, change_id),
            ).rowcount
        return rowcount > 0

    def set_target(self, change_id: int, target: str) -> bool:
        """Point `change_id`'s row at `target`, leaving its `status`/`reason` untouched. `kb/adopt.py`'s
        `adopt_approved` uses this to record where a rule's file will live (or an example's
        `lesson:<id>`) as its OWN step, separate from flipping the row `active` -- so a crash between
        "the on-disk/GlobalKB effect now exists" and "the row says so" is never possible: the row is
        updated to point at it (still non-active) BEFORE that effect is created, and only flipped
        `active` after it succeeds. Unknown `change_id` -> False, like `set_status`."""
        now = datetime.now(UTC).isoformat()
        with self.conn:
            rowcount = self.conn.execute(
                "UPDATE kb_changes SET target = ?, updated_at = ? WHERE id = ?",
                (target, now, change_id),
            ).rowcount
        return rowcount > 0

    def active_overlays(self, prompt_name: str) -> list[Change]:
        """`kind = 'prompt'`, `status = 'active'`, `target = prompt_name`, oldest first (adoption
        order) -- `load_prompt` appends each overlay's content in this order."""
        rows = self.conn.execute(
            "SELECT * FROM kb_changes WHERE kind = 'prompt' AND status = 'active' AND target = ? "
            "ORDER BY id ASC",
            (prompt_name,),
        ).fetchall()
        return [_change(r) for r in rows]
