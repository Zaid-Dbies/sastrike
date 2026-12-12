"""The change registry (`kb/changes.py`'s `ChangeStore`) and `kb/adopt.py`'s `undo_change`,
which reverses an active change's effect (rule file / lesson status) and marks its registry row
`undone`. No paid calls, no network."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sastrike.kb.adopt import UndoError, undo_change
from sastrike.kb.changes import CHANGE_STATUSES, Change, ChangeStore


def _c(
    kind="rule", source="run1:1", title="t", content="c", target="kb/rules/php-laravel/1.yaml",
    stack="php-laravel", status="active", reason="", when=None,
) -> Change:
    now = when or datetime.now(UTC)
    return Change(
        kind=kind, source=source, title=title, content=content, target=target, stack=stack,
        status=status, reason=reason, created_at=now, updated_at=now,
    )


class _Cfg:
    """Minimal cfg stand-in: only `kb_path()` is used by `ChangeStore`/`undo_change`."""

    def __init__(self, kb_root: Path) -> None:
        self._kb_root = kb_root

    def kb_path(self) -> Path:
        return self._kb_root


# --------------------------------------------------------------------------------------- ChangeStore


def test_add_get_roundtrip(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c(title="my rule"))
    assert cid > 0
    got = store.get(cid)
    assert got is not None
    assert got.id == cid
    assert got.kind == "rule" and got.title == "my rule" and got.status == "active"
    assert isinstance(got.created_at, datetime)
    store.close()


def test_get_unknown_id_returns_none(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    assert store.get(999) is None
    store.close()


def test_list_newest_first(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    t = datetime.now(UTC)
    store.add(_c(source="s1", title="first", when=t))
    store.add(_c(source="s2", title="second", when=t + timedelta(seconds=1)))
    store.add(_c(source="s3", title="third", when=t + timedelta(seconds=2)))
    titles = [c.title for c in store.list()]
    assert titles == ["third", "second", "first"]
    store.close()


def test_list_filters_by_status(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    store.add(_c(source="s1", status="active"))
    store.add(_c(source="s2", status="undone"))
    assert [c.source for c in store.list(status="active")] == ["s1"]
    assert [c.source for c in store.list(status="undone")] == ["s2"]
    store.close()


def test_by_source(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    store.add(_c(source="run1:1", title="a"))
    store.add(_c(source="run1:2", title="b"))
    found = store.by_source("run1:2")
    assert found is not None and found.title == "b"
    assert store.by_source("nope") is None
    store.close()


def test_set_status_updates_reason_and_unknown_id_returns_false(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c())
    assert store.set_status(cid, "undone", "undone by you") is True
    got = store.get(cid)
    assert got.status == "undone" and got.reason == "undone by you"
    assert store.set_status(999999, "undone", "x") is False
    store.close()


def test_set_target_updates_target_only_and_unknown_id_returns_false(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c(status="failed_test", reason="adopting…", target=""))
    assert store.set_target(cid, "/kb/rules/php/1.yaml") is True
    got = store.get(cid)
    assert got.target == "/kb/rules/php/1.yaml"
    assert got.status == "failed_test" and got.reason == "adopting…"  # untouched
    assert store.set_target(999999, "/x") is False
    store.close()


def test_activate_sets_status_reason_updated_at_and_activated_at(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c(status="failed_test", reason="adopting…"))
    before = store.get(cid)
    assert before.activated_at is None

    assert store.activate(cid, "now active") is True
    after = store.get(cid)
    assert after.status == "active"
    assert after.reason == "now active"
    assert after.activated_at is not None
    assert after.activated_at >= before.created_at
    store.close()


def test_activate_unknown_id_returns_false(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    assert store.activate(999999, "x") is False
    store.close()


def test_set_status_active_does_not_stamp_activated_at(tmp_path: Path) -> None:
    """`kb/verify.py`'s "kept" bookkeeping re-affirms an ALREADY-active row's reason via `set_status`,
    never `activate` -- that must never move `activated_at`, or a later `kb verify` call would use the
    wrong activation cutoff (see verify.py's module docstring)."""
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c(status="failed_test", reason=""))
    store.activate(cid, "first activation")
    activated_at = store.get(cid).activated_at
    assert activated_at is not None

    assert store.set_status(cid, "active", "kept: verified again later") is True
    got = store.get(cid)
    assert got.reason == "kept: verified again later"
    assert got.activated_at == activated_at  # untouched by set_status
    store.close()


def test_migration_adds_activated_at_column_to_pre_existing_database(tmp_path: Path) -> None:
    """A `kb_changes` table created before `activated_at` existed gets the column added on the next
    `ChangeStore.open()` (`_ensure_activated_at_column`) -- `CREATE TABLE IF NOT EXISTS` alone (in
    `_SCHEMA`) is a no-op against an already-existing table and would never add it."""
    import sqlite3

    path = tmp_path / "global.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE kb_changes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL, source TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL,
            target TEXT NOT NULL, stack TEXT, status TEXT NOT NULL DEFAULT 'active',
            reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        """
    )
    now = datetime.now(UTC).isoformat()
    conn.execute(
        "INSERT INTO kb_changes (kind, source, title, content, target, stack, status, reason, "
        "created_at, updated_at) VALUES ('rule', 's1', 't', 'c', 'target', 'php', 'active', '', ?, ?)",
        (now, now),
    )
    conn.commit()
    conn.close()

    store = ChangeStore.open(path)
    try:
        cols = {row[1] for row in store.conn.execute("PRAGMA table_info(kb_changes)").fetchall()}
        assert "activated_at" in cols

        got = store.by_source("s1")
        assert got is not None
        assert got.activated_at is None  # pre-existing row -- never stamped, no crash reading it

        # The migrated store is fully usable afterwards.
        cid = store.add(_c(source="s2", status="failed_test"))
        assert store.activate(cid, "now active") is True
        assert store.get(cid).activated_at is not None
    finally:
        store.close()


def test_migration_survives_concurrent_duplicate_column_race(tmp_path: Path) -> None:
    """The migration's check-then-`ALTER` is not atomic, so two `ChangeStore.
    open()` calls racing on the same pre-migration database can both see the column missing before
    either adds it -- whichever `ALTER TABLE` runs second used to crash with `sqlite3.OperationalError:
    duplicate column name: activated_at`. Simulated deterministically here
    by making a connection's `PRAGMA table_info` report "missing" even though `activated_at` is already
    present -- forcing its `ALTER TABLE` to genuinely collide, exactly like the real race would -- and
    asserting `_ensure_activated_at_column` absorbs that one specific error rather than raising it."""
    import sqlite3

    from sastrike.kb.changes import _ensure_activated_at_column

    class _FakeCursor:
        def fetchall(self) -> list:
            return []  # pretend PRAGMA table_info found no columns at all

    class _StaleSchemaViewConnection(sqlite3.Connection):
        """A connection whose `PRAGMA table_info` lookup is stale (as if captured before another
        connection's concurrent `ALTER TABLE` committed), while every other statement runs for real
        against the actual, already-migrated database."""

        def execute(self, sql: str, *args: object, **kwargs: object):  # type: ignore[override]
            if sql.strip().upper().startswith("PRAGMA TABLE_INFO"):
                return _FakeCursor()
            return super().execute(sql, *args, **kwargs)

    path = tmp_path / "global.sqlite"
    # A real ChangeStore.open() already ran once, so the column genuinely exists on disk.
    ChangeStore.open(path).close()

    racing_conn = sqlite3.connect(path, factory=_StaleSchemaViewConnection)
    try:
        _ensure_activated_at_column(racing_conn)  # must not raise
    finally:
        racing_conn.close()


def test_migration_reraises_unrelated_operational_errors(tmp_path: Path) -> None:
    """Only the specific "duplicate column name" collision is swallowed -- any other
    `sqlite3.OperationalError` (a genuinely different schema problem, a locked database, ...) still
    propagates."""
    import sqlite3

    from sastrike.kb.changes import _ensure_activated_at_column

    class _FakeCursor:
        def fetchall(self) -> list:
            return []

    class _AlwaysFailingAlterConnection(sqlite3.Connection):
        def execute(self, sql: str, *args: object, **kwargs: object):  # type: ignore[override]
            if sql.strip().upper().startswith("PRAGMA TABLE_INFO"):
                return _FakeCursor()
            if sql.strip().upper().startswith("ALTER TABLE"):
                raise sqlite3.OperationalError("database is locked")
            return super().execute(sql, *args, **kwargs)

    path = tmp_path / "global.sqlite"
    conn = sqlite3.connect(path, factory=_AlwaysFailingAlterConnection)
    try:
        with pytest.raises(sqlite3.OperationalError, match="database is locked"):
            _ensure_activated_at_column(conn)
    finally:
        conn.close()


def test_active_overlays_ordering_and_exclusions(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    t = datetime.now(UTC)
    store.add(_c(kind="prompt", source="s1", target="sast.md", status="active", when=t))
    second_id = store.add(_c(kind="prompt", source="s2", target="sast.md", status="active", when=t + timedelta(seconds=1)))
    store.add(_c(kind="prompt", source="s3", target="sast.md", status="undone", when=t + timedelta(seconds=2)))
    store.add(_c(kind="prompt", source="s4", target="other.md", status="active", when=t + timedelta(seconds=3)))
    store.add(_c(kind="rule", source="s5", target="sast.md", status="active", when=t + timedelta(seconds=4)))

    overlays = store.active_overlays("sast.md")
    assert [c.source for c in overlays] == ["s1", "s2"]  # adoption order (oldest first), undone/other excluded

    # Undoing one drops it from the live list without disturbing the other's order.
    store.set_status(second_id, "undone", "x")
    assert [c.source for c in store.active_overlays("sast.md")] == ["s1"]
    store.close()


def test_reopen_persists(tmp_path: Path) -> None:
    ChangeStore.open(tmp_path / "global.sqlite").add(_c(source="persist-me"))
    reopened = ChangeStore.open(tmp_path / "global.sqlite")
    assert reopened.by_source("persist-me") is not None


def test_store_file_is_private(tmp_path: Path) -> None:
    import stat

    path = tmp_path / "kb" / "global.sqlite"
    ChangeStore.open(path).close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


# ----------------------------------------------------------------------------------------- undo_change


def test_undo_change_unknown_id_returns_false(tmp_path: Path) -> None:
    cfg = _Cfg(tmp_path / "kb")
    assert undo_change(cfg, 999) is False


def test_undo_change_rule_unlinks_file_inside_rules_dir(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    rule_path = kb_root / "rules" / "php-laravel" / "1.yaml"
    rule_path.parent.mkdir(parents=True)
    rule_path.write_text("rules: []\n")

    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="rule", target=str(rule_path)))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid, reason="bad rule") is True
    assert not rule_path.exists()

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    got = reopened.get(cid)
    assert got.status == "undone" and got.reason == "bad rule"
    reopened.close()


def test_undo_change_rule_missing_file_is_fine(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    missing = kb_root / "rules" / "php-laravel" / "does-not-exist.yaml"

    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="rule", target=str(missing)))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid) is True

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    assert reopened.get(cid).status == "undone"
    reopened.close()


def test_undo_change_rule_never_deletes_outside_rules_dir(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    outside = tmp_path / "outside.yaml"
    outside.write_text("do not delete me\n")

    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="rule", target=str(outside)))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid) is True
    assert outside.exists()  # never deleted -- outside kb_path()/"rules"

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    assert reopened.get(cid).status == "undone"
    reopened.close()


def test_undo_change_example_marks_lesson_undone(tmp_path: Path) -> None:
    from sastrike.kb.store import GlobalKB, Lesson

    kb_root = tmp_path / "kb"
    gkb = GlobalKB.open(kb_root / "global.sqlite")
    lesson_id = gkb.share(Lesson(
        source_project="research", fingerprint="fp1", category="xss", stack="php-laravel",
        rule_id="r1", note="n", decision="not_a_bug", shared_at=datetime.now(UTC),
    ))
    gkb.close()

    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="example", target=f"lesson:{lesson_id}"))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid) is True

    gkb2 = GlobalKB.open(kb_root / "global.sqlite")
    assert lesson_id not in [l.id for l in gkb2.active()]
    gkb2.close()

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    assert reopened.get(cid).status == "undone"
    reopened.close()


def test_undo_change_prompt_just_flips_status(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="prompt", target="sast.md"))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid) is True

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    assert reopened.get(cid).status == "undone"
    reopened.close()


def test_change_statuses_constant(tmp_path: Path) -> None:
    assert CHANGE_STATUSES == ("active", "undone", "failed_test")


def test_set_status_rejects_invalid_status(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c())
    with pytest.raises(ValueError):
        store.set_status(cid, "bogus", "x")
    assert store.get(cid).status == "active"  # rejected before any mutation
    store.close()


def test_undo_change_already_undone_raises_and_leaves_it_unchanged(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="prompt", target="sast.md"))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid, reason="first undo") is True

    with pytest.raises(UndoError, match="already undone"):
        undo_change(cfg, cid, reason="second undo")

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    got = reopened.get(cid)
    assert got.status == "undone" and got.reason == "first undo"  # untouched by the second, raising call
    reopened.close()


def test_undo_change_failed_test_raises_and_leaves_it_unchanged(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="rule", status="failed_test", reason="hit a decoy"))
    store.close()

    cfg = _Cfg(kb_root)
    with pytest.raises(UndoError, match="never active"):
        undo_change(cfg, cid)

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    got = reopened.get(cid)
    assert got.status == "failed_test" and got.reason == "hit a decoy"
    reopened.close()


def test_undo_change_example_malformed_target_does_not_crash(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="example", target="lesson:not-a-number"))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid, reason="undone by you") is True  # never raises/crashes

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    got = reopened.get(cid)
    assert got.status == "undone"
    assert "could not be parsed" in got.reason and "lesson:not-a-number" in got.reason
    reopened.close()


def test_undo_change_rule_relative_target_resolves_against_kb_path_not_cwd(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    rule_path = kb_root / "rules" / "php-laravel" / "1.yaml"
    rule_path.parent.mkdir(parents=True)
    rule_path.write_text("rules: []\n")

    store = ChangeStore.open(kb_root / "global.sqlite")
    # A relative target, as `kb adopt` might write one -- must resolve against cfg.kb_path(), not the
    # process's current working directory (which, in a test run, is the repo root, not kb_root).
    cid = store.add(_c(kind="rule", target="rules/php-laravel/1.yaml"))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid) is True
    assert not rule_path.exists()


def test_undo_change_default_reason(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    store = ChangeStore.open(kb_root / "global.sqlite")
    cid = store.add(_c(kind="prompt", target="sast.md"))
    store.close()

    cfg = _Cfg(kb_root)
    assert undo_change(cfg, cid) is True

    reopened = ChangeStore.open(kb_root / "global.sqlite")
    assert reopened.get(cid).reason == "undone by you"
    reopened.close()


# ------------------------------------------------------------------------- unique source, undone changes stay undone


def test_source_is_unique(tmp_path: Path) -> None:
    import sqlite3

    store = ChangeStore.open(tmp_path / "global.sqlite")
    store.add(_c(source="dup"))
    with pytest.raises(sqlite3.IntegrityError):
        store.add(_c(source="dup"))
    store.close()


def test_unique_source_migration_is_idempotent(tmp_path: Path) -> None:
    from sastrike.kb.changes import UNIQUE_SOURCE_INDEX

    path = tmp_path / "global.sqlite"
    for _ in range(3):
        ChangeStore.open(path).close()
    store = ChangeStore.open(path)
    rows = store.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name=?", (UNIQUE_SOURCE_INDEX,)
    ).fetchall()
    assert len(rows) == 1
    store.close()


def test_unique_source_migration_tolerates_existing_duplicates(tmp_path: Path) -> None:
    """A pre-index database that already holds two rows for one source still opens (index skipped,
    warning logged) -- never a crash, never a data rewrite."""
    import sqlite3

    from sastrike.kb.changes import _SCHEMA, UNIQUE_SOURCE_INDEX

    path = tmp_path / "global.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(_SCHEMA)
    now = datetime.now(UTC).isoformat()
    for _ in range(2):
        conn.execute(
            "INSERT INTO kb_changes (kind, source, title, content, target, status, created_at, updated_at) "
            "VALUES ('prompt', 'same', 't', 'c', 'sast.md', 'active', ?, ?)", (now, now),
        )
    conn.commit()
    conn.close()

    store = ChangeStore.open(path)
    assert len(store.list()) == 2
    assert store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?", (UNIQUE_SOURCE_INDEX,)
    ).fetchone() is None
    store.close()


def test_set_reason_if_active_never_resurrects_an_undone_change(tmp_path: Path) -> None:
    store = ChangeStore.open(tmp_path / "global.sqlite")
    cid = store.add(_c(source="s-guard", status="active"))
    assert store.set_reason_if_active(cid, "kept") is True
    assert store.get(cid).reason == "kept"
    store.set_status(cid, "undone", "undone by you")
    assert store.set_reason_if_active(cid, "kept again") is False
    got = store.get(cid)
    assert got.status == "undone" and got.reason == "undone by you"
    assert store.set_reason_if_active(9999, "x") is False
    store.close()
