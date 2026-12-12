"""`load_prompt` overlays.

Prompt overlays are Research Center suggestions of `kind="prompt"` a user has explicitly adopted
(`kb adopt`) — model-written text the user approved, appended to the base prompt file so
`compose_system_prompt`/agents pick it up. `sastrike.kb.changes.ChangeStore` is the source of truth;
`load_prompt` must:

  * return the base prompt BYTE-IDENTICAL to today when there are no active overlays for that name
    (including: no KB sqlite file has ever been created — `load_prompt` must never create one just
    by being called, since `ChangeStore.open()`/`connect_private()` create the file as a side effect
    of opening it);
  * append active overlays (oldest adoption first) under a fixed header, each rendered on ONE line
    via `sastrike.agents.boundary.render_single_line` (overlay content is user-approved but
    model-written, so a stray newline must not be able to forge a new heading/instruction line);
  * never show an `undone` overlay;
  * degrade to the base text (logging a warning) if the KB file is present but unreadable/corrupt —
    a broken Research Center database must never crash a scan;
  * open the ChangeStore AT MOST ONCE per prompt name per process (`load_prompt` runs
    once per scan slice, hundreds of times in a scan) — the active-overlay list is cached and reused
    until `sastrike.agents.prompt_loader.invalidate_prompt_overlays()` is called, which is exactly what
    `kb/adopt.py` does after an add/`set_status` (including undo). A store mutation made WITHOUT going
    through that invalidation is deliberately NOT visible until it happens — a scan's system prompt
    must stay byte-stable for its whole run, even if another process adopts/undoes something
    concurrently;
  * NEVER cache a failed read (only a CONFIRMED outcome — no KB file, or a clean sqlite
    read — is cached; a transient lock/corruption degrades only the ONE call it happened on, so the
    very next call retries instead of permanently hiding this prompt's overlays for the rest of the
    process, e.g. across the several models `eval/model_compare.py` runs in one process).
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

from sastrike.agents import prompt_loader
from sastrike.agents.prompt_loader import load_prompt
from sastrike.config import load_config
from sastrike.kb.changes import Change, ChangeStore

PROMPT_NAME = "sast.md"


def _base_text(name: str = PROMPT_NAME) -> str:
    return resources.files("sastrike.agents.prompts").joinpath(name).read_text(encoding="utf-8")


def _kb_file() -> Path:
    cfg, _, _ = load_config()
    return cfg.kb_path() / "global.sqlite"


def _add_overlay(
    content: str,
    *,
    target: str = PROMPT_NAME,
    status: str = "active",
    source: str = "test:1",
    invalidate: bool = True,
) -> int:
    """Write a `kind="prompt"` change directly via `ChangeStore` (this stands in for the real
    `kb adopt` flow). `invalidate=True` (the default) mirrors what `kb/adopt.py` must do after a
    real mutation — invalidate `target`'s cached overlay list so THIS process's next `load_prompt(target)`
    sees the change. `invalidate=False` simulates a mutation nobody told the cache about (another
    process, or a bug), for the mid-scan-stability test below."""
    store = ChangeStore.open(_kb_file())
    try:
        now = datetime.now(UTC)
        change_id = store.add(
            Change(
                kind="prompt",
                source=source,
                title="test overlay",
                content=content,
                target=target,
                status=status,  # type: ignore[arg-type]
                created_at=now,
                updated_at=now,
            )
        )
    finally:
        store.close()
    if invalidate:
        prompt_loader.invalidate_prompt_overlays(target)
    return change_id


def _set_status(change_id: int, status: str, *, target: str = PROMPT_NAME, invalidate: bool = True) -> None:
    store = ChangeStore.open(_kb_file())
    try:
        store.set_status(change_id, status, "test")
    finally:
        store.close()
    if invalidate:
        prompt_loader.invalidate_prompt_overlays(target)


# --------------------------------------------------------------------------------------------- no overlays


def test_no_kb_file_returns_byte_identical_base() -> None:
    assert not _kb_file().exists()
    assert load_prompt(PROMPT_NAME) == _base_text()


def test_no_overlays_never_creates_kb_file() -> None:
    kb_file = _kb_file()
    assert not kb_file.exists()
    load_prompt(PROMPT_NAME)
    load_prompt(PROMPT_NAME)
    assert not kb_file.exists()


# --------------------------------------------------------------------------------------------- ordering


def test_two_active_overlays_appear_in_adoption_order() -> None:
    _add_overlay("first approved addition", source="test:1")
    _add_overlay("second approved addition", source="test:2")

    text = load_prompt(PROMPT_NAME)

    assert text.startswith(_base_text())
    assert "# Approved additions (from your Research Center)" in text
    assert text.index("first approved addition") < text.index("second approved addition")


def test_undone_overlay_is_absent() -> None:
    _add_overlay("kept addition", source="test:1")
    removed_id = _add_overlay("removed addition", source="test:2")
    _set_status(removed_id, "undone")

    text = load_prompt(PROMPT_NAME)

    assert "kept addition" in text
    assert "removed addition" not in text


def test_overlay_only_applies_to_its_own_prompt_name() -> None:
    _add_overlay("belongs to auditor", target="auditor.md", source="test:1")

    assert load_prompt(PROMPT_NAME) == _base_text()
    assert "belongs to auditor" in load_prompt("auditor.md")


# --------------------------------------------------------------------------------------------- rendering


def test_overlay_with_newline_stays_on_one_line() -> None:
    _add_overlay("line one\nline two")

    text = load_prompt(PROMPT_NAME)

    assert "line one\\nline two" in text
    assert "line one\nline two" not in text
    # The overlay is exactly one bullet line — no embedded real newline split it into two.
    bullet_lines = [ln for ln in text.splitlines() if "line one" in ln]
    assert bullet_lines == ["- line one\\nline two"]


# --------------------------------------------------------------------------------------------- degrade


def test_corrupt_kb_file_degrades_to_base_and_warns(caplog) -> None:
    kb_file = _kb_file()
    kb_file.parent.mkdir(parents=True, exist_ok=True)
    kb_file.write_bytes(b"this is not a sqlite database")

    with caplog.at_level(logging.WARNING):
        text = load_prompt(PROMPT_NAME)

    assert text == _base_text()
    assert any("overlay" in r.getMessage().lower() for r in caplog.records)


# --------------------------------------------------------------------------------------------- cache + invalidation


def test_adoption_is_visible_after_invalidation_in_same_process() -> None:
    assert load_prompt(PROMPT_NAME) == _base_text()  # warm the cache with "no overlays" first
    _add_overlay("fresh approval, same process")  # invalidates by default
    assert "fresh approval, same process" in load_prompt(PROMPT_NAME)


def test_undo_is_visible_after_invalidation_in_same_process() -> None:
    change_id = _add_overlay("temporary approval")
    assert "temporary approval" in load_prompt(PROMPT_NAME)

    _set_status(change_id, "undone")  # invalidates by default

    assert "temporary approval" not in load_prompt(PROMPT_NAME)


def test_store_change_without_invalidation_is_not_visible_until_invalidated() -> None:
    """Mid-scan stability guarantee: a mutation nobody told the cache about (another process, or a
    caller that forgot to invalidate) must not change what a running scan's `load_prompt` returns."""
    assert load_prompt(PROMPT_NAME) == _base_text()  # cache now holds "no overlays" for PROMPT_NAME

    _add_overlay("added without telling the cache", invalidate=False)

    assert load_prompt(PROMPT_NAME) == _base_text()  # still stale -- exactly the point

    prompt_loader.invalidate_prompt_overlays(PROMPT_NAME)

    assert "added without telling the cache" in load_prompt(PROMPT_NAME)


def test_load_prompt_opens_the_store_at_most_once_across_many_calls(monkeypatch) -> None:
    """`load_prompt` runs once per scan slice -- hundreds of times per scan. Confirms the sqlite read
    only happens on the first (cache-miss) call by counting `ChangeStore.open` invocations."""
    # Create the KB file up front so a cache-miss actually reaches ChangeStore.open -- an ABSENT KB
    # file short-circuits to "no overlays" before ever opening a store, which would make this test
    # pass for the wrong reason.
    setup_store = ChangeStore.open(_kb_file())
    setup_store.close()

    calls = 0
    original_open = ChangeStore.open.__func__

    def _counting_open(cls, path, **kwargs):
        nonlocal calls
        calls += 1
        return original_open(cls, path, **kwargs)

    monkeypatch.setattr(ChangeStore, "open", classmethod(_counting_open))

    results = [load_prompt(PROMPT_NAME) for _ in range(5)]

    assert calls == 1
    assert all(r == results[0] for r in results)


# --------------------------------------------------------------------------------------------- failed reads


def test_transient_read_failure_is_not_cached_and_retries_on_next_call(monkeypatch, caplog) -> None:
    """A single failed read (lock contention, transient sqlite error) must not permanently hide this
    prompt's overlays for the rest of the process -- `eval/model_compare.py` runs several models in one
    process, and a later model's read must not be poisoned by an earlier transient failure. Only a
    CONFIRMED outcome (no KB file, or a clean read) may be cached."""
    _add_overlay("visible once the retry succeeds")  # written via the real (not yet patched) open

    calls = 0
    original_open = ChangeStore.open.__func__

    def _flaky_open(cls, path, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("database is locked")
        return original_open(cls, path, **kwargs)

    monkeypatch.setattr(ChangeStore, "open", classmethod(_flaky_open))

    with caplog.at_level(logging.WARNING):
        first = load_prompt(PROMPT_NAME)  # read fails -> degrades to base for THIS call, not cached
    assert first == _base_text()
    assert any("overlay" in r.getMessage().lower() for r in caplog.records)

    second = load_prompt(PROMPT_NAME)  # retries from scratch -> succeeds -> now cached
    assert "visible once the retry succeeds" in second

    assert calls == 2  # exactly one failed attempt, one successful retry -- no extra opens either


def test_missing_kb_file_result_is_still_cached(monkeypatch) -> None:
    """A confirmed "no KB file" outcome IS cached (unlike a failed read) -- `.exists()` short-circuits
    before `ChangeStore.open` is ever reached, so the store must never be opened at all here, on the
    first call or any later one."""
    assert not _kb_file().exists()

    calls = 0
    original_open = ChangeStore.open.__func__

    def _counting_open(cls, path, **kwargs):
        nonlocal calls
        calls += 1
        return original_open(cls, path, **kwargs)

    monkeypatch.setattr(ChangeStore, "open", classmethod(_counting_open))

    for _ in range(3):
        assert load_prompt(PROMPT_NAME) == _base_text()

    assert calls == 0
