"""Tiny loader for `agents/prompts/*.md` — code never edits those files, it only reads them,
verbatim, via importlib.resources so this works the same whether Sastrike runs from a source checkout
or an installed wheel.

Prompt OVERLAYS: `sastrike.kb.changes.ChangeStore` rows of `kind="prompt"` that
a user has adopted (`kb adopt`) from a Research Center suggestion — model-written text the user
approved, appended to the base prompt. `load_prompt` composes base + active overlays.

Overlays are read from sqlite ONCE per process and cached per prompt name, not
on every call -- `load_prompt` runs once per scan slice (hundreds of times in one scan), and re-parsing
config + reopening sqlite that often was both slow and let a concurrent writer's lock stall every
slice. Caching also buys the guarantee a scan actually wants: a BYTE-STABLE system prompt for the whole
run, not one that could change mid-scan if another process adopts/undoes something concurrently.
`invalidate_prompt_overlays()` is the only way this cache empties within a process -- `kb/adopt.py`
calls it right after every registry mutation (add or `set_status`, including undo) so `kb
adopt`/`kb undo` take effect on the very NEXT `load_prompt` call in THAT SAME process. A change made by
a different process is only ever picked up on that process's next run, never mid-scan -- intentional.

Only a CONFIRMED read (no KB file, or a clean sqlite read -- possibly finding no
active overlays) is cached; a failed read (locked/corrupt db) degrades that one call to the base prompt
but is never cached, so the next call retries instead of permanently hiding this prompt's overlays for
the rest of the process (several models can run in one process, e.g. `eval/model_compare.py`).

Also provides `compose_system_prompt`, a plain-function twin of `Agent.compose_system_prompt`
(agents/base.py) for call sites that need to build a system message before/without an Agent instance
(e.g. `agents/context.py`'s `render_slice_prompt`). Both apply the exact same rule: BOUNDARY_CLAUSE
always comes first.
"""

from __future__ import annotations

import logging
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING

from sastrike.agents.boundary import BOUNDARY_CLAUSE, render_single_line

if TYPE_CHECKING:
    from sastrike.kb.changes import Change

_PROMPTS_PACKAGE = "sastrike.agents.prompts"

_OVERLAY_HEADER = "\n\n# Approved additions (from your Research Center)\n"

# A locked/slow Research Center db must not stall a scan slice for sqlite3's own 5s default -- this
# read degrades to the base prompt (+ a logged warning) well before that.
_OVERLAY_READ_TIMEOUT_S = 2.0

logger = logging.getLogger(__name__)

# Per-process cache of active overlays, keyed by prompt name. See module docstring for why this exists
# and `invalidate_prompt_overlays` for the only supported way to clear it.
_overlay_cache: dict[str, list[Change]] = {}


@cache
def _base_prompt(name: str) -> str:
    """Read `agents/prompts/<name>` (e.g. 'sast.md') as text, verbatim. Safe to cache forever — unlike
    the composed result `load_prompt` returns, this half never depends on live KB state; these files
    never change within a process lifetime."""
    return resources.files(_PROMPTS_PACKAGE).joinpath(name).read_text(encoding="utf-8")


def invalidate_prompt_overlays(name: str | None = None) -> None:
    """Drop the cached active-overlay list for `name`, or for every prompt name if `name` is omitted.
    Call this right after any `kb_changes.ChangeStore` mutation that could change `load_prompt`'s
    output -- an `add` of a `kind="prompt"` change, or a `set_status` (including undo) -- so the next
    `load_prompt` call in THIS process sees it. `kb/adopt.py` does this after `undo_change`; any
    flow that stores a new prompt overlay must do the same."""
    if name is None:
        _overlay_cache.clear()
    else:
        _overlay_cache.pop(name, None)


def _read_active_overlays(name: str) -> list[Change] | None:
    """One sqlite read of the currently-active overlays for `name`. Returns `None` -- NOT `[]` -- when
    the read itself failed (locked/corrupt db, any sqlite/OS error); `[]` is reserved for a CONFIRMED
    "nothing to add" (no KB file at all, or a clean read that found no active overlays). The caller
    (`_cached_active_overlays`) must only cache the confirmed outcomes: a transient failure cached as
    `[]` would permanently hide this prompt's overlays for the rest of the process
    (`eval/model_compare.py` runs several models in one process, so a single passing lock contention
    must not poison every later read of this same prompt name).

    Two things this must never do: create the Research Center's sqlite file just because a prompt was
    read (most scans never adopt anything, so `ChangeStore`'s backing file legitimately does not exist
    yet -- `ChangeStore.open()` would create it as a side effect of opening it, hence the `.exists()`
    check first), and crash a scan because that database is locked or corrupt (a short busy-timeout
    bounds how long a concurrent writer's lock can stall this call, and any sqlite/OS error here --
    including a timeout -- degrades this one call to the base prompt, logged as a warning, not
    raised)."""
    from sastrike.config import load_config
    from sastrike.kb.changes import ChangeStore

    cfg, _, _ = load_config()
    kb_file = cfg.kb_path() / "global.sqlite"
    if not kb_file.exists():
        return []  # confirmed: nothing to add -- safe to cache
    try:
        store = ChangeStore.open(kb_file, timeout=_OVERLAY_READ_TIMEOUT_S)
        try:
            overlays = store.active_overlays(name)
        finally:
            store.close()
        return overlays  # confirmed (possibly empty) -- safe to cache
    except Exception:  # a broken Research Center DB must never crash a scan
        logger.warning(
            "could not read prompt overlays for %r from %s -- falling back to the base prompt",
            name,
            kb_file,
            exc_info=True,
        )
        return None  # NOT confirmed -- must not be cached, so the next call retries


def _cached_active_overlays(name: str) -> list[Change]:
    """`_read_active_overlays(name)`, memoized in `_overlay_cache` until `invalidate_prompt_overlays`
    drops it -- this is what makes the sqlite read happen at most once per prompt name per process, as
    long as it succeeds. A failed read (`None`) degrades THIS call to "no overlays" without writing
    anything to the cache, so the very next `load_prompt` call for `name` tries again from scratch."""
    if name in _overlay_cache:
        return _overlay_cache[name]
    result = _read_active_overlays(name)
    if result is None:
        return []
    _overlay_cache[name] = result
    return result


def load_prompt(name: str) -> str:
    """The base prompt text plus any ACTIVE overlays adopted for it, oldest first. No active overlays
    (including: no KB file exists at all) -> byte-identical to the base file.
    Each overlay's content is user-approved but MODEL-written, so it is rendered on one line via
    `render_single_line` before being appended — a stray newline in adopted text must not be able to
    forge a new heading or instruction line in the system prompt."""
    base = _base_prompt(name)
    overlays = _cached_active_overlays(name)
    if not overlays:
        return base
    bullets = "\n".join(f"- {render_single_line(c.content)}" for c in overlays)
    return f"{base}{_OVERLAY_HEADER}{bullets}"


def compose_system_prompt(role_text: str) -> str:
    """Always prepend the untrusted-input boundary clause before the agent's role-specific text."""
    return f"{BOUNDARY_CLAUSE}\n\n{role_text}"
