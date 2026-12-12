"""Change adoption: `adopt_approved` is the whole "adopt what I approved" flow, and
`undo_change` reverses one active change's effect and marks its `kb_changes` row `undone` (called by
both `adopt_approved`'s undo path via `sastrike kb undo` and directly by that command).

`adopt_approved` walks every `research_suggestions` row with status `approved` that has no existing
`kb_changes` row yet, or only a row stuck on the transient `ADOPTING_MARKER` (see "Resuming" below),
and, per kind:
  - `rule`: runs `sastrike.kb.rulegate.test_rule` over the answer-key targets -- free, local Opengrep
    only, never a paid call. A rule file is written ONLY after that test passes (rules
    never auto-activate untested); an `id` declared by ANY rule in the file, if already used by another
    rule in the SAME file, by another active kb rule, or by Sastrike's own `rules/sastrike/` tree, fails
    the adoption with a clear reason rather than silently shadowing it.
  - `example`: becomes an active `GlobalKB` lesson (`source_project="research"`) so
    `kb/hints.py` picks it up for matching future slices. Re-running after a partial failure re-links to
    an already-shared lesson (`GlobalKB.is_shared`) instead of sharing a duplicate.
  - `prompt`: becomes an active overlay Change targeting `sast.md` (every
    prompt-change suggestion targets `sast.md`, never any other prompt file) -- `load_prompt` composes
    it in on the next call in THIS process because `invalidate_prompt_overlays` is called right after.

Crash safety: a `rule`/`example` change's `kb_changes` row is always inserted BEFORE the
on-disk file / GlobalKB lesson it will point to exists, as a non-active (`failed_test`, reason
`ADOPTING_MARKER`) placeholder, and its `target` is set (`ChangeStore.set_target`) to point at that
soon-to-exist effect BEFORE the effect is created -- only flipped to `status="active"` once the effect
genuinely exists. This way a crash or write error at ANY point after the initial insert leaves either
nothing observable (row still `failed_test`, no file/lesson) or a row that already names the right
target, never an active/on-disk effect with no row pointing at it (writing the rule file, or sharing the
lesson, BEFORE the row existed/pointed at it would let a crash in between leave an un-undoable
orphan and a `by_source` block that could never retry it). A rule file write that
raises `OSError` removes any partial file and leaves the row `failed_test` with the error as its reason
-- no file is ever left behind for a row that says it failed.

Resuming: the placeholder itself, if a process crashes mid-adoption,
must not become a permanent dead end. `adopt_approved` RESUMES any row whose `status="failed_test"`
AND `reason == ADOPTING_MARKER` (`_is_resumable`) instead of treating it like a genuine, permanent
failure -- it reuses that SAME row (never inserts a new one): a rule re-verifies (or re-runs the gate if
the file is missing/mismatched) then writes/activates as normal; an example re-links to an
already-shared lesson (`GlobalKB.is_shared`) or shares one, then activates. A row that failed for any
OTHER reason (a decoy hit, an id conflict, "opengrep not installed", a write error, ...) is never
resumed -- only the exact transient marker is. `undo_change` on a stuck (still-`ADOPTING_MARKER`) row
raises a distinct `UndoError` telling the user to re-run `sastrike kb adopt` to finish it, rather than the
generic (and here misleading) "never active (failed its test)" message.

Resume id checks: `_resume_rule`'s fast path (the row's target already names a file on disk whose
content matches the suggestion -- the crash happened right before the final `active` flip) must not
activate without re-checking id conflicts. While that row sat stuck, ANOTHER suggestion could have
legitimately taken its rule id (the stuck row's own content was never counted as "in use" -- it was
still `failed_test`), so resuming it unchecked could silently activate a second rule sharing an id
already active elsewhere. The fast path therefore re-runs `_duplicate_rule_id`/`_rule_id_conflict` before
activating, exactly like the slow (re-gate) path and the fresh-adopt path; a conflict here removes the
file and ends the row `failed_test` with the conflict reason -- a genuine, permanent failure, never
retried.

Nothing here ever runs a paid model call or touches the network; the optional post-adoption check
(`sastrike scan ... --auto-approve-true-positives` then `sastrike kb verify`) is a separate command the
user runs themselves."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from sastrike.agents.prompt_loader import invalidate_prompt_overlays
from sastrike.config import REPO_ROOT
from sastrike.contracts.index import Language
from sastrike.engine.opengrep.rules import stack_dirs_for_languages
from sastrike.kb.changes import Change, ChangeStore
from sastrike.kb.labels import canonical_stack
from sastrike.kb.rulegate import test_rule
from sastrike.kb.sqlite_private import make_private_dirs

ADOPTING_MARKER = "adopting…"
"""Transient placeholder `reason` for a `kb_changes` row `adopt_approved` has inserted/reused but not
yet finished activating (or definitively failed). ONLY a `status="failed_test"` row whose `reason` is
EXACTLY this string is treated as resumable (`_is_resumable`) -- a genuine failure (decoy hit, id
conflict, write error, ...) always gets its own specific reason and is never retried."""


class UndoError(Exception):
    """Raised by `undo_change` when `change_id` names a real, existing change that cannot be undone
    right now -- it is already `undone`, or it is `failed_test` (a rule that never activated, so there
    is nothing active to reverse). The registry and filesystem are left untouched in both cases; only
    an unknown id returns `False` instead of raising."""


def _safe_rule_path(cfg: Any, target: str) -> Path | None:
    """Resolve `target` (a rule file path) and return it only if it lands inside
    `cfg.kb_path() / "rules"`. A relative `target` is resolved against `cfg.kb_path()` (adoption writes
    absolute paths; this is a backstop for a relative one), never the process's cwd. Undo must never
    delete a file outside that directory, however `target` is spelled (relative, absolute, containing
    `..`, a symlink, ...); a target that resolves outside returns None so the caller skips deletion
    entirely."""
    rules_root = (cfg.kb_path() / "rules").resolve()
    candidate = Path(target)
    if not candidate.is_absolute():
        candidate = cfg.kb_path() / candidate
    candidate = candidate.resolve()
    try:
        candidate.relative_to(rules_root)
    except ValueError:
        return None
    return candidate


def _parse_lesson_id(target: str) -> int | None:
    """Parse the `<id>` out of an example change's `target` ("lesson:<id>"). Returns None for anything
    malformed (wrong prefix, empty or non-integer id) rather than raising, so a corrupted/foreign
    target can never crash `undo_change`."""
    prefix, sep, rest = target.partition(":")
    if not sep or prefix != "lesson":
        return None
    rest = rest.strip()
    if not rest or not (rest.lstrip("-").isdigit()):
        return None
    return int(rest)


def undo_change(cfg: Any, change_id: int, reason: str = "undone by you") -> bool:
    """Reverse an *active* change's effect and mark its registry row `undone`.

    - Unknown `change_id` -> `False` (no store or filesystem mutation).
    - `change_id` names a change that is already `undone`, or is `failed_test` (never activated) ->
      raises `UndoError` with a message describing why, changing nothing. A row still stuck on the
      transient `ADOPTING_MARKER` (a crashed-mid-adoption placeholder `adopt_approved` can resume) gets
      its own message pointing at `sastrike kb adopt` rather than the generic "failed its test" one.
    - Otherwise (an `active` change) -> per kind:
      - rule: unlink the file at `change.target` if it resolves inside `cfg.kb_path()/"rules"` (never
        outside); a file that is already missing is not an error.
      - example: mark the `GlobalKB` lesson named by `target` ("lesson:<id>") `undone`. A malformed
        target (id missing/non-numeric) never crashes -- the change is still marked `undone`, with the
        reason noting the lesson couldn't be located.
      - prompt: nothing to delete beyond the status change -- `ChangeStore.active_overlays` reads live
        from the registry, so an `undone` row simply stops being included; `agents.prompt_loader`
        caches that read per process, so this also invalidates its cache for `change.target`.
    """
    global_path = cfg.kb_path() / "global.sqlite"
    store = ChangeStore.open(global_path)
    try:
        change = store.get(change_id)
        if change is None:
            return False
        if change.status == "undone":
            raise UndoError(f"change {change_id} is already undone")
        if change.status == "failed_test":
            if change.reason == ADOPTING_MARKER:
                raise UndoError(
                    f"adoption of change {change_id} was interrupted — run `sastrike kb adopt` to finish it"
                )
            raise UndoError(f"change {change_id} was never active (failed its test) -- nothing to undo")

        if change.kind == "rule":
            path = _safe_rule_path(cfg, change.target)
            if path is not None and path.exists():
                path.unlink()
        elif change.kind == "example":
            from sastrike.kb.store import GlobalKB

            lesson_id = _parse_lesson_id(change.target)
            if lesson_id is None:
                reason = f"{reason} (lesson id could not be parsed from target '{change.target}')"
            else:
                gkb = GlobalKB.open(global_path)
                try:
                    gkb.set_status(lesson_id, "undone")
                finally:
                    gkb.close()
        # kind == "prompt": nothing to unlink/mark undone here -- handled after the status flip below.

        result = store.set_status(change_id, "undone", reason)
        if change.kind == "prompt":
            # agents.prompt_loader caches active overlays per process (see its module docstring) --
            # invalidate that prompt's entry so THIS process's next load_prompt call sees the undo.
            invalidate_prompt_overlays(change.target)
        return result
    finally:
        store.close()


# ------------------------------------------------------------------------------------ adopt_approved


_ACTIVE_REASON = "active — optional paid check: see `sastrike kb verify`"

# Opengrep language names/aliases (mirrors rulegate.py's own table) -> the contracts.index.Language
# member `stack_dirs_for_languages` expects.
_LANG_TO_ENUM: dict[str, Language] = {
    "php": Language.PHP, "blade": Language.BLADE,
    "python": Language.PYTHON, "py": Language.PYTHON, "python3": Language.PYTHON,
    "javascript": Language.JAVASCRIPT, "js": Language.JAVASCRIPT,
    "typescript": Language.TYPESCRIPT, "ts": Language.TYPESCRIPT,
}


def _write_private_file(path: Path, text: str) -> None:
    """Atomically write `text` to `path`, creating any missing parent directories 0700 and the file
    itself 0600 -- same private-by-construction contract as `kb/sqlite_private.py`'s stores (this is not
    sqlite, so it cannot reuse `connect_private`, but the directory helper is shared).

    The content goes to `<name>.tmp` in the SAME directory first (0600; `*.yaml.tmp` never matches the
    `*.yaml` glob `build_config_list` / Opengrep load), then `os.replace` moves it into place -- so a
    concurrent scan sees either no rule file or the complete one, never a half-written YAML. Any error
    removes the temp file."""
    make_private_dirs(path.parent)
    tmp = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)  # belt-and-suspenders: mkdir/open's mode is filtered by the process umask
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _parse_rules_yaml(rule_yaml: str) -> list[dict[str, Any]] | None:
    """The `rules:` list from a candidate rule's YAML, or None if it doesn't parse into that shape.
    `test_rule` already validated this before adoption ever reaches here; this is a defensive re-parse,
    not a second gate."""
    try:
        doc = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return None
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, list) or not rules or not all(isinstance(r, dict) for r in rules):
        return None
    return rules


def _rule_ids_in(rule_yaml: str) -> list[str]:
    """Every rule's `id` in the file, in declaration order (not deduplicated -- callers that need
    uniqueness check for that explicitly, e.g. `_duplicate_rule_id`)."""
    return [r["id"] for r in (_parse_rules_yaml(rule_yaml) or []) if isinstance(r.get("id"), str)]


def _duplicate_rule_id(rule_ids: list[str]) -> str | None:
    """The first id that appears more than once in `rule_ids` (declaration order), or None if every id
    in the file is unique. A multi-rule file that reuses an id internally is refused outright -- it
    would be ambiguous which rule's content a later conflict/undo reference actually means."""
    seen: set[str] = set()
    for rid in rule_ids:
        if rid in seen:
            return rid
        seen.add(rid)
    return None


def _first_language_stack_dir(rule_yaml: str) -> str | None:
    """The `kb/rules/<stack dir>/` this file belongs in, derived from the FIRST rule's FIRST declared
    language via the same `stack_dirs_for_languages` mapping Opengrep's own config-list builder uses --
    so a rule this gate just tested for PHP always lands under the PHP stack dir Opengrep actually loads
    for PHP targets. (Only one destination directory is chosen per file, even for a multi-rule file --
    Opengrep loads every rule in a directory's files together regardless of which specific rule declared
    which language.)"""
    rules = _parse_rules_yaml(rule_yaml)
    if not rules:
        return None
    languages = rules[0].get("languages")
    if not (isinstance(languages, list) and languages and isinstance(languages[0], str)):
        return None
    lang = _LANG_TO_ENUM.get(languages[0].lower())
    if lang is None:
        return None
    return next(iter(stack_dirs_for_languages({lang})), None)


def _rule_id_conflict(change_store: ChangeStore, rule_ids: list[str]) -> str | None:
    """A description of what already owns one of `rule_ids`, or None if all of them are free. Checked
    against Sastrike's own shipped rules (`rules/sastrike/**/*.yaml`) and every currently-active kb rule
    change -- a `failed_test`/`undone` change's id is not "in use" (never
    silently shadow an id, fail with a clear reason instead). Every id the candidate file declares is
    checked, not just its first rule's -- a multi-rule file can smuggle a colliding id in as its second
    (or later) rule."""
    wanted = set(rule_ids)
    sastrike_root = REPO_ROOT / "rules" / "sastrike"
    if sastrike_root.is_dir():
        for path in sorted(sastrike_root.rglob("*.yaml")):
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                continue
            hit = wanted & set(_rule_ids_in(text))
            if hit:
                return f"'{next(iter(hit))}' is already used by Sastrike's own rules ({path.relative_to(REPO_ROOT)})"
    for c in change_store.list(status="active"):
        if c.kind != "rule":
            continue
        hit = wanted & set(_rule_ids_in(c.content))
        if hit:
            return f"'{next(iter(hit))}' is already used by an already-active kb rule (change {c.id}: {c.title})"
    return None


def _is_resumable(change: Change) -> bool:
    """True only for a `failed_test` row still carrying the exact transient `ADOPTING_MARKER` reason --
    i.e. a placeholder `adopt_approved` inserted/reused but never finished, most likely because the
    process crashed partway through. Any other reason means the row genuinely, permanently failed and
    must never be retried."""
    return change.status == "failed_test" and change.reason == ADOPTING_MARKER


def _test_and_prepare_rule(
    change_store: ChangeStore, suggestion: Any, *, binary: Path | None, runner: Any
) -> tuple[bool, str, list[str] | None, str | None]:
    """Runs the free gate plus every non-filesystem check a rule must pass before it can be written:
    `(passed, reason, rule_ids, stack_dir)`. On failure `reason` is what to store as the row's failure
    reason and `rule_ids`/`stack_dir` are None; on success `reason` is the reason to give the row once
    it goes `active` (a summary of what the gate found) and `rule_ids`/`stack_dir` are what the caller
    needs to actually write the file. Shared by the fresh-adopt and resume paths so both apply exactly
    the same checks in exactly the same order."""
    result = test_rule(suggestion.content, binary=binary, runner=runner, category=suggestion.category)
    if not result.passed:
        return False, result.reason, None, None

    rule_ids = _rule_ids_in(suggestion.content)
    stack_dir = _first_language_stack_dir(suggestion.content)
    if not rule_ids or stack_dir is None:
        return False, "rule passed its test but its id(s)/language could not be determined -- not activated", None, None

    dup = _duplicate_rule_id(rule_ids)
    if dup is not None:
        return False, f"rule declares id '{dup}' more than once in the same file -- refusing to activate it", None, None

    conflict = _rule_id_conflict(change_store, rule_ids)
    if conflict is not None:
        return False, f"rule id conflict: {conflict} -- refusing to shadow it", None, None

    # The gate's own full reason (targets tested AND skipped, known vulns found, unmatched count) --
    # never a rebuilt summary that could hide partial testing.
    return True, result.reason, rule_ids, stack_dir


def _finish_rule_write(change_store: ChangeStore, cid: int, rule_path: Path, content: str, active_reason: str) -> Change:
    """Point `cid`'s row at `rule_path` (before the file exists), write it 0600 (dirs 0700), and flip to
    `active` only once that succeeds; an `OSError` removes any partial file and leaves the row
    `failed_test` with the error as its reason. Shared by the fresh-adopt and resume paths."""
    change_store.set_target(cid, str(rule_path))
    try:
        _write_private_file(rule_path, content)
    except OSError as exc:
        if rule_path.exists():
            try:
                rule_path.unlink()
            except OSError:
                pass
        change_store.set_target(cid, "")
        change_store.set_status(cid, "failed_test", f"could not write rule file: {exc}")
        return change_store.get(cid)  # type: ignore[return-value]

    change_store.activate(cid, active_reason)
    return change_store.get(cid)  # type: ignore[return-value]


def _adopt_rule(cfg: Any, change_store: ChangeStore, suggestion: Any, *, binary: Path | None, runner: Any) -> Change:
    now = datetime.now(UTC)
    passed, reason, rule_ids, stack_dir = _test_and_prepare_rule(change_store, suggestion, binary=binary, runner=runner)
    if not passed:
        cid = change_store.add(Change(
            kind="rule", source=suggestion.id, title=suggestion.title, content=suggestion.content,
            target="", stack=canonical_stack(suggestion.stack), status="failed_test", reason=reason,
            created_at=now, updated_at=now,
        ))
        return change_store.get(cid)  # type: ignore[return-value]

    # Insert a non-active placeholder first (so the file name can embed the row's own id, per the
    # `kb/rules/<stack dir>/<change id>.yaml` naming), THEN write it via `_finish_rule_write` --
    # only flipped to `active` once the write actually succeeds. Every state a crash could leave behind
    # is safe: no row -> nothing happened; row + target, no file, still `failed_test` with
    # `ADOPTING_MARKER` -> nothing loads it, undo refuses cleanly, and `adopt_approved` resumes it next
    # time; file written, still `failed_test` (crash right before the final flip) -> resumed too (see
    # `_resume_rule`), never an ACTIVE row with no file or a file with no row pointing at it.
    assert rule_ids is not None and stack_dir is not None  # guaranteed by `passed` above
    cid = change_store.add(Change(
        kind="rule", source=suggestion.id, title=suggestion.title, content=suggestion.content,
        target="", stack=canonical_stack(suggestion.stack), status="failed_test", reason=ADOPTING_MARKER,
        created_at=now, updated_at=now,
    ))
    rule_path = (cfg.kb_path() / "rules" / stack_dir / f"{cid}.yaml").resolve()
    return _finish_rule_write(change_store, cid, rule_path, suggestion.content, reason)


def _resume_rule(
    cfg: Any, change_store: ChangeStore, suggestion: Any, existing: Change, *, binary: Path | None, runner: Any
) -> Change:
    """Finishes an interrupted rule adoption, reusing `existing`'s row -- never inserts a new one. If its
    `target` already names a file that exists on disk with content matching the suggestion, that file
    was already fully written (the crash happened right before the final `active` flip): the gate itself
    need not be re-run, but the id checks ARE re-run -- `existing`'s row is still
    `failed_test` at this point, so `_rule_id_conflict`'s scan of active kb rules naturally excludes it,
    the same guarantee the fresh-adopt and full-resume paths rely on. Another suggestion could have taken
    this exact id while this row sat stuck, and activating on the stale fast path without re-checking
    would silently shadow it. A conflict here is a genuine, permanent failure (the file is removed) --
    not something to retry. Otherwise (no file, or one with stale/foreign content) the file is removed if
    present and the whole gate + write sequence runs again from scratch, exactly like a fresh adoption."""
    cid = existing.id
    rule_path = _safe_rule_path(cfg, existing.target) if existing.target else None

    if rule_path is not None and rule_path.is_file():
        try:
            matches = rule_path.read_text(encoding="utf-8") == suggestion.content
        except OSError:
            matches = False
        if matches:
            rule_ids = _rule_ids_in(suggestion.content)
            dup = _duplicate_rule_id(rule_ids)
            conflict = None if dup is not None else _rule_id_conflict(change_store, rule_ids)
            if dup is not None or conflict is not None:
                reason = (
                    f"rule declares id '{dup}' more than once in the same file -- refusing to activate it"
                    if dup is not None
                    else f"rule id conflict: {conflict} -- refusing to shadow it"
                )
                try:
                    rule_path.unlink()
                except OSError:
                    pass
                change_store.set_target(cid, "")
                change_store.set_status(cid, "failed_test", reason)
                return change_store.get(cid)  # type: ignore[return-value]
            change_store.activate(cid, "resumed: rule file already present with matching content")
            return change_store.get(cid)  # type: ignore[return-value]
        try:
            rule_path.unlink()
        except OSError:
            pass
        change_store.set_target(cid, "")

    passed, reason, rule_ids, stack_dir = _test_and_prepare_rule(change_store, suggestion, binary=binary, runner=runner)
    if not passed:
        change_store.set_status(cid, "failed_test", reason)
        return change_store.get(cid)  # type: ignore[return-value]

    assert rule_ids is not None and stack_dir is not None  # guaranteed by `passed` above
    new_path = (cfg.kb_path() / "rules" / stack_dir / f"{cid}.yaml").resolve()
    return _finish_rule_write(change_store, cid, new_path, suggestion.content, reason)


EXAMPLE_CONTENT_MAX_CHARS = 2000  # stored cap; kb/hints.py applies the per-prompt token budget on top


def _one_line_lesson(suggestion: Any) -> str:
    """`suggestion.title` + `suggestion.reason` collapsed onto one line (whitespace-normalised) for a
    GlobalKB lesson's `note` -- `kb/hints.py` renders it through `render_single_line` again when it
    actually reaches a prompt, this just keeps the stored value itself tidy."""
    parts = [suggestion.title.strip(), suggestion.reason.strip()]
    return " ".join(" — ".join(p for p in parts if p).split())


def _find_shared_lesson_id(gkb: Any, fingerprint: str) -> int | None:
    """The id of the active lesson sharing `fingerprint`, or None if none does. `GlobalKB` has no
    lookup-by-fingerprint of its own (only the boolean `is_shared`); `active()` is small enough (a
    user's own shared lessons) that scanning it here is fine."""
    return next((l.id for l in gkb.active() if l.fingerprint == fingerprint), None)


def _share_or_relink_lesson(gkb: Any, fingerprint: str, suggestion: Any) -> tuple[int | None, str | None]:
    """`(lesson_id, None)` on success -- either a freshly-shared lesson, or (if one already exists under
    `fingerprint`, e.g. a previous attempt shared it but crashed before recording that) the EXISTING
    lesson's id, never a duplicate. `(None, failure_reason)` only in the (should-never-happen) case where
    `is_shared` says yes but no matching lesson can actually be found -- a genuine store inconsistency,
    not something to retry blindly."""
    from sastrike.kb.store import Lesson

    if gkb.is_shared("research", fingerprint):
        lesson_id = _find_shared_lesson_id(gkb, fingerprint)
        if lesson_id is None:
            return None, "lesson reported shared but could not be located"
        return lesson_id, None
    lesson_id = gkb.share(Lesson(
        source_project="research",
        fingerprint=fingerprint,
        category=suggestion.category or "general",
        stack=canonical_stack(suggestion.stack),
        rule_id="research-example",
        note=_one_line_lesson(suggestion),
        content=(suggestion.content or "")[:EXAMPLE_CONTENT_MAX_CHARS],
        decision="real",
        shared_at=datetime.now(UTC),
    ))
    return lesson_id, None


def _finish_example(change_store: ChangeStore, global_path: Path, cid: int, suggestion: Any) -> Change:
    """Shares (or re-links to) the lesson for `cid`'s row and activates it -- shared by the fresh-adopt
    and resume paths, both of which have already inserted/own the row before calling this."""
    from sastrike.kb.store import GlobalKB

    fingerprint = f"research:{suggestion.id}"
    gkb = GlobalKB.open(global_path)
    try:
        lesson_id, failure_reason = _share_or_relink_lesson(gkb, fingerprint, suggestion)
    finally:
        gkb.close()
    if failure_reason is not None:
        change_store.set_status(cid, "failed_test", failure_reason)
        return change_store.get(cid)  # type: ignore[return-value]

    change_store.set_target(cid, f"lesson:{lesson_id}")
    change_store.activate(cid, _ACTIVE_REASON)
    return change_store.get(cid)  # type: ignore[return-value]


def _adopt_example(change_store: ChangeStore, global_path: Path, suggestion: Any) -> Change:
    now = datetime.now(UTC)

    # Insert the row FIRST, non-active, so the lesson this is about to share (or re-link to) always has
    # a change row pointing at it -- the old ordering shared the lesson before any row existed, so a
    # crash in between left an orphan lesson `undo_change` could never reach, and a retry would share a
    # second, duplicate lesson for the same suggestion. If the process crashes before `_finish_example`
    # completes, `adopt_approved` resumes this SAME row next time (`_resume_example`) rather than
    # inserting another one.
    cid = change_store.add(Change(
        kind="example", source=suggestion.id, title=suggestion.title, content=suggestion.content,
        target="", stack=canonical_stack(suggestion.stack), status="failed_test", reason=ADOPTING_MARKER,
        created_at=now, updated_at=now,
    ))
    return _finish_example(change_store, global_path, cid, suggestion)


def _resume_example(change_store: ChangeStore, global_path: Path, suggestion: Any, existing: Change) -> Change:
    """Finishes an interrupted example adoption, reusing `existing`'s row -- never inserts a new one."""
    return _finish_example(change_store, global_path, existing.id, suggestion)


def _adopt_prompt(change_store: ChangeStore, suggestion: Any) -> Change:
    now = datetime.now(UTC)
    target = "sast.md"  # every prompt-change suggestion targets sast.md
    cid = change_store.add(Change(
        kind="prompt", source=suggestion.id, title=suggestion.title, content=suggestion.content,
        target=target, stack=canonical_stack(suggestion.stack), status="active", reason=_ACTIVE_REASON,
        created_at=now, updated_at=now,
    ))
    invalidate_prompt_overlays(target)
    return change_store.get(cid)  # type: ignore[return-value]


ALREADY_ADOPTING_ELSEWHERE = "already being adopted elsewhere (another `sastrike kb adopt` got there first) -- skipped"


def adopt_approved(
    cfg: Any, *, binary: Path | None, runner: Any | None = None, notices: list[str] | None = None,
) -> list[Change]:
    """Adopt every `approved` research suggestion that has not already been adopted (or genuinely,
    permanently attempted): a rule is tested for free before it is ever written; an example becomes an
    active GlobalKB lesson; a prompt change becomes an active overlay on `sast.md`. Processed in the
    store's own order (oldest approved first).

    A suggestion already represented by an `active`, `undone`, or genuinely `failed_test` `kb_changes`
    row (`ChangeStore.by_source`) is skipped outright, so running this twice in a row is a no-op the
    second time. A row still stuck on the transient `ADOPTING_MARKER` (`_is_resumable`) -- a process that
    crashed partway through a previous `rule`/`example` adoption -- is instead RESUMED, reusing that same
    row rather than starting over with a new one (`_resume_rule`/`_resume_example`); a prompt change is
    never left in that state (it goes straight to `active` in one insert), so there is nothing to resume
    for it. Returns the `Change` for each suggestion actually adopted or resumed this call (empty if
    there was nothing to do).

    Concurrency: `kb_changes.source` is UNIQUE, so if another process inserts a row
    for the same suggestion between this process's `by_source` check and its own insert, the insert
    raises `sqlite3.IntegrityError` BEFORE anything is written to disk; that suggestion is skipped and a
    one-line message is appended to `notices` (if given) -- never a crash, never a second row."""
    from sastrike.research.store import ResearchStore

    global_path = cfg.kb_path() / "global.sqlite"
    research_store = ResearchStore.open(global_path)
    change_store = ChangeStore.open(global_path)
    try:
        results: list[Change] = []
        for suggestion in research_store.suggestions("approved"):
            existing = change_store.by_source(suggestion.id)
            if existing is not None:
                if suggestion.kind == "rule" and _is_resumable(existing):
                    results.append(_resume_rule(cfg, change_store, suggestion, existing, binary=binary, runner=runner))
                elif suggestion.kind == "example" and _is_resumable(existing):
                    results.append(_resume_example(change_store, global_path, suggestion, existing))
                # else: already adopted, undone, or a genuine (non-resumable) failure -- never retried.
                continue
            try:
                if suggestion.kind == "rule":
                    change = _adopt_rule(cfg, change_store, suggestion, binary=binary, runner=runner)
                elif suggestion.kind == "example":
                    change = _adopt_example(change_store, global_path, suggestion)
                else:
                    change = _adopt_prompt(change_store, suggestion)
            except sqlite3.IntegrityError:
                if notices is not None:
                    notices.append(f"{suggestion.kind} {suggestion.title}: {ALREADY_ADOPTING_ELSEWHERE}")
                continue
            results.append(change)
        return results
    finally:
        change_store.close()
        research_store.close()
