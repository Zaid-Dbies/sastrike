"""`kb verify` -- score a user-run `lab-laravel` scan against a stored baseline scan,
for free, and undo an `example`/`prompt` change if the new scan is worse.

Sastrike never runs the paid scan itself: paid verification of example/prompt changes is always left
to the user. `sastrike kb adopt`'s output tells the user the exact scan command to run themselves (a
full `sastrike scan` of the `lab-laravel` reference target with `--auto-approve-true-positives`, see
`cli.py`'s `_print_adoption_results`); once that finishes, THIS
module reads the two run directories it already produced (the new run, and a prior completed
`lab-laravel` run to compare against) and scores both -- no scan, no model call, no network.

Both `run_id` and `baseline_run_id` must already exist under `cfg.runs_path()`, as a bare run-directory
name (never a path with a separator, a `..` segment, or an absolute
path -- rejected before it is ever joined onto `cfg.runs_path()`), and must each be a `completed`,
FULL-mode scan of `lab-laravel` (their manifest's `target_name`/`status`/`mode`) -- an incremental run's
AI phase only sees files changed since ITS OWN baseline, so its findings are not comparable to a full
scan's, and a still-running/failed run has no final findings to score. `_require_run` is the single
place both explicit `--run`/`--baseline` ids AND the auto-picked default baseline go through, so every
check applies to both.

A baseline taken AFTER the change went active (or a `--run`/`--baseline` swap) would score two runs
that don't actually bracket the change and could report a meaningless "kept", so `verify_change`
also requires `baseline_run_id`'s `created_at` to be at or before the
moment `change_id` became active, and `run_id`'s to be at or after it -- otherwise a `ValueError`,
changing nothing.

`Change.created_at` is not used for that moment. It is immutable and therefore stable, but for a
`rule`/`example` it is the wrong MOMENT: `kb/adopt.py`
inserts the row non-active (`failed_test` + `ADOPTING_MARKER`) BEFORE the rule file/lesson exists, and
only flips it active later -- possibly much later, if that adoption is interrupted and only resumed on
a SUBSEQUENT `sastrike kb adopt` run. A full lab scan made in that gap (after the row was inserted, but
before the effect actually went live) would be wrongly accepted as an "after" run. `kb/changes.py` has a
dedicated `activated_at` column, stamped ONLY by `ChangeStore.activate()` -- the one method every
adopt/resume path calls when a row transitions to active -- and `_activated_at()` below uses it,
falling back to `created_at` only for a row that predates the `activated_at` migration or was never
activated via `activate()` at all (a `prompt` change, which goes active in its one and only insert, so
`created_at` already IS its activation moment; see `kb/changes.py`'s module docstring). `updated_at` is
never used for this: it is rewritten by every later `ChangeStore.set_status` call, INCLUDING this
module's own bookkeeping write when a verify comes back "kept" (see the bottom of `verify_change`) --
so past a change's first verify, `updated_at` would no longer mean "became active" at all.

The activation-time comparison itself needs care: a run's manifest
`created_at` and a `Change`'s `created_at`/`activated_at` can come from two different serializers (a
plain `"...Z"` string vs. Python's `datetime.isoformat()`, which prints `"+00:00"`) -- comparing them as
raw strings works for dates far enough apart to differ in their leading digits, but is not sound in
general. Every timestamp compared here is parsed into a timezone-aware `datetime` first
(`_parse_dt`, naive treated as UTC) before any ordering comparison.

Scoring reuses `sastrike.eval.harness.evaluate()` -- the exact same dedupe + all-engines-combined
computation `sastrike eval <target> --run <id>` prints as its "Sastrike" headline row -- rather than
re-implementing any of it, so `kb verify`'s before/after numbers always match what `sastrike eval` would
print for the same two runs.

A change is "worse" (undone via `kb.adopt.undo_change`, `kept=False`) if, versus the baseline: overall
recall dropped, held-out recall dropped, or decoy hits rose. Otherwise `kept=True` and the change's
`reason` is updated (still `active`) to record the numbers `kb verify` found -- `kb history` then shows
that a change was checked, and against what.

The baseline is FROZEN. The first successful verify scores its baseline run
once and writes the result to `kb/lab-laravel/baseline.json`; every later verify compares against that
file (not against whatever "latest run before activation" is on disk, and not against a re-score of a
run directory that may have changed since). The file is only ever replaced explicitly, with
`sastrike kb verify --reset-baseline` (`reset_baseline=True`); passing a DIFFERENT `--baseline` run
while a frozen one exists is an error, never a silent overwrite.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sastrike.eval.harness import RunRef, evaluate, load_target_spec
from sastrike.eval.score import Score
from sastrike.kb.adopt import undo_change
from sastrike.kb.changes import Change, ChangeStore

TARGET_NAME = "lab-laravel"

_VERIFIABLE_KINDS = ("example", "prompt")


@dataclass
class VerifyResult:
    kept: bool
    reason: str
    recall_before: str
    recall_after: str
    held_out_before: str | None
    held_out_after: str | None
    decoys_before: int
    decoys_after: int


def _fmt_pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _fmt_recall(sc: Score) -> str:
    total = len(sc.found_ids) + len(sc.missed_ids)
    return f"{len(sc.found_ids)}/{total} ({_fmt_pct(sc.recall)})" if total else "0/0 (0%)"


def _fmt_held_out(sc: Score) -> str | None:
    """Same shape as `report_eval.py`'s `_held_out_line`, or None when this answer key has no
    `held_out: true` entries at all (distinct from "measured, found none"). `held_out_total != 0`
    guarantees `Score.held_out_recall` is not None (see its own docstring) -- the assert makes that
    guarantee explicit instead of silencing the type checker with `# type: ignore`."""
    if sc.held_out_total == 0:
        return None
    recall = sc.held_out_recall
    assert recall is not None
    return f"{sc.held_out_found}/{sc.held_out_total} ({_fmt_pct(recall)})"


def _parse_dt(value: object) -> datetime | None:
    """Parses an ISO-8601 timestamp (a manifest's plain `"...Z"` string, or any other spelling
    `datetime.fromisoformat` accepts) into a timezone-aware `datetime`, treating a naive one as UTC --
    so a manifest's `created_at` and a `Change`'s (`datetime.isoformat()`, which prints `"+00:00"`) are
    always compared as the same INSTANT, never as raw strings that merely happen to sort the same way.
    `None` for anything missing or unparseable, so callers can treat "absent" and "malformed" alike."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _read_manifest(cfg: Any, run_id: str) -> dict[str, Any] | None:
    path = cfg.runs_path() / run_id / "manifest.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _validate_run_id(run_id: str, *, role: str) -> None:
    """Refuses anything but a bare run-directory name before it is ever joined onto `cfg.runs_path()`
    -- no path separator, no `..` segment, not already absolute. A malformed id is a `ValueError`, same
    as any other `kb verify` input problem; nothing is read from disk or changed."""
    if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id or Path(run_id).is_absolute():
        raise ValueError(
            f"{role} run id '{run_id}' is not a valid run id -- it must be a bare run directory name "
            "under runs/ (no path separators, no '..', not an absolute path)"
        )


def _require_run(cfg: Any, run_id: str, *, role: str) -> dict[str, Any]:
    """Validates `run_id` names a real, `completed`, FULL-mode `lab-laravel` scan under
    `cfg.runs_path()` and returns its manifest dict. `role` is "run" or "baseline", used only to make
    the error message tell the two apart. This is the ONE place both an explicit `--run`/`--baseline`
    id and the auto-picked default baseline (`default_baseline_run_id`) are checked, so neither can
    skip a check the other gets."""
    _validate_run_id(run_id, role=role)
    manifest = _read_manifest(cfg, run_id)
    if manifest is None:
        raise ValueError(
            f"{role} run '{run_id}' has no readable manifest.json under {cfg.runs_path()} -- "
            "`kb verify` only reads runs that already exist, it never starts a scan"
        )
    target_name = manifest.get("target_name")
    if target_name != TARGET_NAME:
        raise ValueError(
            f"{role} run '{run_id}' scanned target '{target_name}', not '{TARGET_NAME}' -- "
            f"`kb verify` only scores {TARGET_NAME} scans against its answer key"
        )
    if manifest.get("status") != "completed":
        raise ValueError(
            f"{role} run '{run_id}' has status '{manifest.get('status')}', not 'completed' -- "
            "`kb verify` only scores a finished scan"
        )
    if manifest.get("mode") != "full":
        raise ValueError(
            f"{role} run '{run_id}' is a '{manifest.get('mode')}' scan, not 'full' -- an incremental "
            "scan's AI phase only covers files changed since its own baseline, so it isn't comparable "
            "to a full scan"
        )
    return manifest


def baseline_path(cfg: Any) -> Path:
    """`kb/<project>/baseline.json` -- the frozen baseline score `kb verify` compares against."""
    return cfg.kb_path() / TARGET_NAME / "baseline.json"


def load_frozen_baseline(cfg: Any) -> dict[str, Any] | None:
    path = baseline_path(cfg)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(
            f"frozen baseline {path} is unreadable ({exc}) -- re-create it with --reset-baseline"
        ) from exc
    if not isinstance(data, dict) or not isinstance(data.get("run_id"), str) or not isinstance(data.get("score"), dict):
        raise ValueError(f"frozen baseline {path} is malformed -- re-create it with --reset-baseline")  # noqa: TRY004 - the CLI reports ValueError
    return data


def frozen_baseline_run_id(cfg: Any) -> str | None:
    frozen = load_frozen_baseline(cfg)
    return frozen["run_id"] if frozen else None


def _score_to_json(sc: Score) -> dict[str, Any]:
    d = asdict(sc)
    d["found_ids"] = sorted(sc.found_ids)
    d["missed_ids"] = sorted(sc.missed_ids)
    return d


def _score_from_json(d: dict[str, Any]) -> Score:
    d = dict(d)
    d["found_ids"] = set(d.get("found_ids") or [])
    d["missed_ids"] = set(d.get("missed_ids") or [])
    return Score(**d)


def _write_frozen_baseline(cfg: Any, run_id: str, created_at: str | None, score: Score) -> None:
    path = baseline_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "target": TARGET_NAME, "run_id": run_id, "run_created_at": created_at,
        "frozen_at": datetime.now(UTC).isoformat(), "score": _score_to_json(score),
    }
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def _score_run(run_dir: Path) -> Score:
    target = load_target_spec(TARGET_NAME)
    report = evaluate([RunRef(label="Sastrike", kind="sastrike", run_dir=str(run_dir))], target)
    return report.scores["Sastrike"]


def _activated_at(change: Change) -> datetime:
    """The instant `kb verify` treats as "when this change became active": `activated_at` if it's set
    (stamped by `ChangeStore.activate()` -- see `kb/changes.py`'s module docstring), else `created_at`
    as a fallback for a row from before that column was stamped (a `prompt` change, whose one-and-only
    insert already goes active -- so `created_at` IS its activation moment -- or a row from before the
    `activated_at` migration). Both fields are already timezone-aware `datetime`s (`datetime.now(UTC)` at
    write time), so no parsing is needed here -- only manifest-derived strings go through `_parse_dt`."""
    return change.activated_at or change.created_at


def _get_change(cfg: Any, change_id: int) -> Change | None:
    store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
    try:
        return store.get(change_id)
    finally:
        store.close()


def default_baseline_run_id(cfg: Any, change_id: int, run_id: str) -> str | None:
    """The most recent `completed`, FULL-mode `lab-laravel` run under `cfg.runs_path()` whose
    `created_at` is at or before the moment `change_id` became active (see `_activated_at`), excluding
    `run_id` itself -- what `sastrike kb verify` uses for `--baseline` when it isn't passed explicitly.
    `None` if no such run exists (the CLI then asks for an explicit `--baseline` instead of guessing).

    Raises `ValueError` if `change_id` doesn't exist -- same as `verify_change` -- rather than silently
    returning `None` and letting the CLI report a misleading "no baseline found".
    """
    change = _get_change(cfg, change_id)
    if change is None:
        raise ValueError(f"no change with id {change_id} (see `sastrike kb history`)")
    activated_at = _activated_at(change)

    runs_dir = cfg.runs_path()
    if not runs_dir.is_dir():
        return None

    candidates: list[tuple[datetime, str]] = []
    for manifest_path in sorted(runs_dir.glob("*/manifest.json")):
        candidate_id = manifest_path.parent.name
        if candidate_id == run_id:
            continue
        manifest = _read_manifest(cfg, candidate_id)
        if manifest is None:
            continue
        if (
            manifest.get("target_name") != TARGET_NAME
            or manifest.get("status") != "completed"
            or manifest.get("mode") != "full"
        ):
            continue
        created = _parse_dt(manifest.get("created_at"))
        if created is None or created > activated_at:
            continue
        candidates.append((created, candidate_id))

    if not candidates:
        return None
    candidates.sort()
    return candidates[-1][1]


def verify_change(
    cfg: Any, change_id: int, run_id: str, baseline_run_id: str | None, *, reset_baseline: bool = False,
) -> VerifyResult:
    """Score `run_id` against `baseline_run_id` (both `lab-laravel` runs already on disk) and undo
    `change_id` if `run_id` is worse -- lower recall, lower held-out recall, or more decoy hits.

    Raises `ValueError` (changing nothing) if: `change_id` doesn't exist; it names a `rule` change
    (rules were already tested for free at adoption -- see `sastrike kb history`); it isn't currently
    `active`; either run id isn't a safe bare run-directory name; either run isn't a readable,
    `completed`, FULL-mode `lab-laravel` scan under `cfg.runs_path()`; `baseline_run_id` was created
    AFTER `change_id` became active; or `run_id` was created BEFORE it (including the two ids being
    swapped) -- a baseline that already includes the change, or a "before" run taken as the "after"
    one, cannot show whether the change helped.

    Baseline: if `kb/lab-laravel/baseline.json` exists (and `reset_baseline` is False) its
    frozen score is used and `baseline_run_id` must be None or that same run; otherwise
    `baseline_run_id` is scored and frozen into the file (only after every check above passed).
    """
    change = _get_change(cfg, change_id)
    if change is None:
        raise ValueError(f"no change with id {change_id} (see `sastrike kb history`)")
    if change.kind not in _VERIFIABLE_KINDS:
        raise ValueError(
            f"change {change_id} is a '{change.kind}' -- rules were already tested for free at "
            "adoption (see `sastrike kb history`); only example/prompt changes need `kb verify`"
        )
    if change.status != "active":
        raise ValueError(f"change {change_id} is '{change.status}', not active -- nothing to verify")

    activated_at = _activated_at(change)

    frozen = None if reset_baseline else load_frozen_baseline(cfg)
    if frozen is not None:
        if baseline_run_id is not None and baseline_run_id != frozen["run_id"]:
            raise ValueError(
                f"the baseline is frozen at run '{frozen['run_id']}' ({baseline_path(cfg)}); to compare "
                f"against '{baseline_run_id}' instead, replace it explicitly with --reset-baseline"
            )
        baseline_run_id = frozen["run_id"]
        baseline_created_raw = frozen.get("run_created_at")
    else:
        if baseline_run_id is None:
            raise ValueError("no frozen baseline yet -- pass a baseline run id (--baseline RUN_ID)")
        baseline_manifest = _require_run(cfg, baseline_run_id, role="baseline")
        baseline_created_raw = baseline_manifest.get("created_at")
    run_manifest = _require_run(cfg, run_id, role="run")

    baseline_created = _parse_dt(baseline_created_raw)
    run_created = _parse_dt(run_manifest.get("created_at"))
    if baseline_created is None or baseline_created > activated_at:
        raise ValueError(
            f"baseline run '{baseline_run_id}' (created {baseline_created.isoformat() if baseline_created else '?'}) "
            f"was not taken before change {change_id} became active ({activated_at.isoformat()}) -- a "
            "baseline must predate the change; pick an earlier run, or leave --baseline unset to use "
            "the default"
        )
    if run_created is None or run_created < activated_at:
        raise ValueError(
            f"run '{run_id}' (created {run_created.isoformat() if run_created else '?'}) was taken "
            f"before change {change_id} became active ({activated_at.isoformat()}) -- it can't reflect "
            "the change; verify with a run made after adopting it (check --run and --baseline aren't "
            "swapped)"
        )

    run_dir = cfg.runs_path() / run_id
    if frozen is not None:
        before = _score_from_json(frozen["score"])
    else:
        before = _score_run(cfg.runs_path() / baseline_run_id)
        _write_frozen_baseline(cfg, baseline_run_id, baseline_created_raw, before)
    after = _score_run(run_dir)

    worse: list[str] = []
    if after.recall < before.recall:
        worse.append(f"recall dropped: {_fmt_recall(before)} -> {_fmt_recall(after)}")
    if (
        before.held_out_total and after.held_out_total
        and before.held_out_recall is not None and after.held_out_recall is not None
        and after.held_out_recall < before.held_out_recall
    ):
        worse.append(
            f"held-out recall dropped: {_fmt_held_out(before)} -> {_fmt_held_out(after)}"
        )
    if after.decoy_hits > before.decoy_hits:
        worse.append(f"decoy hits rose: {before.decoy_hits} -> {after.decoy_hits}")

    recall_before, recall_after = _fmt_recall(before), _fmt_recall(after)
    held_out_before, held_out_after = _fmt_held_out(before), _fmt_held_out(after)

    if worse:
        reason = f"kb verify (run {run_id} vs baseline {baseline_run_id}): " + "; ".join(worse)
        undo_change(cfg, change_id, reason=reason)
        kept = False
    else:
        reason = (
            f"kb verify (run {run_id} vs baseline {baseline_run_id}): kept -- "
            f"recall {recall_before} -> {recall_after}, decoys {before.decoy_hits} -> {after.decoy_hits}"
        )
        if held_out_before is not None or held_out_after is not None:
            reason += f", held-out {held_out_before} -> {held_out_after}"
        store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
        try:
            # Guarded write: if the change was undone meanwhile (e.g. `kb undo` in another shell while
            # this was scoring), leave it undone -- never resurrect it with a plain status write.
            still_active = store.set_reason_if_active(change_id, reason)
        finally:
            store.close()
        if not still_active:
            reason = f"{reason} (not recorded: change {change_id} is no longer active)"
        kept = True

    return VerifyResult(
        kept=kept,
        reason=reason,
        recall_before=recall_before,
        recall_after=recall_after,
        held_out_before=held_out_before,
        held_out_after=held_out_after,
        decoys_before=before.decoy_hits,
        decoys_after=after.decoy_hits,
    )
