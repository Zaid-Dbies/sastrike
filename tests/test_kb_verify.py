"""`kb/verify.py`'s `verify_change` -- scores a user-run scan of the answer-key target
against a stored baseline run (free: reads two existing run dirs, no scan, no paid call) and
undoes an example/prompt change if the new scan is worse. Also covers:
a baseline must predate the change's activation and the run must postdate it (no swap, no
after-the-fact baseline), both runs must be `completed` FULL-mode scans (not incremental), and run ids
are rejected outright if they aren't a bare, safe directory name. Synthetic run dirs (manifest.json +
findings.jsonl) only -- no network, no paid calls, and nothing under the repo's real `runs/` (see
`cfg.runs_dir` below) or real `kb/` (see `tests/conftest.py`'s `_kb_dir_in_tmp` autouse fixture)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sastrike.cli import app
from sastrike.config import load_config
from sastrike.kb.changes import Change, ChangeStore
from sastrike.kb.verify import default_baseline_run_id, verify_change

runner = CliRunner()

# Entries mirroring the answer-key target's GROUND-TRUTH.yaml.
LAB_001 = {"category": "sqli", "path": "app/Http/Controllers/CourseController.php", "line": 38}  # vuln
LAB_002 = {"category": "sqli", "path": "app/Http/Controllers/EnrollmentController.php", "line": 24}  # vuln
LAB_005_HELD_OUT = {  # vuln, held_out: true
    "category": "xss-reflected", "path": "resources/views/search/results.blade.php", "line": 10,
}
LAB_006 = {"category": "xss-reflected", "path": "resources/js/components/CourseBanner.jsx", "line": 17}  # vuln, not held out
LAB_027_DECOY = {"category": "sqli", "path": "app/Http/Controllers/CourseController.php", "line": 54}  # decoy

# `Change.created_at` (the activation cutoff `kb verify` uses -- see verify.py's `_activated_at`) is
# always the real wall-clock "now" at the moment a test's `_add_change` runs. These constants are far
# enough on either side of "now" (the repo's tests run in 2026) that ordering is unambiguous without
# coordinating with the actual test clock.
BEFORE_1 = "2020-01-01T00:00:00Z"
BEFORE_2 = "2020-01-02T00:00:00Z"
BEFORE_3 = "2020-01-03T00:00:00Z"
AFTER_1 = "2099-01-01T00:00:00Z"
AFTER_2 = "2099-01-02T00:00:00Z"


def _cfg(tmp_path: Path):
    cfg, _, _ = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    return cfg


def _finding(entry: dict, *, fid: str, engine: str = "ai-sast", status: str = "approved") -> dict:
    return {
        "id": fid,
        "engine": engine,
        "category": entry["category"],
        "status": status,
        "location": {"path": entry["path"], "start_line": entry["line"], "end_line": entry["line"]},
        "title": "finding",
        "severity": "high",
        "flow": [],
    }


def _write_run(
    cfg, run_id: str, entries: list[dict], *,
    target_name: str = "lab-laravel", status: str = "completed", mode: str = "full",
    created_at: str = BEFORE_1,
) -> Path:
    run_dir = cfg.runs_path() / run_id
    run_dir.mkdir(parents=True)
    manifest = {
        "run_id": run_id, "target_root": "targets/lab-laravel", "target_name": target_name,
        "created_at": created_at, "status": status, "mode": mode, "budget_usd": 11.0,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    lines = [json.dumps(_finding(e, fid=f"f{i}")) for i, e in enumerate(entries)]
    (run_dir / "findings.jsonl").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return run_dir


def _add_change(cfg, *, kind: str = "example", status: str = "active", target: str = "lesson:1") -> int:
    store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
    try:
        now = datetime.now(UTC)
        return store.add(Change(
            kind=kind, source=f"research:{uuid.uuid4().hex}", title="a change", content="content", target=target,
            stack="php-laravel", status=status, reason="active — optional paid check", created_at=now, updated_at=now,
        ))
    finally:
        store.close()


def _add_change_with_activation(
    cfg, *, created_at: str, activated_at: str | None, kind: str = "example", target: str = "lesson:1",
) -> int:
    """Like `_add_change`, but with explicit `created_at`/`activated_at` -- for tests that
    need to control the gap between a row's insertion and its real activation directly, rather than
    relying on `activate()`'s own `datetime.now(UTC)` stamp."""
    store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
    try:
        c_at = datetime.fromisoformat(created_at)
        a_at = datetime.fromisoformat(activated_at) if activated_at else None
        return store.add(Change(
            kind=kind, source=f"research:{uuid.uuid4().hex}", title="a change", content="content", target=target,
            stack="php-laravel", status="active", reason="active — optional paid check",
            created_at=c_at, updated_at=c_at, activated_at=a_at,
        ))
    finally:
        store.close()


def _change(cfg, change_id: int) -> Change:
    store = ChangeStore.open(cfg.kb_path() / "global.sqlite")
    try:
        return store.get(change_id)
    finally:
        store.close()


# --------------------------------------------------------------------------------------- verify_change












def test_non_lab_run_errors_and_changes_nothing(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1, target_name="juice-shop")
    cid = _add_change(cfg)

    with pytest.raises(ValueError, match="lab-laravel"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"
    assert (cfg.runs_path() / "after" / "findings.jsonl").read_text() != ""  # run dir untouched


def test_missing_baseline_run_errors_and_changes_nothing(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)
    cid = _add_change(cfg)

    with pytest.raises(ValueError, match="baseline"):
        verify_change(cfg, cid, "after", "does-not-exist")

    assert _change(cfg, cid).status == "active"


def test_rule_change_gives_clear_error_never_verifiable(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)
    cid = _add_change(cfg, kind="rule", target="/some/rule/path.yaml")

    with pytest.raises(ValueError, match="already tested for free at adoption"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"


def test_non_active_change_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)
    cid = _add_change(cfg, status="undone")

    with pytest.raises(ValueError, match="not active"):
        verify_change(cfg, cid, "after", "baseline")


def test_unknown_change_id_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)

    with pytest.raises(ValueError, match="no change"):
        verify_change(cfg, 99999, "after", "baseline")


# --------------------------------------------------------------- activation-time ordering


def test_baseline_created_after_change_activation_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    # Both runs are "after" the change went active -- the baseline itself already reflects the change.
    _write_run(cfg, "baseline", [LAB_001], created_at=AFTER_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_2)

    with pytest.raises(ValueError, match="before change .* became active"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"


def test_run_created_before_change_activation_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    # Both runs predate activation -- "after" can't possibly reflect the change yet.
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=BEFORE_2)

    with pytest.raises(ValueError, match="became active"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"


def test_swapped_run_and_baseline_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "before-run", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after-run", [LAB_001], created_at=AFTER_1)

    # Passed backwards: the post-activation run as --baseline, the pre-activation run as --run.
    with pytest.raises(ValueError, match="became active"):
        verify_change(cfg, cid, "before-run", "after-run")

    assert _change(cfg, cid).status == "active"


# ------------------------------------------------------------- activated_at, not created_at


def test_run_between_insertion_and_real_activation_is_rejected_as_before(tmp_path: Path) -> None:
    """A resumed rule/example's `created_at` is when the non-active placeholder
    was FIRST INSERTED (`kb/adopt.py`'s `ADOPTING_MARKER`), which can be well before its real
    `activated_at` (when a later `sastrike kb adopt` actually finishes the interrupted adoption). A run
    made in that gap postdates `created_at` but predates the REAL activation, and must still be rejected
    as a "before" run -- not wrongly accepted just because it's after insertion."""
    cfg = _cfg(tmp_path)
    cid = _add_change_with_activation(cfg, created_at=BEFORE_1, activated_at=BEFORE_3)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    # Created after INSERTION (BEFORE_1) but before the REAL activation (BEFORE_3).
    _write_run(cfg, "after", [LAB_001], created_at=BEFORE_2)

    with pytest.raises(ValueError, match="became active"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"




# --------------------------------------------------------------------- full scans only


def test_incremental_run_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1, mode="incremental")

    with pytest.raises(ValueError, match="incremental"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"


def test_incremental_baseline_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1, mode="incremental")
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)

    with pytest.raises(ValueError, match="incremental"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"


def test_not_completed_run_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1, status="running")

    with pytest.raises(ValueError, match="completed"):
        verify_change(cfg, cid, "after", "baseline")

    assert _change(cfg, cid).status == "active"


# --------------------------------------------------------------------------- unsafe ids


@pytest.mark.parametrize("bad_id", ["../x", "/etc/passwd", "a/b", "a\\b"])
def test_unsafe_run_id_is_rejected(tmp_path: Path, bad_id: str) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)

    with pytest.raises(ValueError, match="not a valid run id"):
        verify_change(cfg, cid, bad_id, "baseline")

    assert _change(cfg, cid).status == "active"


@pytest.mark.parametrize("bad_id", ["../x", "/etc/passwd"])
def test_unsafe_baseline_id_is_rejected(tmp_path: Path, bad_id: str) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)

    with pytest.raises(ValueError, match="not a valid run id"):
        verify_change(cfg, cid, "after", bad_id)

    assert _change(cfg, cid).status == "active"


# --------------------------------------------------------------------------------- default_baseline_run_id


def test_default_baseline_picks_most_recent_before_activation(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "run-a", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "run-b", [LAB_001], created_at=BEFORE_2)
    _write_run(cfg, "run-c", [LAB_001], created_at=BEFORE_3)

    # "run-c" excluded as the run being verified -- the next most recent (before activation) wins.
    assert default_baseline_run_id(cfg, cid, "run-c") == "run-b"


def test_default_baseline_skips_non_completed_non_lab_incremental_and_post_activation_runs(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "run-ok", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "run-not-completed", [LAB_001], created_at=BEFORE_2, status="running")
    _write_run(cfg, "run-not-lab", [LAB_001], created_at=BEFORE_2, target_name="juice-shop")
    _write_run(cfg, "run-incremental", [LAB_001], created_at=BEFORE_2, mode="incremental")
    _write_run(cfg, "run-after-activation", [LAB_001], created_at=AFTER_1)

    assert default_baseline_run_id(cfg, cid, "run-query") == "run-ok"


def test_default_baseline_none_when_no_valid_prior_run(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "only-run", [LAB_001], created_at=AFTER_1)  # after activation -- not eligible

    assert default_baseline_run_id(cfg, cid, "only-run") is None


def test_default_baseline_unknown_change_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    _write_run(cfg, "run-a", [LAB_001], created_at=BEFORE_1)

    with pytest.raises(ValueError, match="no change"):
        default_baseline_run_id(cfg, 99999, "run-a")


# --------------------------------------------------------------------------------------------------- CLI


def _patch_runs_dir(monkeypatch, runs_dir: Path) -> None:
    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched():
        cfg, models_cfg, settings = orig_load_config()
        cfg.runs_dir = str(runs_dir)
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched)






def test_cli_kb_verify_no_baseline_available_errors(tmp_path: Path, monkeypatch) -> None:
    runs_dir = tmp_path / "runs"
    cfg, _, _ = load_config()
    cfg.runs_dir = str(runs_dir)
    cid = _add_change(cfg)
    _write_run(cfg, "only-run", [LAB_001], created_at=AFTER_1)
    _patch_runs_dir(monkeypatch, runs_dir)

    result = runner.invoke(app, ["kb", "verify", str(cid), "--run", "only-run"])

    assert result.exit_code == 1
    assert "--baseline" in result.output


def test_cli_kb_verify_reports_value_error_from_library(tmp_path: Path, monkeypatch) -> None:
    runs_dir = tmp_path / "runs"
    cfg, _, _ = load_config()
    cfg.runs_dir = str(runs_dir)
    cid = _add_change(cfg, kind="rule", target="/x/y.yaml")
    _write_run(cfg, "baseline", [LAB_001], created_at=BEFORE_1)
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_1)
    _patch_runs_dir(monkeypatch, runs_dir)

    result = runner.invoke(app, ["kb", "verify", str(cid), "--run", "after", "--baseline", "baseline"])

    assert result.exit_code == 1
    assert "already tested for free" in result.output




# ------------------------------------------------------------------------ frozen baseline








def test_rejected_verify_does_not_freeze_a_baseline(tmp_path: Path) -> None:
    from sastrike.kb.verify import baseline_path

    cfg = _cfg(tmp_path)
    cid = _add_change(cfg)
    _write_run(cfg, "baseline", [LAB_001], created_at=AFTER_1)  # taken after the change: invalid
    _write_run(cfg, "after", [LAB_001], created_at=AFTER_2)
    with pytest.raises(ValueError):
        verify_change(cfg, cid, "after", "baseline")
    assert not baseline_path(cfg).exists()


