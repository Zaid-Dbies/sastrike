from __future__ import annotations

from pathlib import Path

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, ScanMode
from sastrike.orchestrator.run import RunStatus
from sastrike.target.baseline import (
    Baseline,
    load_baseline,
    reset_baseline,
    save_baseline,
    target_key,
    update_baseline_from_run,
)
from sastrike.target.loader import Target


def _target(tmp_path: Path, name: str = "myapp") -> Target:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    return Target(root=root, name=name)


# --------------------------------------------------------------- target_key
def test_target_key_stable_for_same_target(tmp_path):
    t = _target(tmp_path)
    assert target_key(t) == target_key(t)


def test_target_key_differs_for_different_roots_same_basename(tmp_path):
    a = tmp_path / "one" / "myapp"
    b = tmp_path / "two" / "myapp"
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    ta = Target(root=a, name="myapp")
    tb = Target(root=b, name="myapp")
    assert target_key(ta) != target_key(tb)


def test_target_key_is_filesystem_safe_and_ends_with_basename(tmp_path):
    t = _target(tmp_path, name="my-app_2")
    key = target_key(t)
    assert key.endswith("-my-app_2")
    assert "/" not in key and "\\" not in key


# --------------------------------------------------------------- load/save/reset
def test_load_baseline_missing_returns_none(tmp_path):
    t = _target(tmp_path)
    assert load_baseline(tmp_path / "runs", t) is None


def test_save_and_load_roundtrip(tmp_path):
    t = _target(tmp_path)
    runs_dir = tmp_path / "runs"
    baseline = Baseline(
        target_root=str(t.root), target_name=t.name, run_id="r1", digests={"a.py": "deadbeef"}, mode=ScanMode.FULL
    )
    save_baseline(runs_dir, t, baseline)
    loaded = load_baseline(runs_dir, t)
    assert loaded is not None
    assert loaded.run_id == "r1"
    assert loaded.digests == {"a.py": "deadbeef"}
    assert loaded.mode == ScanMode.FULL


def test_reset_baseline(tmp_path):
    t = _target(tmp_path)
    runs_dir = tmp_path / "runs"
    baseline = Baseline(target_root=str(t.root), target_name=t.name, run_id="r1", mode=ScanMode.FULL)
    save_baseline(runs_dir, t, baseline)

    assert reset_baseline(runs_dir, t) is True
    assert load_baseline(runs_dir, t) is None
    assert reset_baseline(runs_dir, t) is False  # nothing left to remove


# --------------------------------------------------------------- update_baseline_from_run
def _entry(path: str, digest: str, *, included: bool = True) -> AnalysisSetEntry:
    return AnalysisSetEntry(
        path=path,
        size_bytes=10,
        language=Language.PYTHON,
        included=included,
        reason=None,
        est_tokens=3,
        digest=digest,
        changed=True,
    )


class _FakeManifest:
    def __init__(self, status: RunStatus) -> None:
        self.status = status


class _FakeRun:
    """Duck-types the bits of orchestrator.run.Run that update_baseline_from_run actually reads."""

    def __init__(self, run_dir: Path, target: Target, run_id: str, status: RunStatus) -> None:
        self.run_dir = run_dir
        self.target = target
        self.run_id = run_id
        self.manifest = _FakeManifest(status)


def _write_aset(run_dir: Path, aset: AnalysisSet) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "aset.json").write_text(aset.model_dump_json(), encoding="utf-8")


def test_update_baseline_from_full_completed_run(tmp_path):
    t = _target(tmp_path)
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "run1"
    aset = AnalysisSet(
        target_root=str(t.root),
        stacks=[],
        entries=[_entry("a.py", "hash-a"), _entry("b.py", "hash-b")],
        included_files=2,
        included_bytes=20,
        included_tokens=6,
        excluded_files=0,
        excluded_by_reason={},
        rules_source="x",
        mode=ScanMode.FULL,
        changed_files=2,
        changed_tokens=6,
    )
    _write_aset(run_dir, aset)
    fake_run = _FakeRun(run_dir, t, "run1", RunStatus.COMPLETED)

    baseline = update_baseline_from_run(runs_dir, fake_run)
    assert baseline is not None
    assert baseline.digests == {"a.py": "hash-a", "b.py": "hash-b"}
    assert baseline.run_id == "run1"

    loaded = load_baseline(runs_dir, t)
    assert loaded is not None
    assert loaded.digests == baseline.digests


def test_update_baseline_skipped_for_paused_run(tmp_path):
    t = _target(tmp_path)
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "run1"
    aset = AnalysisSet(
        target_root=str(t.root),
        stacks=[],
        entries=[_entry("a.py", "hash-a")],
        included_files=1,
        included_bytes=10,
        included_tokens=3,
        excluded_files=0,
        excluded_by_reason={},
        rules_source="x",
        mode=ScanMode.FULL,
        changed_files=1,
        changed_tokens=3,
    )
    _write_aset(run_dir, aset)
    fake_run = _FakeRun(run_dir, t, "run1", RunStatus.PAUSED)

    assert update_baseline_from_run(runs_dir, fake_run) is None
    assert load_baseline(runs_dir, t) is None


def test_update_baseline_skipped_for_failed_run(tmp_path):
    t = _target(tmp_path)
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "run1"
    aset = AnalysisSet(
        target_root=str(t.root),
        stacks=[],
        entries=[_entry("a.py", "hash-a")],
        included_files=1,
        included_bytes=10,
        included_tokens=3,
        excluded_files=0,
        excluded_by_reason={},
        rules_source="x",
        mode=ScanMode.FULL,
        changed_files=1,
        changed_tokens=3,
    )
    _write_aset(run_dir, aset)
    fake_run = _FakeRun(run_dir, t, "run1", RunStatus.FAILED)

    assert update_baseline_from_run(runs_dir, fake_run) is None
    assert load_baseline(runs_dir, t) is None


def test_update_baseline_incremental_merges_changed_and_drops_removed(tmp_path):
    t = _target(tmp_path)
    runs_dir = tmp_path / "runs"

    previous = Baseline(
        target_root=str(t.root),
        target_name=t.name,
        run_id="run0",
        digests={"a.py": "hash-a", "b.py": "hash-b", "removed.py": "hash-old"},
        mode=ScanMode.FULL,
    )
    save_baseline(runs_dir, t, previous)

    run_dir = runs_dir / "run1"
    aset = AnalysisSet(
        target_root=str(t.root),
        stacks=[],
        entries=[
            _entry("a.py", "hash-a"),  # unchanged
            _entry("b.py", "hash-b-new"),  # changed
            _entry("c.py", "hash-c"),  # new
        ],
        included_files=3,
        included_bytes=30,
        included_tokens=9,
        excluded_files=0,
        excluded_by_reason={},
        rules_source="x",
        mode=ScanMode.INCREMENTAL,
        baseline_run_id="run0",
        changed_files=2,
        changed_tokens=6,
    )
    _write_aset(run_dir, aset)
    fake_run = _FakeRun(run_dir, t, "run1", RunStatus.COMPLETED)

    baseline = update_baseline_from_run(runs_dir, fake_run)
    assert baseline is not None
    assert baseline.digests == {"a.py": "hash-a", "b.py": "hash-b-new", "c.py": "hash-c"}
    assert "removed.py" not in baseline.digests
    assert baseline.mode == ScanMode.INCREMENTAL
