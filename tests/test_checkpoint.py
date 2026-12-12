"""Checkpoint: atomic save/load, resumability bookkeeping."""

from __future__ import annotations

from pathlib import Path

from sastrike.orchestrator.checkpoint import Checkpoint


def test_mark_done_and_is_done(tmp_path: Path) -> None:
    cp = Checkpoint(run_id="r1")
    assert not cp.is_done("phase:a")
    cp.mark_done("phase:a")
    assert cp.is_done("phase:a")
    cp.mark_done("phase:a")  # idempotent
    assert cp.completed_units == ["phase:a"]


def test_save_then_load_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    cp = Checkpoint(run_id="r1")
    cp.mark_done("analysis-set:main")
    cp.mark_done("redaction:app/main.py")
    cp.save(path)

    loaded = Checkpoint.load(path)
    assert loaded.run_id == "r1"
    assert loaded.completed_units == ["analysis-set:main", "redaction:app/main.py"]


def test_save_is_atomic_no_tmp_file_left_behind(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    cp = Checkpoint(run_id="r1")
    cp.mark_done("a:b")
    cp.save(path)
    assert path.exists()
    assert not (tmp_path / "checkpoint.json.tmp").exists()


def test_load_or_create_creates_when_missing(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    cp = Checkpoint.load_or_create(path, "r2")
    assert cp.run_id == "r2"
    assert cp.completed_units == []


def test_load_or_create_loads_when_present(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    original = Checkpoint(run_id="r3")
    original.mark_done("x:y")
    original.save(path)

    loaded = Checkpoint.load_or_create(path, "r3")
    assert loaded.completed_units == ["x:y"]


def test_resume_skips_completed_units_simulation(tmp_path: Path) -> None:
    """Simulates what loop.py does: check is_done before doing work, mark_done + save after."""
    path = tmp_path / "checkpoint.json"
    cp = Checkpoint.load_or_create(path, "r4")

    units = ["redaction:a.py", "redaction:b.py", "redaction:c.py"]
    processed = []
    for u in units:
        if cp.is_done(u):
            continue
        processed.append(u)
        cp.mark_done(u)
        cp.save(path)
    assert processed == units

    # "Resume": fresh Checkpoint object loaded from disk should skip everything already done.
    resumed = Checkpoint.load_or_create(path, "r4")
    processed_again = []
    for u in units:
        if resumed.is_done(u):
            continue
        processed_again.append(u)
    assert processed_again == []
