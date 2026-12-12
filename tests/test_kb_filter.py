from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.kb.filter import apply_memory_filter
from sastrike.kb.store import ProjectKB, Verdict, project_kb_path
from sastrike.orchestrator.run import RunStatus


class _FakeBus:
    def __init__(self) -> None:
        self.events: list[tuple[Any, dict]] = []

    def emit(self, kind: Any, *, agent: str | None = None, **payload: Any) -> None:
        self.events.append((kind, payload))

    def kinds(self) -> list[Any]:
        return [k for k, _ in self.events]


class _FakeCfg:
    def __init__(self, kb_root: Path) -> None:
        self._kb_root = kb_root

    def kb_path(self) -> Path:
        return self._kb_root


class _FakeManifest:
    def __init__(self) -> None:
        self.status = RunStatus.RUNNING
        self.phase: str | None = None


class _FakeRun:
    def __init__(self, run_dir: Path, run_id: str = "run-1") -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.bus = _FakeBus()
        self.cfg = _FakeCfg(run_dir / "kb")
        self.manifest = _FakeManifest()
        self.target = SimpleNamespace(name="lab", root=run_dir / "target")
        self.saves = 0

    def save(self) -> None:
        self.saves += 1


_PHP_PATH = "app/C.php"


def _write_redacted(run: _FakeRun, lines: list[str], rel_path: str = _PHP_PATH) -> None:
    dest = run.run_dir / "redacted" / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _default_lines(n: int = 20) -> list[str]:
    return [f"line {i}" for i in range(1, n + 1)]


def _finding(*, uid: str, fp_seed: str, line: int, path: str = _PHP_PATH) -> Finding:
    snippet = f"snippet-{fp_seed}"
    fp, fp_loc = compute_fingerprints(category="sqli", cwe="CWE-89", path=path, symbol=None, snippet=snippet, start_line=line)
    return Finding(
        id=uid,
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.OPENGREP,
        rule_id="rule",
        category="sqli",
        title=f"finding {uid}",
        description="desc",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=path, start_line=line),
        snippet=snippet,
        status=FindingStatus.VALIDATED,
        run_id="run-1",
    )


def _kb_for(run: _FakeRun) -> ProjectKB:
    path = project_kb_path(run.cfg.kb_path(), run.target.name, Path(run.target.root))
    return ProjectKB.open(path)


def _record(kb: ProjectKB, f: Finding, decision: str, code_hash_val: str | None, note: str = "") -> None:
    kb.record(
        Verdict(
            fingerprint=f.fingerprint,
            rule_id=f.rule_id,
            category=f.category,
            engine=str(f.engine),
            path=f.location.path,
            start_line=f.location.start_line,
            symbol=f.location.symbol,
            stack=f.stack,
            decision=decision,
            note=note,
            code_hash=code_hash_val,
            run_id="prior-run",
            decided_at=datetime.now(UTC),
        )
    )


def test_filter_hides_labels_and_reshows(tmp_path: Path) -> None:
    from sastrike.kb.codehash import code_hash

    run = _FakeRun(tmp_path)
    f1 = _finding(uid="a", fp_seed="1", line=5)
    f2 = _finding(uid="b", fp_seed="2", line=10)
    f3 = _finding(uid="c", fp_seed="3", line=15)
    _write_redacted(run, _default_lines())

    root = run.run_dir / "redacted"
    hash1 = code_hash(root, f1.location.path, f1.location.start_line, f1.location.end_line)
    hash2 = code_hash(root, f2.location.path, f2.location.start_line, f2.location.end_line)

    kb = _kb_for(run)
    _record(kb, f1, "not_a_bug", hash1, note="checked, safe")
    _record(kb, f2, "not_a_bug", hash2, note="was safe once")
    _record(kb, f3, "real", None, note="yep, real bug")
    kb.close()

    # Now edit the file near line 10 so f2's code_hash no longer matches what was recorded.
    edited = _default_lines()
    edited[9] = "line 10 -- CHANGED"
    _write_redacted(run, edited)

    out = {f.fingerprint: f for f in apply_memory_filter(run, [f1, f2, f3])}

    assert out[f1.fingerprint].status == FindingStatus.REJECTED
    assert out[f1.fingerprint].extra["kb"]["state"] == "hidden"
    assert out[f1.fingerprint].extra["kb"]["note"] == "checked, safe"
    assert "hidden: you rejected this on" in (out[f1.fingerprint].validation_note or "")

    assert out[f2.fingerprint].status == FindingStatus.VALIDATED
    assert out[f2.fingerprint].extra["kb"]["state"] == "rejected_code_changed"

    assert out[f3.fingerprint].status == FindingStatus.VALIDATED
    assert out[f3.fingerprint].extra["kb"]["state"] == "confirmed"

    # Persisted to findings.jsonl + emitted as FINDING_UPDATED.
    assert (run.run_dir / "findings.jsonl").exists()
    assert EventKind.FINDING_UPDATED in run.bus.kinds()
    updated_ids = {p["id"] for k, p in run.bus.events if k == EventKind.FINDING_UPDATED}
    assert updated_ids == {"a", "b", "c"}


def test_missing_file_is_shown_as_unverified_not_changed(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a", fp_seed="1", line=5, path="app/Deleted.php")
    _write_redacted(run, _default_lines(), rel_path="app/Deleted.php")

    from sastrike.kb.codehash import code_hash

    root = run.run_dir / "redacted"
    h = code_hash(root, f.location.path, f.location.start_line, f.location.end_line)
    assert h is not None

    kb = _kb_for(run)
    _record(kb, f, "not_a_bug", h)
    kb.close()

    # Delete the file entirely -- code_hash on the current file is now None.
    (run.run_dir / "redacted" / "app" / "Deleted.php").unlink()

    out = apply_memory_filter(run, [f])
    assert len(out) == 1
    assert out[0].status == FindingStatus.VALIDATED
    assert out[0].extra["kb"]["state"] == "rejected_unverified"


def test_stored_hash_none_is_shown_as_unverified(tmp_path: Path) -> None:
    from sastrike.kb.labels import memory_label, memory_marker

    run = _FakeRun(tmp_path)
    f = _finding(uid="a", fp_seed="1", line=5)
    _write_redacted(run, _default_lines())
    kb = _kb_for(run)
    _record(kb, f, "not_a_bug", None)
    kb.close()

    [out] = apply_memory_filter(run, [f])
    assert out.status == FindingStatus.VALIDATED  # never hidden without a verifiable match
    assert out.extra["kb"]["state"] == "rejected_unverified"
    label = memory_label(memory_marker(out.extra))
    assert "Sastrike could not verify whether the code changed" in label
    assert "has changed since" not in label


def test_second_pass_is_noop(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f1 = _finding(uid="a", fp_seed="1", line=5)
    f2 = _finding(uid="b", fp_seed="2", line=10)
    f3 = _finding(uid="c", fp_seed="3", line=15)
    _write_redacted(run, _default_lines())

    from sastrike.kb.codehash import code_hash

    root = run.run_dir / "redacted"
    kb = _kb_for(run)
    _record(kb, f1, "not_a_bug", code_hash(root, f1.location.path, f1.location.start_line, f1.location.end_line))
    _record(kb, f2, "not_a_bug", code_hash(root, f2.location.path, f2.location.start_line, f2.location.end_line))
    _record(kb, f3, "real", None)
    kb.close()

    first = apply_memory_filter(run, [f1, f2, f3])
    assert len(first) == 3

    second = apply_memory_filter(run, first)
    assert second == []


def test_no_kb_file_is_noop_and_creates_nothing(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a", fp_seed="1", line=5)
    _write_redacted(run, _default_lines())

    out = apply_memory_filter(run, [f])
    assert out == []
    assert not (tmp_path / "kb").exists()


def test_duplicate_findings_are_not_considered(tmp_path: Path) -> None:
    """Only the canonical (non-duplicate) VALIDATED finding for a fingerprint is filtered; a
    duplicate riding along with the same fingerprint is left untouched."""
    from sastrike.kb.codehash import code_hash

    run = _FakeRun(tmp_path)
    canon = _finding(uid="a", fp_seed="1", line=5)
    dup = canon.model_copy(update={"id": "b", "duplicate_of": canon.fingerprint})
    _write_redacted(run, _default_lines())

    root = run.run_dir / "redacted"
    h = code_hash(root, canon.location.path, canon.location.start_line, canon.location.end_line)
    kb = _kb_for(run)
    _record(kb, canon, "not_a_bug", h)
    kb.close()

    out = {f.id: f for f in apply_memory_filter(run, [canon, dup])}
    assert "a" in out
    assert out["a"].status == FindingStatus.REJECTED
    assert "b" not in out


def test_no_verdict_for_finding_is_left_untouched(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a", fp_seed="1", line=5)
    other = _finding(uid="b", fp_seed="other", line=99)
    _write_redacted(run, _default_lines())

    from sastrike.kb.codehash import code_hash

    root = run.run_dir / "redacted"
    kb = _kb_for(run)
    _record(kb, other, "real", code_hash(root, other.location.path, other.location.start_line, other.location.end_line))
    kb.close()

    out = apply_memory_filter(run, [f])
    assert out == []
