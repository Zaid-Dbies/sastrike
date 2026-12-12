"""kb/share.py: the "looks general" heuristic and the post-approval-session suggestion."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sastrike.contracts.events import EventKind
from sastrike.contracts.finding import Confidence, Engine, Finding, FindingStatus, Location, Severity
from sastrike.kb.share import note_is_general, share_candidates, suggest_after_session
from sastrike.kb.store import GlobalKB, Lesson, ProjectKB, Verdict, project_kb_path
from sastrike.orchestrator import approvals
from sastrike.orchestrator.run import RunStatus


def _v(fp: str, *, rule: str = "r1", note: str = "", symbol: str | None = None, path: str = "app/Models/Grade.php") -> Verdict:
    return Verdict(
        fingerprint=fp, rule_id=rule, category="sqli", engine="opengrep", path=path, start_line=3, symbol=symbol,
        stack="php-laravel", decision="not_a_bug", note=note, run_id="r", decided_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_note_is_general_rejects_symbol_and_file_stem() -> None:
    assert note_is_general(_v("a"))  # no note
    assert note_is_general(_v("a", note="Eloquent binds where() parameters"))
    assert not note_is_general(_v("a", note="Grade::scopeMine is only called by admins"))  # file stem
    assert not note_is_general(_v("a", note="scopemine is internal", symbol="App\\Models\\Grade::scopeMine"))


def test_share_candidates_need_a_repeated_rule_category_stack() -> None:
    a, b, c = _v("a"), _v("b"), _v("c", rule="other")
    assert share_candidates([a, b, c]) == [a, b]
    assert share_candidates([a, c]) == []


class _Bus:
    def __init__(self) -> None:
        self.events: list[tuple[Any, dict]] = []

    def emit(self, kind: Any, *, agent: str | None = None, **payload: Any) -> None:
        self.events.append((kind, payload))


class _Run:
    def __init__(self, tmp_path: Path, *, name: str = "lab", no_share: list[str] | None = None) -> None:
        self.run_id = "run-1"
        self.run_dir = tmp_path / "run"
        self.run_dir.mkdir()
        self.bus = _Bus()
        kb_dir = tmp_path / "kb"
        self.cfg = SimpleNamespace(
            kb_path=lambda: kb_dir, notifications=SimpleNamespace(macos=False),
            kb=SimpleNamespace(no_share_suggest=no_share or []),
        )
        self.manifest = SimpleNamespace(status=RunStatus.RUNNING, phase=None)
        self.target = SimpleNamespace(name=name, root=tmp_path / "target")

    def save(self) -> None:
        pass


def _finding(uid: str, line: int) -> Finding:
    fp = hashlib.sha256(uid.encode()).hexdigest()
    return Finding(
        id=uid, fingerprint=fp, fingerprint_loc=fp, engine=Engine.OPENGREP, rule_id="laravel.raw", category="sqli",
        title=uid, description="d", severity=Severity.HIGH, confidence=Confidence.HIGH, stack="php-laravel",
        location=Location(path="app/Models/Grade.php", start_line=line), snippet="x", status=FindingStatus.VALIDATED,
        run_id="run-1",
    )


def _session(run: _Run) -> tuple[approvals.Approval, list[Finding]]:
    fs = [_finding("a", 3), _finding("b", 9)]
    with (run.run_dir / "findings.jsonl").open("w", encoding="utf-8") as fh:
        for f in fs:
            fh.write(f.model_dump_json() + "\n")
    return approvals.request_approval(run), fs


def test_resolved_human_session_suggests_sharing(tmp_path: Path) -> None:
    run = _Run(tmp_path)
    approval, fs = _session(run)

    first = approvals.apply_decisions(run, approval.id, {fs[0].fingerprint: "reject"})
    assert first.share_suggestions == 0  # not resolved yet
    done = approvals.apply_decisions(run, approval.id, {fs[1].fingerprint: "reject"})

    assert done.share_suggestions == 2
    assert approvals.pending(run).share_suggestions == 2
    logs = [p["message"] for k, p in run.bus.events if k == EventKind.LOG]
    assert any("2 decision(s) look general — run `sastrike kb share` to review" in m for m in logs)


def test_no_suggestion_for_no_share_project_or_auto_approve(tmp_path: Path) -> None:
    (tmp_path / "x").mkdir()
    (tmp_path / "y").mkdir()
    run = _Run(tmp_path / "x", no_share=["lab"])
    approval, _ = _session(run)
    assert approvals.apply_decisions(run, approval.id, {}, all_true_positives=True).share_suggestions == 0

    run2 = _Run(tmp_path / "y")
    approval2, _ = _session(run2)
    result = approvals.apply_decisions(run2, approval2.id, {}, all_true_positives=True, record_in_kb=False)
    assert result.share_suggestions == 0
    assert not (tmp_path / "y" / "kb").exists()


def test_already_shared_decisions_are_not_suggested(tmp_path: Path) -> None:
    run = _Run(tmp_path)
    kb_root = run.cfg.kb_path()
    path = project_kb_path(kb_root, "lab", Path(run.target.root))
    kb = ProjectKB.open(path)
    kb.record(_v("fa"))
    kb.record(_v("fb"))
    kb.close()
    gkb = GlobalKB.open(kb_root / "global.sqlite")
    gkb.share(Lesson(source_project=path.stem, fingerprint="fa", category="sqli", stack="php-laravel", rule_id="r1",
                     decision="not_a_bug", shared_at=datetime(2026, 1, 2, tzinfo=UTC)))
    gkb.close()

    assert suggest_after_session(run, {"fa", "fb"}) == 1
    assert suggest_after_session(run, set()) == 0
