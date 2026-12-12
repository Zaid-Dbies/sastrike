from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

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
from sastrike.kb.store import open_project_kb
from sastrike.orchestrator import approvals
from sastrike.orchestrator.run import RunStatus


class _FakeBus:
    def __init__(self) -> None:
        self.events: list[tuple[Any, dict]] = []

    def emit(self, kind: Any, *, agent: str | None = None, **payload: Any) -> None:
        self.events.append((kind, payload))

    def kinds(self) -> list[Any]:
        return [k for k, _ in self.events]


class _Notifications:
    macos = False


class _FakeCfg:
    notifications = _Notifications()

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


def _finding(
    *,
    uid: str,
    status: FindingStatus = FindingStatus.VALIDATED,
    duplicate_of: str | None = None,
    line: int = 10,
    severity: Severity = Severity.HIGH,
) -> Finding:
    path = "app/x.php"
    snippet = f"snippet-{uid}"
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
        severity=severity,
        confidence=Confidence.HIGH,
        location=Location(path=path, start_line=line),
        snippet=snippet,
        status=status,
        duplicate_of=duplicate_of,
        run_id="run-1",
    )


def _seed(run: _FakeRun, findings: list[Finding]) -> None:
    path = run.run_dir / "findings.jsonl"
    with path.open("a", encoding="utf-8") as fh:
        for f in findings:
            fh.write(f.model_dump_json() + "\n")


def _seed_redacted(run: _FakeRun, rel_path: str = "app/x.php") -> None:
    """Write a redacted copy of the finding's file under run_dir/redacted -- the same view every run
    analyses -- so code_hash has something real to hash."""
    dest = run.run_dir / "redacted" / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(f"line {i}" for i in range(1, 21)) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- request_approval


def test_request_approval_lists_only_validated_non_duplicate_findings(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    validated = _finding(uid="a", status=FindingStatus.VALIDATED)
    a_duplicate = _finding(uid="b", status=FindingStatus.VALIDATED, duplicate_of=validated.fingerprint)
    rejected = _finding(uid="c", status=FindingStatus.REJECTED)
    unverified = _finding(uid="d", status=FindingStatus.UNVERIFIED)
    _seed(run, [validated, a_duplicate, rejected, unverified])

    approval = approvals.request_approval(run)

    assert list(approval.pending.keys()) == [validated.fingerprint]
    assert run.manifest.status == RunStatus.PAUSED
    assert run.manifest.phase == "approval"
    assert EventKind.APPROVAL_REQUESTED in run.bus.kinds()
    assert (EventKind.RUN_PAUSED, {"reason": "checkpoint", "approval_id": approval.id}) in run.bus.events or any(
        k == EventKind.RUN_PAUSED and p.get("reason") == "checkpoint" for k, p in run.bus.events
    )
    assert (run.run_dir / "approvals.json").exists()


def test_pending_returns_none_without_an_approval(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    assert approvals.pending(run) is None


def test_pending_reads_back_the_persisted_approval(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    requested = approvals.request_approval(run)

    loaded = approvals.pending(run)
    assert loaded is not None
    assert loaded.id == requested.id
    assert set(loaded.pending) == {f.fingerprint}


# ---------------------------------------------------------------- apply_decisions


def test_apply_decisions_approve_transitions_validated_to_approved(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    approval = approvals.request_approval(run)

    result = approvals.apply_decisions(run, approval.id, {f.fingerprint: "approve"})

    assert result.decisions[f.fingerprint] == "approve"
    assert result.is_resolved
    assert EventKind.APPROVAL_RESOLVED in run.bus.kinds()
    assert run.manifest.status == RunStatus.RUNNING

    final = approvals._load_all_findings(run)
    (updated,) = [x for x in final if x.id == "a"]
    assert updated.status == FindingStatus.APPROVED


def test_apply_decisions_reject_transitions_validated_to_rejected(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    approval = approvals.request_approval(run)

    approvals.apply_decisions(run, approval.id, {f.fingerprint: "reject"})

    final = approvals._load_all_findings(run)
    (updated,) = [x for x in final if x.id == "a"]
    assert updated.status == FindingStatus.REJECTED


def test_apply_decisions_all_true_positives_approves_every_pending_finding(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    a = _finding(uid="a")
    b = _finding(uid="b", line=20)
    _seed(run, [a, b])
    approval = approvals.request_approval(run)
    assert len(approval.pending) == 2

    result = approvals.apply_decisions(run, approval.id, all_true_positives=True)

    assert result.is_resolved
    final = {x.id: x for x in approvals._load_all_findings(run)}
    assert final["a"].status == FindingStatus.APPROVED
    assert final["b"].status == FindingStatus.APPROVED


def test_apply_decisions_all_true_positives_leaves_explicit_reject_alone(tmp_path: Path) -> None:
    """all_true_positives=True seeds "approve" for everything, but an explicit decision passed
    alongside for the same fingerprint wins (merge order: explicit decisions applied last)."""
    run = _FakeRun(tmp_path)
    a = _finding(uid="a")
    b = _finding(uid="b", line=20)
    _seed(run, [a, b])
    approval = approvals.request_approval(run)

    approvals.apply_decisions(run, approval.id, {b.fingerprint: "reject"}, all_true_positives=True)

    final = {x.id: x for x in approvals._load_all_findings(run)}
    assert final["a"].status == FindingStatus.APPROVED
    assert final["b"].status == FindingStatus.REJECTED


def test_apply_decisions_partial_leaves_run_paused_until_everything_is_decided(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    a = _finding(uid="a")
    b = _finding(uid="b", line=20)
    _seed(run, [a, b])
    approval = approvals.request_approval(run)

    result = approvals.apply_decisions(run, approval.id, {a.fingerprint: "approve"})
    assert not result.is_resolved
    assert EventKind.APPROVAL_RESOLVED not in run.bus.kinds()
    assert run.manifest.status == RunStatus.PAUSED  # unchanged -- still awaiting b

    result2 = approvals.apply_decisions(run, approval.id, {b.fingerprint: "reject"})
    assert result2.is_resolved
    assert EventKind.APPROVAL_RESOLVED in run.bus.kinds()
    assert run.manifest.status == RunStatus.RUNNING


def test_apply_decisions_unknown_approval_id_raises(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    approvals.request_approval(run)

    with pytest.raises(ValueError, match="no such approval"):
        approvals.apply_decisions(run, "not-a-real-id", {f.fingerprint: "approve"})


def test_apply_decisions_is_idempotent_for_an_already_decided_fingerprint(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    approval = approvals.request_approval(run)

    approvals.apply_decisions(run, approval.id, {f.fingerprint: "approve"})
    # Re-posting the same decision must not raise (APPROVED has no self-transition) and must not
    # write a second finding.updated for it.
    updates_before = sum(1 for k, _ in run.bus.events if k == EventKind.FINDING_UPDATED)
    result = approvals.apply_decisions(run, approval.id, {f.fingerprint: "approve"})
    assert result.decisions[f.fingerprint] == "approve"
    updates_after = sum(1 for k, _ in run.bus.events if k == EventKind.FINDING_UPDATED)
    assert updates_after == updates_before  # already decided -- no re-transition attempted


def test_apply_decisions_ignores_fingerprint_not_in_pending(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    approval = approvals.request_approval(run)

    result = approvals.apply_decisions(run, approval.id, {"not-pending-fp": "approve"})
    assert result.decisions == {}


# ---------------------------------------------------------------- memory of the USER's decisions


def test_human_decisions_are_recorded(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    a = _finding(uid="a")
    b = _finding(uid="b", line=20)
    _seed(run, [a, b])
    _seed_redacted(run)
    approval = approvals.request_approval(run)
    fp_a, fp_b = sorted(approval.pending)

    approvals.apply_decisions(run, approval.id, {fp_a: "approve", fp_b: "reject"})

    kb = open_project_kb(run)
    assert kb.latest(fp_a).decision == "real"
    assert kb.latest(fp_b).decision == "not_a_bug"
    assert kb.latest(fp_b).code_hash is not None
    kb.close()


def test_auto_approve_is_not_recorded(tmp_path: Path) -> None:
    """--auto-approve-true-positives decisions are NEVER the USER's own decision -- callers must pass
    record_in_kb=False, and nothing is written to memory."""
    run = _FakeRun(tmp_path)
    a = _finding(uid="a")
    b = _finding(uid="b", line=20)
    _seed(run, [a, b])
    _seed_redacted(run)
    approval = approvals.request_approval(run)

    approvals.apply_decisions(run, approval.id, {}, all_true_positives=True, record_in_kb=False)

    kb = open_project_kb(run)
    assert kb.latest_all() == []
    kb.close()


def test_human_approve_all_is_recorded(tmp_path: Path) -> None:
    """all_true_positives=True with the default record_in_kb=True is still a human decision (the
    reviewer chose the shortcut) -- e.g. the dashboard's "approve all" button."""
    run = _FakeRun(tmp_path)
    a = _finding(uid="a")
    b = _finding(uid="b", line=20)
    _seed(run, [a, b])
    _seed_redacted(run)
    approval = approvals.request_approval(run)

    approvals.apply_decisions(run, approval.id, {}, all_true_positives=True)

    kb = open_project_kb(run)
    verdicts = kb.latest_all()
    assert {v.decision for v in verdicts} == {"real"}
    assert len(verdicts) == len(approval.pending)
    kb.close()


def test_kb_write_failure_does_not_break_approval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A KB write failure must never break the approval flow: the finding still transitions and
    apply_decisions still returns normally."""
    import sqlite3

    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    _seed_redacted(run)
    approval = approvals.request_approval(run)

    def _boom(_run: Any) -> Any:
        raise sqlite3.Error("disk full")

    monkeypatch.setattr(approvals, "open_project_kb", _boom)

    result = approvals.apply_decisions(run, approval.id, {f.fingerprint: "approve"})

    assert result.decisions[f.fingerprint] == "approve"
    final = approvals._load_all_findings(run)
    (updated,) = [x for x in final if x.id == "a"]
    assert updated.status == FindingStatus.APPROVED


def test_any_kb_error_after_resolution_leaves_approval_resolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """_record_verdicts runs AFTER approvals.json is written and the run is resumed, and swallows any
    exception -- not just OSError/sqlite3.Error."""
    run = _FakeRun(tmp_path)
    f = _finding(uid="a")
    _seed(run, [f])
    approval = approvals.request_approval(run)
    assert run.manifest.status == RunStatus.PAUSED

    seen_on_disk: list[bool] = []

    def _boom(_run: Any) -> Any:
        persisted = approvals.pending(run)
        seen_on_disk.append(persisted is not None and persisted.is_resolved and run.manifest.status == RunStatus.RUNNING)
        raise RuntimeError("unexpected KB bug")

    monkeypatch.setattr(approvals, "open_project_kb", _boom)

    result = approvals.apply_decisions(run, approval.id, {f.fingerprint: "reject"})

    assert result.is_resolved
    assert seen_on_disk == [True]  # already persisted + resumed when memory was attempted
    assert approvals.pending(run).is_resolved
    assert run.manifest.status == RunStatus.RUNNING


# ---------------------------------------------------------------- memory labels in the pending payload


def _with_kb(f: Finding, state: str, note: str = "") -> Finding:
    return f.model_copy(update={"extra": {**f.extra, "kb": {"state": state, "decided_at": "2026-09-01T10:00:00+00:00", "note": note}}})


def _seed_memory_mix(run: _FakeRun) -> tuple[Finding, Finding, Finding, Finding]:
    confirmed = _with_kb(_finding(uid="c", line=10), "confirmed", "real bug")
    changed = _with_kb(_finding(uid="d", line=20), "rejected_code_changed")
    plain = _finding(uid="p", line=30)
    hidden = _with_kb(_finding(uid="h", line=40, status=FindingStatus.REJECTED), "hidden", "bound param")
    _seed(run, [confirmed, changed, plain, hidden])
    return confirmed, changed, plain, hidden


def test_request_approval_carries_memory_labels_and_hidden_count(tmp_path: Path) -> None:
    run = _FakeRun(tmp_path)
    confirmed, changed, plain, hidden = _seed_memory_mix(run)

    approval = approvals.request_approval(run)

    assert hidden.fingerprint not in approval.pending
    assert approval.pending[confirmed.fingerprint].memory == {
        "state": "confirmed", "decided_at": "2026-09-01T10:00:00+00:00", "note": "real bug",
    }
    assert approval.pending[changed.fingerprint].memory["state"] == "rejected_code_changed"
    assert approval.pending[plain.fingerprint].memory is None
    assert approval.hidden == 1
    # persisted, and in the approval.requested event payload
    assert approvals.pending(run).pending[confirmed.fingerprint].memory["state"] == "confirmed"
    requested = [p for k, p in run.bus.events if k == EventKind.APPROVAL_REQUESTED]
    assert requested and requested[0]["hidden"] == 1


def test_cli_approve_still_pending_table_shows_memory_label_and_full_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from sastrike.cli import app
    from sastrike.orchestrator.run import Run

    run = _FakeRun(tmp_path)
    confirmed, changed, plain, _hidden = _seed_memory_mix(run)
    _seed_redacted(run)
    approvals.request_approval(run)
    monkeypatch.setattr(Run, "load", classmethod(lambda cls, *a, **k: run))
    monkeypatch.setenv("COLUMNS", "250")

    r = CliRunner().invoke(app, ["approve", run.run_id, "--fingerprint", plain.fingerprint, "--decision", "approve"])

    assert r.exit_code == 0, r.output
    assert "Still pending" in r.output
    assert confirmed.fingerprint in r.output and changed.fingerprint in r.output
    assert "confirmed by you on 2026-09-01" in r.output
    assert "you rejected this on 2026-09-01, but the code has changed since" in r.output
    assert "1 finding(s) hidden by memory" in r.output


# ---------------------------------------------------------------- canonical_by_fingerprint


def test_canonical_by_fingerprint_prefers_non_duplicate_record() -> None:
    canonical = _finding(uid="canon")
    dup = _finding(uid="dup2", duplicate_of=canonical.fingerprint)
    dup.fingerprint = canonical.fingerprint  # force the collision this helper is meant to resolve

    by_fp = approvals.canonical_by_fingerprint([dup, canonical])
    assert by_fp[canonical.fingerprint].id == "canon"


@pytest.mark.parametrize("decision,expected", [("approve", FindingStatus.APPROVED), ("reject", FindingStatus.REJECTED)])
def test_a_decision_applies_to_every_engines_record_of_the_same_bug(tmp_path: Path, decision, expected) -> None:
    """Two engines can each report the same bug: two records, one fingerprint. A decision is made on the
    bug, so both records must get it. Before, only one did, and the other engine's record stayed
    'validated' (so the report credited one engine and the results still showed a finding as open)."""
    run = _FakeRun(tmp_path)
    from_opengrep = _finding(uid="static")
    from_ai = from_opengrep.model_copy(update={"id": "ai", "engine": Engine.AI_SAST})
    other_bug = _finding(uid="other", line=99)
    _seed(run, [from_opengrep, from_ai, other_bug])
    approval = approvals.request_approval(run)
    assert set(approval.pending) == {from_opengrep.fingerprint, other_bug.fingerprint}

    approvals.apply_decisions(run, approval.id, {from_opengrep.fingerprint: decision})

    final = {f.id: f for f in approvals._load_all_findings(run)}
    assert final["static"].status == expected
    assert final["ai"].status == expected
    assert final["other"].status == FindingStatus.VALIDATED  # a different bug is untouched


def test_a_decision_is_recorded_in_memory_once_per_bug_not_once_per_record(tmp_path: Path, monkeypatch) -> None:
    run = _FakeRun(tmp_path)
    from_opengrep = _finding(uid="static")
    from_ai = from_opengrep.model_copy(update={"id": "ai", "engine": Engine.AI_SAST})
    _seed(run, [from_opengrep, from_ai])
    approval = approvals.request_approval(run)
    recorded: list[list[str]] = []
    monkeypatch.setattr(approvals, "_record_verdicts", lambda _run, decided: recorded.append([f.id for f in decided]))

    approvals.apply_decisions(run, approval.id, {from_opengrep.fingerprint: "approve"})

    assert len(recorded) == 1 and len(recorded[0]) == 1
