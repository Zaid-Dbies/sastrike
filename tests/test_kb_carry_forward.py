"""Project memory x INCREMENTAL carry-forward: a baseline finding the user rejected must still go
through memory when it is copied forward (orchestrator/loop.py `_step_carry_forward` +
kb/filter.py `reconcile_carried_rejections`) -- hidden again while the verdict stands on unchanged code,
re-opened for review once the verdict is forgotten or can't be matched. No network, no model calls."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from sastrike.config import load_config
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.contracts.index import ScanMode
from sastrike.kb.codehash import finding_code_hash
from sastrike.kb.store import ProjectKB, Verdict, open_project_kb, project_kb_path
from sastrike.orchestrator import approvals
from sastrike.orchestrator import loop as loop_mod
from sastrike.orchestrator.run import Run
from sastrike.target.loader import load_target

PATH = "app/x.php"
LINE = 10
BASELINE_ID = "baseline-run"


def _target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    (root / "app").mkdir(parents=True)
    (root / PATH).write_text("<?php\n" + "\n".join(f"$v{i} = {i};" for i in range(2, 21)) + "\n", encoding="utf-8")
    return root


def _rejected_finding(*, note: str = "human decision: reject", kb_state: str | None = None) -> Finding:
    snippet = "$v10 = 10;"
    fp, fp_loc = compute_fingerprints(category="sqli", cwe="CWE-89", path=PATH, symbol=None, snippet=snippet, start_line=LINE)
    extra: dict = {"audit_verdict": "true_positive"}
    if kb_state:
        extra["kb"] = {"state": kb_state, "decided_at": "2026-01-01T00:00:00+00:00", "note": ""}
    return Finding(
        id="baseline-f1", fingerprint=fp, fingerprint_loc=fp_loc, engine=Engine.OPENGREP, rule_id="r1",
        category="sqli", title="SQLi", description="d", severity=Severity.HIGH, confidence=Confidence.HIGH,
        location=Location(path=PATH, start_line=LINE), snippet=snippet, status=FindingStatus.REJECTED,
        validation_note=note, run_id=BASELINE_ID, extra=extra,
    )


def _new_run(tmp_path: Path, root: Path) -> Run:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.notifications.macos = False
    return Run.create(
        load_target(root), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=1.0,
        mode=ScanMode.INCREMENTAL, baseline_run_id=BASELINE_ID,
    )


def _seed_baseline(run: Run, f: Finding, *, decisions: dict | None = None) -> None:
    bdir = run.cfg.runs_path() / BASELINE_ID
    bdir.mkdir(parents=True, exist_ok=True)
    (bdir / "findings.jsonl").write_text(f.model_dump_json() + "\n", encoding="utf-8")
    if decisions is not None:
        (bdir / "approvals.json").write_text(json.dumps({"id": "a1", "run_id": BASELINE_ID, "decisions": decisions}))


def _aset() -> SimpleNamespace:
    return SimpleNamespace(
        mode=ScanMode.INCREMENTAL, baseline_run_id=BASELINE_ID,
        entries=[SimpleNamespace(path=PATH, changed=False, included=True)],
    )


def _record(run: Run, f: Finding, *, code_hash: str | None) -> None:
    kb = open_project_kb(run)
    kb.record(Verdict(
        fingerprint=f.fingerprint, rule_id=f.rule_id, category=f.category, engine="opengrep", path=PATH,
        start_line=LINE, decision="not_a_bug", note="framework escapes it", code_hash=code_hash,
        run_id=BASELINE_ID, decided_at=datetime(2026, 1, 1, tzinfo=UTC),
    ))
    kb.close()


def _carried(run: Run) -> Finding:
    [f] = loop_mod._current_findings(run)
    assert f.extra["carried_forward"] is True
    return f


@pytest.mark.asyncio
async def test_carried_user_rejection_is_hidden_then_reopened_after_forget(tmp_path: Path) -> None:
    root = _target(tmp_path)
    baseline_f = _rejected_finding()

    # Run A: the user's "not a bug" verdict stands, code unchanged -> carried HIDDEN (not "Rejected").
    run_a = _new_run(tmp_path, root)
    _seed_baseline(run_a, baseline_f, decisions={baseline_f.fingerprint: "reject"})
    _record(run_a, baseline_f, code_hash=finding_code_hash(run_a, PATH, LINE, None))
    await loop_mod._step_carry_forward(run_a, _aset())
    fa = _carried(run_a)
    assert fa.status == FindingStatus.REJECTED
    assert fa.extra["kb"]["state"] == "hidden"
    assert fa.extra["kb"]["note"] == "framework escapes it"

    # `kb forget` -> Run B: the carried finding is re-opened and reaches the approval step unlabelled.
    kb = ProjectKB.open(project_kb_path(run_a.cfg.kb_path(), run_a.target.name, Path(run_a.target.root)))
    assert kb.forget(baseline_f.fingerprint) == 1
    kb.close()

    run_b = _new_run(tmp_path, root)
    await loop_mod._step_carry_forward(run_b, _aset())
    fb = _carried(run_b)
    assert fb.status == FindingStatus.VALIDATED
    assert "kb" not in fb.extra

    assert await loop_mod._step_approval(run_b, auto_approve=False) is False
    approval = approvals.pending(run_b)
    assert approval is not None and baseline_f.fingerprint in approval.pending
    assert approval.pending[baseline_f.fingerprint].memory is None  # forgotten: shown as new, unlabelled


@pytest.mark.asyncio
async def test_carried_rejection_with_changed_hash_is_reopened_and_labelled(tmp_path: Path) -> None:
    root = _target(tmp_path)
    baseline_f = _rejected_finding()
    run = _new_run(tmp_path, root)
    _seed_baseline(run, baseline_f, decisions={baseline_f.fingerprint: "reject"})
    _record(run, baseline_f, code_hash="0" * 64)  # decided on different code

    await loop_mod._step_carry_forward(run, _aset())
    f = _carried(run)
    assert f.status == FindingStatus.VALIDATED

    assert await loop_mod._step_approval(run, auto_approve=False) is False
    [labelled] = [x for x in loop_mod._current_findings(run) if x.fingerprint == baseline_f.fingerprint]
    assert labelled.extra["kb"]["state"] == "rejected_code_changed"


@pytest.mark.asyncio
async def test_carried_hidden_marker_is_rechecked_even_without_baseline_approvals(tmp_path: Path) -> None:
    """A baseline finding that memory itself hid (no approvals.json decision in the baseline run) is a
    user rejection too: with an unverifiable stored hash it is re-opened, never silently kept hidden."""
    root = _target(tmp_path)
    baseline_f = _rejected_finding(note="hidden: you rejected this on 2026-01-01", kb_state="hidden")
    run = _new_run(tmp_path, root)
    _seed_baseline(run, baseline_f)
    _record(run, baseline_f, code_hash=None)

    await loop_mod._step_carry_forward(run, _aset())
    assert _carried(run).status == FindingStatus.VALIDATED


@pytest.mark.asyncio
async def test_carry_forward_without_kb_file_keeps_todays_behaviour(tmp_path: Path) -> None:
    root = _target(tmp_path)
    baseline_f = _rejected_finding()
    run = _new_run(tmp_path, root)
    _seed_baseline(run, baseline_f, decisions={baseline_f.fingerprint: "reject"})

    await loop_mod._step_carry_forward(run, _aset())
    f = _carried(run)
    assert f.status == FindingStatus.REJECTED
    assert "kb" not in f.extra
    assert not (tmp_path / "kb").exists()  # read path never creates KB files


@pytest.mark.asyncio
async def test_auditor_only_rejection_is_not_reopened(tmp_path: Path) -> None:
    root = _target(tmp_path)
    baseline_f = _rejected_finding(note="auditor: false positive")
    run = _new_run(tmp_path, root)
    _seed_baseline(run, baseline_f)
    _record(run, baseline_f, code_hash="0" * 64)

    await loop_mod._step_carry_forward(run, _aset())
    assert _carried(run).status == FindingStatus.REJECTED
