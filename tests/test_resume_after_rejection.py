"""The Auditor used to checkpoint by batch POSITION
(`audit:{i}` over `batch_clusters(cluster_findings(findings))`). `cluster_findings` drops REJECTED
findings, so a false_positive verdict in batch 0 followed by a budget pause shifted every later batch on
resume: one cluster was never audited (and passed on as VALIDATED) while others could be billed twice.

This drives the real `run_auditor` with a fake auditor (no model, no network) that rejects the first
cluster of batch 0, then raises BudgetPaused on batch 1; resumes; and asserts every cluster was audited
exactly once."""

from __future__ import annotations

import functools
from pathlib import Path

import pytest

from sastrike.agents import auditor_runner
from sastrike.agents.auditor import AuditorAgent, batch_clusters
from sastrike.agents.clusters import Cluster
from sastrike.agents.schemas import AuditResult, AuditVerdict
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.governor.budget import BudgetPaused
from sastrike.orchestrator.checkpoint import Checkpoint


class _Bus:
    def emit(self, kind, *, agent: str | None = None, **payload) -> None:
        pass


class _Run:
    def __init__(self, run_dir: Path) -> None:
        self.run_id = "run-resume"
        self.run_dir = run_dir
        self.bus = _Bus()
        self.router = None
        self.checkpoint = Checkpoint.load_or_create(run_dir / "checkpoint.json", self.run_id)

    def save_checkpoint(self) -> None:
        self.checkpoint.save(self.run_dir / "checkpoint.json")


def _finding(i: int) -> Finding:
    path = "app/Http/Controllers/UserController.php"
    line = (i + 1) * 20  # 20 lines apart: each finding is its own cluster (7-line window buckets)
    snippet = f"DB::select($q{i});"
    fp, fp_loc = compute_fingerprints(
        category="sqli", cwe="CWE-89", path=path, symbol=None, snippet=snippet, start_line=line
    )
    return Finding(
        id=f"f{i}", fingerprint=fp, fingerprint_loc=fp_loc, engine=Engine.OPENGREP, rule_id="rule.sqli",
        category="sqli", title="SQL injection", description="tainted concat", cwe="CWE-89",
        severity=Severity.HIGH, confidence=Confidence.MEDIUM,
        location=Location(path=path, start_line=line), snippet=snippet,
        status=FindingStatus.VALIDATED, run_id="run-resume",
    )


def _verdict(c: Cluster, kind: str) -> AuditVerdict:
    return AuditVerdict(
        cluster_id=c.id, verdict=kind, confidence=Confidence.HIGH,
        canonical_fingerprint=c.canonical.fingerprint, severity=Severity.HIGH, reasoning="fake",
    )


@pytest.mark.asyncio
async def test_resume_after_rejection_audits_every_cluster_exactly_once(tmp_path: Path, monkeypatch) -> None:
    run_dir = tmp_path / "run"
    (run_dir / "redacted").mkdir(parents=True)
    findings = [_finding(i) for i in range(6)]
    (run_dir / "findings.jsonl").write_text("".join(f.model_dump_json() + "\n" for f in findings), encoding="utf-8")

    # Two clusters per batch so six clusters make three batches (production sizing is unchanged).
    monkeypatch.setattr(auditor_runner, "batch_clusters", functools.partial(batch_clusters, max_per_batch=2))
    monkeypatch.setattr(auditor_runner, "build_tools", lambda *a, **k: [])

    audited: list[str] = []  # every cluster id the (fake) model was billed for
    state = {"calls": 0, "pause_on_call": 2}

    async def fake_audit(self, clusters, db, redacted_root, *, tools=None, cache_key=None) -> AuditResult:
        state["calls"] += 1
        if state["calls"] == state["pause_on_call"]:
            raise BudgetPaused(spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0, requested_usd=0.1, agent="auditor", phase="audit")
        audited.extend(c.id for c in clusters)
        verdicts = []
        for c in clusters:
            rejected = c.canonical.id == "f0"  # first cluster of batch 0 is a false positive
            verdicts.append(_verdict(c, "false_positive" if rejected else "true_positive"))
        return AuditResult(verdicts=verdicts)

    monkeypatch.setattr(AuditorAgent, "audit", fake_audit)

    # First run: batch 0 audited (one rejection), batch 1 hits the budget.
    with pytest.raises(BudgetPaused):
        await auditor_runner.run_auditor(_Run(run_dir), db=None, aset=None)

    # Resume: fresh Run object loading the checkpoint from disk, no more pausing.
    state["pause_on_call"] = -1
    result = await auditor_runner.run_auditor(_Run(run_dir), db=None, aset=None)

    all_cluster_ids = [c.id for c in auditor_runner.cluster_findings(findings)]
    assert len(all_cluster_ids) == 6
    for cid in all_cluster_ids:
        assert audited.count(cid) == 1, f"cluster {cid[:8]} audited {audited.count(cid)} times"
    assert sorted(audited) == sorted(all_cluster_ids)

    by_id = {f.id: f for f in result}
    assert by_id["f0"].status == FindingStatus.REJECTED
    assert all(by_id[f"f{i}"].status == FindingStatus.VALIDATED for i in range(1, 6))
