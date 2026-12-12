"""`sastrike scan --no-audit`: skip the Auditor pass (the second GPT-5.5 pass). The SAST agent and the
validator still run; validated findings go straight to the human approval checkpoint. The flag is
stored on the manifest so `sastrike resume` honours it, and the estimate drops the auditor row."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sastrike.cli import app


def _make_run(tmp_path: Path, *, no_audit: bool):
    from sastrike.config import load_config
    from sastrike.orchestrator.run import Run
    from sastrike.target.loader import load_target

    root = tmp_path / "app"
    root.mkdir(parents=True, exist_ok=True)
    (root / "main.py").write_text("x = 1\n")
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    return Run.create(
        load_target(root), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, smoke=True, no_audit=no_audit
    )


def test_no_audit_is_stored_on_the_manifest_and_survives_load(tmp_path):
    from sastrike.orchestrator.run import Run

    run = _make_run(tmp_path, no_audit=True)
    assert json.loads((run.run_dir / "manifest.json").read_text())["no_audit"] is True
    assert Run.load(run.run_id, cfg=run.cfg, models_cfg=run.models_cfg, settings=run.settings).manifest.no_audit is True
    assert _make_run(tmp_path / "b", no_audit=False).manifest.no_audit is False


async def test_no_audit_skips_the_auditor_and_marks_the_phase_skipped(tmp_path, monkeypatch):
    from sastrike.orchestrator import loop as loop_mod

    run = _make_run(tmp_path, no_audit=True)
    run.settings.openai_api_key = "sk-test"  # reach the AI branch; every AI step below is stubbed
    calls: list[str] = []

    async def _noop(run, *a, **k):
        calls.append("ai")

    async def _audit(run, aset):
        raise AssertionError("auditor must not run with --no-audit")

    async def _approval(run, *, auto_approve):
        calls.append("approval")
        return True

    async def _report(run):
        calls.append("report")

    monkeypatch.setattr(loop_mod, "_step_ai_sast", _noop)
    monkeypatch.setattr(loop_mod, "_step_ai_validation", _noop)
    monkeypatch.setattr(loop_mod, "_step_audit", _audit)
    monkeypatch.setattr(loop_mod, "_step_approval", _approval)
    monkeypatch.setattr(loop_mod, "_step_report", _report)
    manifest = await loop_mod.execute(run, yes=True)

    assert manifest.status.value == "completed"
    assert calls == ["ai", "ai", "approval", "report"]
    events = [json.loads(l) for l in (run.run_dir / "events.jsonl").read_text().splitlines() if l.strip()]
    audit_done = [e for e in events if e.get("kind") == "phase.completed" and e["payload"].get("phase") == "audit"]
    assert audit_done and audit_done[-1]["payload"].get("skipped") is True
    assert audit_done[-1]["payload"].get("reason") == "--no-audit"


async def test_no_audit_drops_the_auditor_row_from_the_estimate(tmp_path):
    from sastrike.orchestrator import loop as loop_mod

    with_audit = _make_run(tmp_path / "a", no_audit=False)
    without = _make_run(tmp_path / "b", no_audit=True)
    aset_a = await loop_mod._step_analysis_set(with_audit)
    aset_b = await loop_mod._step_analysis_set(without)
    est_a = await loop_mod._step_estimate(with_audit, aset_a)
    est_b = await loop_mod._step_estimate(without, aset_b)

    assert any(r.agent == "auditor" for r in est_a.per_agent)
    assert not any(r.agent == "auditor" for r in est_b.per_agent)
    assert est_b.total_usd < est_a.total_usd
    assert est_b.subtotal_usd == pytest.approx(sum(r.usd for r in est_b.per_agent), abs=1e-4)
    assert any("no-audit" in line for line in est_b.explanation)


def test_cli_scan_accepts_no_audit_flag(tmp_path, monkeypatch):
    import sastrike.cli as cli_mod

    seen: dict = {}

    async def _fake_scan(path, **kw):
        seen.update(kw)

    monkeypatch.setattr(cli_mod, "_scan", _fake_scan)
    res = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-audit", "--no-dashboard"])
    assert res.exit_code == 0, res.output
    assert seen["no_audit"] is True


async def test_proceed_over_estimate_waives_only_the_upfront_gate(tmp_path, monkeypatch):
    """The estimate exceeds the cap: without the flag the run pauses before consent; with it the run
    proceeds (a warning event is logged) and the governor's hard cap still applies mid-run."""
    from sastrike.orchestrator import loop as loop_mod
    from sastrike.orchestrator.run import RunStatus

    run = _make_run(tmp_path, no_audit=True)
    run.manifest.budget_usd = 0.000001  # any estimate is over this
    run.save()

    m = await loop_mod.execute(run, yes=True)
    assert m.status == RunStatus.PAUSED

    run2 = _make_run(tmp_path / "second", no_audit=True)
    run2.manifest.budget_usd = 0.000001
    run2.save()
    m2 = await loop_mod.execute(run2, yes=True, proceed_over_estimate=True)
    assert m2.status == RunStatus.COMPLETED  # no API key -> AI phases skipped; engines run free
    events = [json.loads(l) for l in (run2.run_dir / "events.jsonl").read_text().splitlines() if l.strip()]
    warn = [e for e in events if e.get("kind") == "log" and "proceeding over estimate" in json.dumps(e)]
    assert warn


def test_cli_scan_accepts_proceed_over_estimate_flag(tmp_path, monkeypatch):
    import sastrike.cli as cli_mod

    seen: dict = {}

    async def _fake_scan(path, **kw):
        seen.update(kw)

    monkeypatch.setattr(cli_mod, "_scan", _fake_scan)
    res = CliRunner().invoke(app, ["scan", str(tmp_path), "--proceed-over-estimate", "--no-dashboard"])
    assert res.exit_code == 0, res.output
    assert seen["proceed_over_estimate"] is True
