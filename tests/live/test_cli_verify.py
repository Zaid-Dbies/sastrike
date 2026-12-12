"""Tests for `sastrike live verify` CLI.

Asserts:
- cost is shown before running (via the live-verify estimator, not the old n x $0.02 guess)
- declined confirm aborts without touching any real router/network
- accepted confirm calls _run_live_verify_impl and prints a summary

`live verify` loads the scan run itself (`Run.load`) and reuses its bus and
governor, so every run dir a test builds here needs a `manifest.json` -- not just `findings.jsonl`.
"""
from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sastrike.cli import app

runner = CliRunner()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_FINDING_TEMPLATE = {
    "schema_version": "1",
    "id": "01HQ0000000000000000000001",
    "fingerprint": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
    "fingerprint_loc": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567891",
    "engine": "bandit",
    "rule_id": "B101",
    "category": "assert-usage",
    "title": "Assert used",
    "description": "Test finding",
    "severity": "high",
    "confidence": "high",
    "location": {"path": "app.py", "start_line": 1},
    "snippet": "assert True",
    "run_id": "fake-run-001",
}


def _make_run_dir(tmp_path: Path, run_id: str, n_findings: int = 1) -> Path:
    """Create a minimal run dir with n findings in findings.jsonl, plus a manifest.json so
    `Run.load()` (used by `sastrike live verify`) can load it."""
    run_dir = tmp_path / "runs" / run_id
    run_dir.mkdir(parents=True)
    manifest = {
        "run_id": run_id,
        "target_root": str(tmp_path / "target"),
        "target_name": "target",
        "status": "paused",
        "budget_usd": 10.0,
        "smoke": False,
        "stacks": [],
        "models": {},
        "phase": None,
        "mode": "full",
        "baseline_run_id": None,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with (run_dir / "findings.jsonl").open("w") as fh:
        for i in range(n_findings):
            f = dict(_FINDING_TEMPLATE)
            f["id"] = f"01HQ000000000000000000{i:04d}"
            fp = "a" * 63 + str(i)
            f["fingerprint"] = fp
            f["fingerprint_loc"] = fp[:-1] + "x"
            fh.write(json.dumps(f) + "\n")
    return run_dir


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_verify_shows_cost_and_aborts_on_decline(tmp_path, monkeypatch):
    """Cost line must appear; declining the confirm must abort (exit_code != 0)."""
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))

    # Register target
    runner.invoke(app, ["live", "add", "lab", "--url", "http://127.0.0.1:8000", "--kind", "local"])

    # Create a fake run with 2 findings
    run_dir = _make_run_dir(tmp_path, "fake-run-001", n_findings=2)

    # Stub _run_live_verify_impl so no real router/network is touched
    async def _fake_impl(*a, **k):
        return {}

    monkeypatch.setattr("sastrike.cli._run_live_verify_impl", _fake_impl, raising=False)

    # Invoke with declined confirm ("n")
    r = runner.invoke(
        app,
        ["live", "verify", "lab", "--run", str(run_dir)],
        input="n\n",
    )

    # Cost must appear in output
    assert "$" in r.output, f"Expected cost in output, got:\n{r.output}"
    assert "2" in r.output, f"Expected finding count in output, got:\n{r.output}"

    # Declined confirm should abort (non-zero exit)
    assert r.exit_code != 0, f"Expected non-zero exit on abort, got {r.exit_code}; output:\n{r.output}"


def test_verify_yes_flag_skips_confirm_and_prints_summary(tmp_path, monkeypatch):
    """--yes bypasses confirm; summary line must appear after a successful run."""
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))

    runner.invoke(app, ["live", "add", "lab", "--url", "http://127.0.0.1:8000", "--kind", "local"])
    run_dir = _make_run_dir(tmp_path, "fake-run-002", n_findings=1)

    fp = "a" * 63 + "0"

    async def _fake_impl(target, findings, run, *, pause):
        from sastrike.contracts.finding import Confidence
        from sastrike.live.verify_schemas import LiveVerdict

        return {
            fp: LiveVerdict(verdict="real", reason="x", proof_step_index=0, confidence=Confidence.HIGH)
        }

    monkeypatch.setattr("sastrike.cli._run_live_verify_impl", _fake_impl, raising=False)

    r = runner.invoke(
        app,
        ["live", "verify", "lab", "--run", str(run_dir), "--yes"],
    )

    assert r.exit_code == 0, f"Expected exit 0, got {r.exit_code}; output:\n{r.output}"
    assert "findings:" in r.output, f"Expected summary line, got:\n{r.output}"
    assert "real" in r.output


def test_live_verify_agent_constructs_with_real_router_from_shipped_models_yaml(tmp_path):
    """Both tests above monkeypatch _run_live_verify_impl wholesale,
    so LiveVerifyAgent(..., router=run.router) -> Agent.__init__ -> router.config_for("live-verify")
    is never exercised with a REAL ModelRouter. That call raised ConfigError before models.yaml
    gained a live-verify entry (a bug the live-verify estimator work revealed
    and fixed). This test builds a real ModelRouter from the SHIPPED config/models.yaml (no
    synthetic ModelsConfig, no network -- ModelRouter never builds a backend until complete()/
    complete_with_tools() is called, which this test never does) and asserts construction succeeds.
    It fails if the live-verify entry is ever removed from models.yaml."""
    from sastrike.config import load_config
    from sastrike.governor.budget import BudgetGovernor
    from sastrike.governor.telemetry import Telemetry
    from sastrike.live.verify import LiveVerifyAgent
    from sastrike.orchestrator.bus import EventBus
    from sastrike.router.router import ModelRouter

    cfg, models_cfg, settings = load_config()
    run_dir = tmp_path / "runs" / "construct-check"
    bus = EventBus("construct-check", run_dir)
    telemetry = Telemetry(run_dir)
    governor = BudgetGovernor(10.0, cfg.budget.warn_at_fraction, bus, "construct-check")
    router = ModelRouter(models_cfg, settings, telemetry, governor, bus=bus, redaction_cfg=cfg.redaction)

    agent = LiveVerifyAgent("live-verify", "Live Verify", bus=bus, router=router)

    assert agent.model == models_cfg.agents["live-verify"].model
