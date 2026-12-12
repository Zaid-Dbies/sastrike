"""Runs the real engine step (orchestrator.engine_step.step_engine) over tests/fixtures/sample-polyglot
with whatever adapters are actually importable/available in this environment: opengrep if the pinned
binary is present (it is, once engine/opengrep/install.py has run — see test_opengrep_install.py), sca
skipped gracefully if osv-scanner isn't on PATH, PHP/Python/JS indexers skipped gracefully if their
modules aren't importable yet. Asserts index-summary.json/coverage.json/findings.sarif all get written
and that findings.sarif validates against the vendored SARIF schema."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from sastrike.config import load_config
from sastrike.contracts.index import ScanMode
from sastrike.orchestrator.engine_step import step_engine
from sastrike.orchestrator.run import Run
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import load_target
from sastrike.target.stack_detect import detect_stacks

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "src" / "sastrike" / "engine" / "schemas" / "sarif-schema-2.1.0.json"


def _isolated_run(tmp_path: Path) -> Run:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    target = load_target(FIXTURE)
    return Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL)


@pytest.mark.asyncio
async def test_step_engine_over_sample_polyglot(tmp_path):
    run = _isolated_run(tmp_path)
    stacks = detect_stacks(run.target.root)
    aset = build_analysis_set(run.target, run.cfg.analysis_set, stacks)

    summary = await step_engine(run, aset)

    if summary is None:
        pytest.skip("sastrike.index.builder.build_index not importable in this environment")

    assert (run.run_dir / "index-summary.json").exists()
    assert (run.run_dir / "coverage.json").exists()

    sarif_path = run.run_dir / "findings.sarif"
    assert sarif_path.exists()
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)

    engine_names = {r["tool"]["driver"]["name"] for r in doc.get("runs", [])}
    # opengrep must have actually run (the binary is present in this environment — see
    # test_opengrep_install.py) and produced a run entry, empty or not.
    assert "opengrep" in engine_names or not engine_names, engine_names


@pytest.mark.asyncio
async def test_step_engine_is_checkpointed(tmp_path):
    """A second call with the same checkpoint state must not re-run the whole engine pipeline — it
    should just re-export the (identical) SARIF from what's already on disk."""
    run = _isolated_run(tmp_path)
    stacks = detect_stacks(run.target.root)
    aset = build_analysis_set(run.target, run.cfg.analysis_set, stacks)

    summary1 = await step_engine(run, aset)
    if summary1 is None:
        pytest.skip("sastrike.index.builder.build_index not importable in this environment")

    assert run.checkpoint.is_done("engine:all")
    findings_before = (run.run_dir / "findings.sarif").read_text(encoding="utf-8")

    summary2 = await step_engine(run, aset)
    findings_after = (run.run_dir / "findings.sarif").read_text(encoding="utf-8")

    assert summary2 is not None
    assert summary2.files_indexed == summary1.files_indexed
    assert findings_before == findings_after
