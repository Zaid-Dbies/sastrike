from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from sastrike.config import load_config
from sastrike.contracts.finding import Engine
from sastrike.engine.base import EngineContext
from sastrike.engine.opengrep.adapter import OpengrepAdapter
from sastrike.engine.opengrep.install import InstallError, ensure_binary
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import load_target
from sastrike.target.stack_detect import detect_stacks

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "src" / "sastrike" / "engine" / "schemas" / "sarif-schema-2.1.0.json"


@pytest.fixture(scope="module")
def opengrep_available():
    try:
        ensure_binary()
    except InstallError as exc:
        pytest.skip(f"opengrep unavailable: {exc}")


@pytest.fixture()
def ctx(tmp_path):
    sastrike_cfg, _, _ = load_config()
    target = load_target(FIXTURE)
    stacks = detect_stacks(target.root)
    aset = build_analysis_set(target, sastrike_cfg.analysis_set, stacks)
    run_dir = tmp_path / "run"
    out_dir = run_dir / "engines" / "opengrep"
    return EngineContext(
        run_id="test-run",
        target_root=target.root,
        run_dir=run_dir,
        out_dir=out_dir,
        cache_dir=tmp_path / "cache",
        aset=aset,
        files=aset.entries,
        stacks=stacks,
        config={"timeout_s": 120, "jobs": 2},
        docker={},
    )


def test_adapter_metadata():
    adapter = OpengrepAdapter()
    assert adapter.name == "opengrep"
    assert adapter.role == "scanner"
    assert adapter.stacks is None


def test_available_reports_version_or_reason():
    adapter = OpengrepAdapter()
    ok, info = adapter.available()
    assert isinstance(ok, bool)
    assert isinstance(info, str) and info


@pytest.mark.asyncio
async def test_run_against_sample_polyglot_produces_valid_sarif(opengrep_available, ctx):
    adapter = OpengrepAdapter()
    result = await adapter.run(ctx)

    assert result.run.engine == "opengrep" or result.run.engine == Engine.OPENGREP
    assert result.run.error is None, result.run.error
    assert result.run.exit_code in (0, 1)

    sarif_path = ctx.out_dir / "opengrep.sarif"
    assert sarif_path.exists()

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)

    # every finding's location must be a real file under target_root (path-safety of the SARIF import)
    for f in result.findings:
        assert (ctx.target_root / f.location.path).is_file()
        assert f.extra.get("view") == "original"
        assert f.status.value == "candidate"


@pytest.mark.asyncio
async def test_run_with_no_matching_files_returns_empty_result(tmp_path, opengrep_available):
    """An EngineContext whose files list has nothing in opengrep's languages must short-circuit
    without invoking the binary (0 findings, no error)."""
    sastrike_cfg, _, _ = load_config()
    target = load_target(FIXTURE)
    aset = build_analysis_set(target, sastrike_cfg.analysis_set, [])
    empty_files = [e for e in aset.entries if False]  # deliberately empty
    ctx = EngineContext(
        run_id="test-run-empty",
        target_root=target.root,
        run_dir=tmp_path / "run2",
        out_dir=tmp_path / "run2" / "engines" / "opengrep",
        cache_dir=tmp_path / "cache2",
        aset=aset,
        files=empty_files,
        stacks=[],
        config={},
        docker={},
    )
    adapter = OpengrepAdapter()
    result = await adapter.run(ctx)
    assert result.findings == []
    assert result.run.files_in_scope == 0
    assert result.run.error is None


# ------------------------------------------------------------------ adopted rules in kb/rules/<stack>


@pytest.mark.asyncio
async def test_run_passes_kb_rules_root_to_config_list(ctx, tmp_path, monkeypatch):
    """No binary is run: ensure_binary/ensure_rules are faked and build_config_list is captured (it
    returns [] so the adapter short-circuits with 'no rule configs resolved')."""
    from sastrike.engine.opengrep import adapter as adapter_module

    captured: dict = {}

    def fake_build(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(adapter_module, "ensure_binary", lambda: tmp_path / "fake-opengrep")
    monkeypatch.setattr(adapter_module, "ensure_rules", lambda: None)
    monkeypatch.setattr(adapter_module, "opengrep_version_string", lambda b: "fake")
    monkeypatch.setattr(adapter_module, "build_config_list", fake_build)

    result = await OpengrepAdapter().run(ctx)
    assert result.run.error == "no rule configs resolved"
    sastrike_cfg, _, _ = load_config()
    assert captured["kb_rules_root"] == sastrike_cfg.kb_path() / "rules"

    # an explicit engine-config value wins over the configured kb dir
    ctx.config["kb_rules_root"] = str(tmp_path / "kbr")
    await OpengrepAdapter().run(ctx)
    assert captured["kb_rules_root"] == tmp_path / "kbr"
