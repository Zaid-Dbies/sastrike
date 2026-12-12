"""Index health is measured (not fixed) — per-stack call resolution, sources, sinks, flows."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.codeindex import Reference, TaintNode
from sastrike.contracts.finding import Confidence, Location
from sastrike.engine.treesitter.adapter import TreeSitterAdapter
from sastrike.index.builder import build_index
from sastrike.index.db import CodeIndexDB
from sastrike.index.health import index_health, low_resolution_stacks, warn_if_low
from sastrike.orchestrator.bus import EventBus
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import Target
from sastrike.target.stack_detect import detect_stacks

LAB_LARAVEL = Path(__file__).parent.parent / "targets" / "lab-laravel"


class _Cfg:
    def __init__(self, runs: Path) -> None:
        self._runs = runs

    def runs_path(self) -> Path:
        return self._runs


class _Checkpoint:
    def is_done(self, unit: str) -> bool:
        return False

    def mark_done(self, unit: str) -> None:
        pass


class _Run:
    def __init__(self, run_dir: Path, root: Path) -> None:
        self.run_id = "health"
        self.run_dir = run_dir
        self.target = Target(root=root, name=root.name)
        self.bus = EventBus("health", run_dir)
        self.checkpoint = _Checkpoint()
        self.cfg = _Cfg(run_dir.parent)


@pytest.fixture(scope="module")
async def lab_index(tmp_path_factory):
    if not (LAB_LARAVEL / "routes").is_dir():
        pytest.skip("targets/lab-laravel not present")
    run_dir = tmp_path_factory.mktemp("health") / "run"
    run_dir.mkdir()
    cfg, _, _ = load_config()
    aset = build_analysis_set(Target(root=LAB_LARAVEL, name="lab-laravel"), cfg.analysis_set, detect_stacks(LAB_LARAVEL))
    engines_cfg = {"engines": {"treesitter": {"enabled": True}}, "slices": {"max_tokens": 60_000, "max_depth": 6}}
    await build_index(run=_Run(run_dir, LAB_LARAVEL), aset=aset, adapters=[TreeSitterAdapter()], engines_cfg=engines_cfg)
    return run_dir


async def test_lab_laravel_health_reports_php_resolution_and_warns(lab_index, caplog):
    db = CodeIndexDB(lab_index / "index.sqlite")
    try:
        health = index_health(db)
    finally:
        db.close()
    php = health["php-laravel"]
    assert set(php) == {"calls_total", "calls_resolved", "resolved_pct", "sources", "sinks", "flows"}
    assert php["calls_total"] > 0
    assert php["resolved_pct"] == round(100 * php["calls_resolved"] / php["calls_total"], 1)
    # Measured honestly: PHP call resolution is known to be near zero (fixing it is out of scope).
    assert php["resolved_pct"] < 30
    assert "php-laravel" in low_resolution_stacks(health)


async def test_engine_step_writes_index_health_into_coverage_json(lab_index):
    cov = json.loads((lab_index / "coverage.json").read_text())
    assert isinstance(cov["files"], list) and cov["files"]
    assert "php-laravel" in cov["index_health"]
    assert cov["index_health"]["php-laravel"]["calls_total"] > 0


def test_warn_if_low_logs_a_warning(caplog, capsys):
    health = {
        "php-laravel": {"calls_total": 10, "calls_resolved": 1, "resolved_pct": 10.0, "sources": 1, "sinks": 1, "flows": 0},
        "python-django": {"calls_total": 10, "calls_resolved": 9, "resolved_pct": 90.0, "sources": 0, "sinks": 0, "flows": 0},
        "js-node": {"calls_total": 0, "calls_resolved": 0, "resolved_pct": None, "sources": 0, "sinks": 0, "flows": 0},
    }
    with caplog.at_level(logging.WARNING):
        low = warn_if_low(health, run_id="r1")
    assert low == ["php-laravel"]
    captured = caplog.text + capsys.readouterr().out + capsys.readouterr().err
    assert "index.health.low_call_resolution" in captured


def test_counts_per_stack_from_the_tables(tmp_path):
    db = CodeIndexDB(tmp_path / "index.sqlite")
    try:
        db.upsert_files([("a.py", "python", "python-django", None, 1)])
        loc = Location(path="a.py", start_line=1)
        db.upsert_references([
            Reference(id="r1", kind="call", from_symbol_id=None, target_name="f", target_symbol_id="s1", location=loc),
            Reference(id="r2", kind="call", from_symbol_id=None, target_name="g", target_symbol_id=None, location=loc),
            Reference(id="r3", kind="import", from_symbol_id=None, target_name="os", target_symbol_id=None, location=loc),
        ])
        db.upsert_taint_nodes([
            TaintNode(id="t1", role="source", sub_kind="http_param", location=loc, symbol_id=None, snippet="x", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH),
            TaintNode(id="t2", role="sink", sub_kind="sql", location=loc, symbol_id=None, snippet="y", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH),
        ])
        health = index_health(db)
    finally:
        db.close()
    assert health == {
        "python-django": {"calls_total": 2, "calls_resolved": 1, "resolved_pct": 50.0, "sources": 1, "sinks": 1, "flows": 0},
    }


async def test_sastrike_coverage_prints_index_health(lab_index, monkeypatch):
    import re

    from typer.testing import CliRunner

    import sastrike.cli as cli_mod
    from sastrike.cli import app

    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(lab_index.parent)
    monkeypatch.setattr(cli_mod, "load_config", lambda *a, **k: (cfg, models_cfg, settings))
    result = CliRunner().invoke(app, ["coverage", lab_index.name])
    out = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert result.exit_code == 0, out
    assert "Index health" in out and "php-laravel" in out
    assert "calls resolved" in out  # the < 30% warning

    result = CliRunner().invoke(app, ["coverage", lab_index.name, "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["index_health"]["php-laravel"]["calls_total"] > 0
