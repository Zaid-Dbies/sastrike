"""Tests for --max-parallel CLI option and estimate text."""
from __future__ import annotations

import re

from typer.testing import CliRunner

from sastrike.cli import app

runner = CliRunner()


def test_max_parallel_option_help():
    """--max-parallel appears in scan --help."""
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    # Strip ANSI codes since typer colors the output
    clean_output = re.sub(r'\x1b\[[0-9;]*m', '', result.output)
    assert "max-parallel" in clean_output.lower()


def test_max_parallel_overrides_cfg(tmp_path, monkeypatch):
    """--max-parallel N sets cfg.swarm_max_parallel before the run starts."""
    captured_cfg = {}

    async def fake_scan(path, *, budget, smoke, requested_mode, dry_run, yes,
                        no_dashboard, open_browser, keep_open,
                        auto_approve_true_positives=False, max_parallel=None, **_later_flags):
        # Record what max_parallel value arrived
        captured_cfg["max_parallel"] = max_parallel
        # Simulate dry_run exit
        raise SystemExit(0)

    import sastrike.cli as cli_mod
    monkeypatch.setattr(cli_mod, "_scan", fake_scan)

    runner.invoke(app, ["scan", str(tmp_path), "--max-parallel", "2", "--dry-run"])
    assert captured_cfg.get("max_parallel") == 2
