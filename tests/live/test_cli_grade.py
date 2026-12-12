"""Tests for `sastrike live grade` CLI command."""
from __future__ import annotations

import json

import yaml
from typer.testing import CliRunner

from sastrike.cli import app

runner = CliRunner()

# Minimal real-format answer key (needs category, file, lines)
ANSWER_KEY = [
    {
        "id": "LAB-001",
        "is_vulnerable": True,
        "category": "sqli",
        "file": "app/Controller.php",
        "lines": [37, 39],
    },
    {
        "id": "LAB-002",
        "is_vulnerable": False,
        "category": "xss",
        "file": "app/Safe.php",
        "lines": [1, 5],
    },
]

# A finding that location-matches LAB-001
FINDING_001 = {
    "fingerprint": "fp001abc",
    "id": "fp001abc",
    "location": {"path": "app/Controller.php", "start_line": 37, "end_line": 39},
    "category": "sqli",
    "engine": "opengrep",
    "rule_id": "php.sqli",
    "title": "SQLi",
    "severity": "high",
    "confidence": "high",
    "message": "test",
}


def test_live_grade_prints_summary(tmp_path, monkeypatch):
    """Grade command reads verdicts, scores them and prints a summary."""
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))

    # Create GROUND-TRUTH.yaml inside the code_path directory
    gt_path = tmp_path / "GROUND-TRUTH.yaml"
    gt_path.write_text(yaml.safe_dump({"entries": ANSWER_KEY}))

    # Register target with code_path so grade command finds the answer key
    runner.invoke(app, [
        "live", "add", "lab",
        "--url", "http://127.0.0.1:8080",
        "--kind", "local",
        "--code", str(tmp_path),
    ])

    # Create run dir with findings.jsonl (fingerprint-based) and verdict files
    run_dir = tmp_path / "run-001"
    live_dir = run_dir / "live"
    live_dir.mkdir(parents=True)

    # findings.jsonl — LAB-001 matching finding
    (run_dir / "findings.jsonl").write_text(json.dumps(FINDING_001) + "\n")
    # verdict file named by fingerprint
    (live_dir / "fp001abc.json").write_text(json.dumps({"verdict": "real", "reason": "matched"}))

    import sastrike.cli as cli_mod
    monkeypatch.setattr(cli_mod, "_find_latest_run_dir", lambda *a, **k: run_dir)

    r = runner.invoke(app, ["live", "grade", "lab"])
    assert r.exit_code == 0, r.output
    assert "proven" in r.output.lower()
    assert "1" in r.output  # 1 proven


def test_live_grade_no_run_dir_errors(tmp_path, monkeypatch):
    """Grade command exits with error when no run exists."""
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))

    runner.invoke(app, ["live", "add", "norun", "--url", "http://127.0.0.1:8080", "--kind", "local"])

    import sastrike.cli as cli_mod
    monkeypatch.setattr(cli_mod, "_find_latest_run_dir", lambda *a, **k: None)

    r = runner.invoke(app, ["live", "grade", "norun"])
    assert r.exit_code != 0


def test_live_grade_unknown_target_errors(tmp_path, monkeypatch):
    """Grade command exits with error when target does not exist."""
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))

    r = runner.invoke(app, ["live", "grade", "does-not-exist"])
    assert r.exit_code != 0
