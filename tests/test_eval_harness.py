"""Tests for `sastrike.eval.harness`: TargetSpec/list_targets, RunRef/collect() dispatch, dedupe, and
`evaluate()` (scoring maths through the whole pipeline, matrix, pairwise diff, per-engine breakdown) —
plus a CLI smoke test for `sastrike eval`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sastrike.cli import app
from sastrike.eval.harness import (
    RunRef,
    TargetSpec,
    collect,
    dedupe_findings,
    evaluate,
    list_targets,
    load_target_spec,
)
from sastrike.eval.report_eval import render_markdown
from sastrike.eval.score import load_ground_truth, score

FIXTURES = Path(__file__).parent / "fixtures" / "eval"
MINI_GT = FIXTURES / "ground_truth_mini.yaml"
HELD_OUT_GT = FIXTURES / "ground_truth_held_out.yaml"
runner = CliRunner()


def _finding(
    *,
    category: str,
    path: str,
    start_line: int,
    end_line: int | None = None,
    engine: str = "ai-sast",
    flow: list | None = None,
    title: str = "finding",
    severity: str = "high",
) -> dict:
    return {
        "category": category,
        "location": {"path": path, "start_line": start_line, "end_line": end_line},
        "title": title,
        "severity": severity,
        "status": "approved",
        "engine": engine,
        "flow": flow or [],
    }


def _write_sastrike_run(tmp_path: Path, name: str, findings: list[dict]) -> Path:
    run_dir = tmp_path / name
    run_dir.mkdir(parents=True)
    lines = []
    for i, f in enumerate(findings):
        rec = {"id": f"f{i}", **f}
        lines.append(json.dumps(rec))
    (run_dir / "findings.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run_dir


# --------------------------------------------------------------------------------------------- targets


def test_list_targets_finds_ground_truth_yaml(tmp_path: Path) -> None:
    (tmp_path / "demo-target").mkdir()
    (tmp_path / "demo-target" / "GROUND-TRUTH.yaml").write_text(MINI_GT.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "not-a-target").mkdir()  # no GROUND-TRUTH.yaml -> excluded

    specs = list_targets(tmp_path)
    assert [s.name for s in specs] == ["demo-target"]
    assert specs[0].ground_truth.endswith("GROUND-TRUTH.yaml")


def test_list_targets_empty_dir_returns_empty(tmp_path: Path) -> None:
    assert list_targets(tmp_path / "does-not-exist") == []


def test_load_target_spec_unknown_name_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no targets/"):
        load_target_spec("nope", targets_dir=tmp_path)


def test_load_target_spec_found(tmp_path: Path) -> None:
    (tmp_path / "demo").mkdir()
    (tmp_path / "demo" / "GROUND-TRUTH.yaml").write_text(MINI_GT.read_text(encoding="utf-8"), encoding="utf-8")
    spec = load_target_spec("demo", targets_dir=tmp_path)
    assert spec.name == "demo"
    assert spec.notes == "eval harness/importer unit tests"


# --------------------------------------------------------------------------------------------- collect


def test_collect_unknown_kind_raises() -> None:
    with pytest.raises(ValueError, match="no importer registered"):
        collect(RunRef(label="x", kind="not-a-real-importer", findings_file="whatever"))


def test_collect_sastrike_requires_a_path() -> None:
    with pytest.raises(ValueError, match="requires run_dir or findings_file"):
        collect(RunRef(label="x", kind="sastrike"))


def test_collect_external_requires_a_path() -> None:
    with pytest.raises(ValueError, match="requires findings_file"):
        collect(RunRef(label="x", kind="sarif"))


def test_collect_sastrike_dispatches_to_import_sastrike(tmp_path: Path) -> None:
    run_dir = _write_sastrike_run(tmp_path, "run1", [_finding(category="sqli", path="src/app.py", start_line=10)])
    out = collect(RunRef(label="x", kind="sastrike", run_dir=str(run_dir)))
    assert len(out) == 1
    assert out[0]["category"] == "sqli"




# --------------------------------------------------------------------------------------------- dedupe


def test_dedupe_findings_collapses_same_root_cause() -> None:
    findings = [
        _finding(category="sqli", path="src/app.py", start_line=10, flow=[]),
        _finding(category="sqli", path="src/app.py", start_line=11, flow=[{"kind": "source"}]),  # richer flow
    ]
    canon, merged = dedupe_findings(findings)
    assert len(canon) == 1
    assert canon[0]["flow"]  # the richer-flow member was kept as canonical
    assert len(next(iter(merged.values()))) == 1  # both members share the same single engine ("ai-sast")


def test_dedupe_findings_keeps_different_categories_separate() -> None:
    findings = [
        _finding(category="sqli", path="src/app.py", start_line=10),
        _finding(category="xss", path="src/app.py", start_line=10),
    ]
    canon, _merged = dedupe_findings(findings)
    assert len(canon) == 2


def test_dedupe_findings_keeps_far_apart_lines_separate() -> None:
    findings = [
        _finding(category="sqli", path="src/app.py", start_line=10),
        _finding(category="sqli", path="src/app.py", start_line=200),
    ]
    canon, _merged = dedupe_findings(findings)
    assert len(canon) == 2


def test_dedupe_findings_uses_category_family_not_exact_string() -> None:
    # "crypto" and "weak-crypto" are the same family -> same root cause if co-located.
    findings = [
        _finding(category="crypto", path="src/app.py", start_line=10),
        _finding(category="weak-crypto", path="src/app.py", start_line=11),
    ]
    canon, _merged = dedupe_findings(findings)
    assert len(canon) == 1


def test_dedupe_findings_prefers_ai_sast_on_flow_tie() -> None:
    findings = [
        _finding(category="sqli", path="src/app.py", start_line=10, engine="opengrep", flow=[]),
        _finding(category="sqli", path="src/app.py", start_line=10, engine="ai-sast", flow=[]),
    ]
    canon, _merged = dedupe_findings(findings)
    assert len(canon) == 1
    assert canon[0]["engine"] == "ai-sast"


# --------------------------------------------------------------------------------------------- evaluate


def test_evaluate_scores_recall_precision_and_decoys(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_dir = _write_sastrike_run(
        tmp_path,
        "good-tool",
        [
            _finding(category="sqli", path="src/app.py", start_line=11),  # hits T-001 (vuln)
            _finding(category="idor", path="src/handlers.py", start_line=22),  # hits T-002 via also_accept
            _finding(category="sqli", path="src/app.py", start_line=31),  # hits T-003 (decoy) -> a false positive
        ],
    )
    report = evaluate([RunRef(label="Tool", kind="sastrike", run_dir=str(run_dir))], target)
    sc = report.scores["Tool"]
    assert sc.true_positives == 2
    assert sc.decoy_hits == 1
    assert sc.unmatched == 0
    assert sc.found_ids == {"T-001", "T-002"}
    assert sc.missed_ids == set()
    assert sc.recall == 1.0
    assert sc.precision_known == pytest.approx(2 / 3)


def test_evaluate_unmatched_findings_are_not_counted_as_decoys(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_dir = _write_sastrike_run(
        tmp_path, "tool", [_finding(category="ssrf", path="src/somewhere-else.py", start_line=999)]
    )
    report = evaluate([RunRef(label="Tool", kind="sastrike", run_dir=str(run_dir))], target)
    sc = report.scores["Tool"]
    assert sc.decoy_hits == 0
    assert sc.unmatched == 1
    assert len(report.unmatched["Tool"]) == 1


def test_evaluate_also_accept_location_counts(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_dir = _write_sastrike_run(
        tmp_path, "tool", [_finding(category="idor", path="src/handlers.py", start_line=23)]
    )
    report = evaluate([RunRef(label="Tool", kind="sastrike", run_dir=str(run_dir))], target)
    assert report.scores["Tool"].found_ids == {"T-002"}


def test_evaluate_dedupe_reduces_counts_but_not_recall(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_dir = _write_sastrike_run(
        tmp_path,
        "noisy-tool",
        [
            _finding(category="sqli", path="src/app.py", start_line=10),
            _finding(category="sqli", path="src/app.py", start_line=11),
            _finding(category="sqli", path="src/app.py", start_line=12),
        ],
    )
    ref = RunRef(label="Noisy", kind="sastrike", run_dir=str(run_dir))

    deduped = evaluate([ref], target, dedupe=True)
    assert deduped.raw_counts["Noisy"] == 3
    assert deduped.dedup_counts["Noisy"] == 1
    assert deduped.scores["Noisy"].recall == 0.5  # T-001 found, T-002 still missed

    raw = evaluate([ref], target, dedupe=False)
    assert raw.raw_counts["Noisy"] == 3
    assert raw.dedup_counts["Noisy"] == 3
    assert raw.scores["Noisy"].recall == 0.5  # dedupe changes counts, not which GT ids are found


def test_evaluate_matrix_has_one_row_per_vulnerable_entry(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_dir = _write_sastrike_run(tmp_path, "tool", [])
    report = evaluate([RunRef(label="Tool", kind="sastrike", run_dir=str(run_dir))], target)
    assert {row["id"] for row in report.matrix} == {"T-001", "T-002"}  # not T-003, which is a decoy
    assert all(row["Tool"] is False for row in report.matrix)


def test_evaluate_pairwise_diff(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_a = _write_sastrike_run(tmp_path, "a", [_finding(category="sqli", path="src/app.py", start_line=11)])
    run_b = _write_sastrike_run(tmp_path, "b", [_finding(category="idor", path="src/routes.py", start_line=5)])
    report = evaluate(
        [
            RunRef(label="A", kind="sastrike", run_dir=str(run_a)),
            RunRef(label="B", kind="sastrike", run_dir=str(run_b)),
        ],
        target,
    )
    d = report.diff[("A", "B")]
    assert d["both"] == []
    assert d["A_only"] == ["T-001"]
    assert d["B_only"] == ["T-002"]


def test_evaluate_per_engine_breakdown_only_for_sastrike_labels(tmp_path: Path) -> None:
    target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    run_dir = _write_sastrike_run(
        tmp_path,
        "mixed",
        [
            _finding(category="sqli", path="src/app.py", start_line=11, engine="ai-sast"),
            _finding(category="idor", path="src/routes.py", start_line=5, engine="opengrep"),
        ],
    )
    report = evaluate(
        [
            RunRef(label="Sastrike", kind="sastrike", run_dir=str(run_dir)),
            RunRef(
                label="OtherTool",
                kind="sarif",
                findings_file=str(FIXTURES / "sample.sarif.json"),
            ),
        ],
        target,
    )
    assert set(report.per_engine["Sastrike"]) == {"ai-sast", "opengrep"}
    assert report.per_engine["Sastrike"]["ai-sast"].found_ids == {"T-001"}
    assert report.per_engine["Sastrike"]["opengrep"].found_ids == {"T-002"}
    assert "OtherTool" not in report.per_engine  # not a Sastrike-native label


# --------------------------------------------------------------------------------------------- CLI




def test_cli_eval_unknown_target_errors() -> None:
    result = runner.invoke(app, ["eval", "definitely-not-a-real-target"])
    assert result.exit_code == 1








def test_ground_truth_mini_fixture_is_valid_yaml() -> None:
    data = yaml.safe_load(MINI_GT.read_text(encoding="utf-8"))
    assert data["summary"]["vulnerabilities"] == 2
    assert data["summary"]["decoys"] == 1


# --------------------------------------------------------------------------------------------- held-out


def test_entry_held_out_defaults_false_when_absent_from_yaml() -> None:
    entries = load_ground_truth(MINI_GT)
    assert all(e.held_out is False for e in entries)


def test_entry_held_out_parsed_true_from_yaml() -> None:
    entries = load_ground_truth(HELD_OUT_GT)
    by_id = {e.id: e for e in entries}
    assert by_id["H-001"].held_out is False
    assert by_id["H-002"].held_out is True
    assert by_id["H-003"].held_out is True
    assert by_id["H-004"].held_out is False  # decoy, not counted in held_out_recall either way


def test_score_held_out_recall_none_when_no_entry_is_held_out() -> None:
    entries = load_ground_truth(MINI_GT)
    findings = [_finding(category="sqli", path="src/app.py", start_line=11)]
    sc = score(findings, entries)
    assert sc.held_out_total == 0
    assert sc.held_out_found == 0
    assert sc.held_out_recall is None


def test_score_computes_held_out_recall_over_vulnerable_held_out_entries_only() -> None:
    entries = load_ground_truth(HELD_OUT_GT)
    findings = [
        _finding(category="sqli", path="src/app.py", start_line=11),  # H-001 (not held out)
        _finding(category="sqli", path="src/app.py", start_line=21),  # H-002 (held out, found)
        # H-003 (held out) is never reported -> missed.
    ]
    sc = score(findings, entries)
    assert sc.recall == pytest.approx(2 / 3)
    assert sc.held_out_total == 2  # H-002, H-003 -- H-004 is a decoy, excluded
    assert sc.held_out_found == 1  # H-002 only
    assert sc.held_out_recall == pytest.approx(0.5)


def test_render_markdown_prints_held_out_line_only_when_any_entry_is_held_out(tmp_path: Path) -> None:
    held_out_target = TargetSpec(name="mini-held-out", path=str(tmp_path), ground_truth=str(HELD_OUT_GT))
    run_dir = _write_sastrike_run(
        tmp_path,
        "tool",
        [
            _finding(category="sqli", path="src/app.py", start_line=11),
            _finding(category="sqli", path="src/app.py", start_line=21),
        ],
    )
    held_out_report = evaluate([RunRef(label="Tool", kind="sastrike", run_dir=str(run_dir))], held_out_target)
    md = render_markdown(held_out_report)
    assert "Held-out recall" in md
    assert "1/2" in md

    no_held_out_target = TargetSpec(name="mini", path=str(tmp_path), ground_truth=str(MINI_GT))
    no_held_out_report = evaluate([RunRef(label="Tool", kind="sastrike", run_dir=str(run_dir))], no_held_out_target)
    assert "Held-out recall" not in render_markdown(no_held_out_report)
