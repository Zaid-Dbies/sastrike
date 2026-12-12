"""Renders `runs/<run_id>/compare/REPORT.md` for `sastrike.eval.model_compare`: a per-model summary
table, a per-ground-truth-entry matrix (which model found which bug), and a per-model unmatched-findings
list for hand triage. Pure functions over finding dicts / `sastrike.eval.score.Entry` — no I/O beyond
`load_ground_truth`, so the scoring/matrix logic is unit-testable without a run directory or the network.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sastrike.eval.score import Entry, Score, load_ground_truth, matches, score

# Category families a human would call "multi-step" (need to reason about a MISSING guard/policy across
# route + handler, not just pattern-match a sink) vs "pattern-like" (a recognizable bad-sink shape).
MULTI_STEP_CATEGORIES = {"idor", "broken-access-control", "missing-auth", "authz", "access-control", "reset-token"}
PATTERN_CATEGORIES = {"sqli", "nosql", "xss", "xss-stored", "xss-reflected", "command-injection", "shell"}


def in_scope_entries(entries: list[Entry], file_scope: set[str]) -> list[Entry]:
    """Ground-truth entries whose `file` (or any `also_accept` file) falls inside `file_scope` — the
    files actually reachable from the slices being compared. Entries about files never in scope would
    otherwise unfairly penalize recall (the model never had a chance to see them)."""
    out = []
    for e in entries:
        files = {e.file} | {f for f, _ in e.also_accept}
        if files & file_scope:
            out.append(e)
    return out


def classify_findings(
    findings: list[dict[str, Any]], entries: list[Entry], *, slack: int = 3
) -> tuple[list[dict], list[dict], list[dict], set[str]]:
    """Same matching semantics as `sastrike.eval.score.score()`, but also returns the actual finding
    dicts in each bucket (true-positive / decoy-hit / unmatched) — `score()` only returns counts and
    ground-truth ids, which is not enough to list unmatched findings for hand triage."""
    vulns = [e for e in entries if e.is_vulnerable]
    decoys = [e for e in entries if not e.is_vulnerable]
    tp: list[dict] = []
    decoy_hits: list[dict] = []
    unmatched: list[dict] = []
    found_ids: set[str] = set()
    for f in findings:
        hit_v = [e for e in vulns if matches(f, e, slack=slack)]
        if hit_v:
            tp.append(f)
            found_ids.update(e.id for e in hit_v)
            continue
        if any(matches(f, e, slack=slack) for e in decoys):
            decoy_hits.append(f)
            continue
        unmatched.append(f)
    return tp, decoy_hits, unmatched, found_ids


def build_matrix(entries: list[Entry], found_ids_by_model: dict[str, set[str]]) -> list[dict[str, Any]]:
    """One row per in-scope VULNERABLE ground-truth entry, one ✓/✗ column per model."""
    vulns = sorted((e for e in entries if e.is_vulnerable), key=lambda e: e.id)
    rows = []
    for e in vulns:
        row: dict[str, Any] = {
            "id": e.id, "title": e.title, "category": e.category,
            "file": e.file, "lines": list(e.lines),
        }
        for model, found in found_ids_by_model.items():
            row[model] = e.id in found
        rows.append(row)
    return rows


def _fmt_pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _finding_line(f: dict[str, Any]) -> str:
    loc = f.get("location", {})
    path = loc.get("path", "?")
    line = loc.get("start_line", "?")
    title = f.get("title", "(no title)")
    category = f.get("category", "?")
    severity = f.get("severity", "?")
    status = f.get("status", "?")
    return f"- **{title}** [{category}/{severity}, {status}] — `{path}:{line}`"


def _summary_row(model: str, findings: list[dict], sc: Score, summary: dict[str, Any] | None) -> str:
    spend = (summary or {}).get("spend_usd", 0.0) or 0.0
    n = len(findings)
    per_finding = f"${spend / n:.4f}" if n else "-"
    wall_clock = (summary or {}).get("wall_clock_s")
    wall_clock_s = f"{wall_clock:.1f}s" if isinstance(wall_clock, int | float) else "-"
    reused = (summary or {}).get("reused")
    spend_s = "reused (not re-run)" if reused else f"${spend:.4f}"
    per_finding_s = "-" if reused else per_finding
    wall_clock_s = "-" if reused else wall_clock_s
    return (
        f"| {model} | {sc.findings} | {sc.true_positives} | {sc.decoy_hits} | {sc.unmatched} | "
        f"{sc.true_positives}/{len(sc.found_ids) + len(sc.missed_ids)} ({_fmt_pct(sc.recall)}) | "
        f"{_fmt_pct(sc.precision_known)} | {spend_s} | {per_finding_s} | {wall_clock_s} |"
    )


def build_report(
    *,
    run_id: str,
    gt_path: Path,
    file_scope: set[str],
    model_order: list[str],
    model_findings: dict[str, list[dict[str, Any]]],
    model_summaries: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Builds the full REPORT.md text. `model_findings` maps model label -> its (non-dropped)
    findings; `model_summaries` maps model label -> its `summary.json`-shaped dict (spend/tokens/
    wall-clock/tool_calls), when available (the reused baseline has none)."""
    entries = load_ground_truth(gt_path)
    in_scope = in_scope_entries(entries, file_scope)
    n_vuln_total = sum(1 for e in entries if e.is_vulnerable)
    n_vuln_scope = sum(1 for e in in_scope if e.is_vulnerable)

    scores: dict[str, Score] = {}
    unmatched_by_model: dict[str, list[dict]] = {}
    found_ids_by_model: dict[str, set[str]] = {}
    for model in model_order:
        findings = model_findings.get(model, [])
        sc = score(findings, in_scope, engine=model)
        scores[model] = sc
        found_ids_by_model[model] = sc.found_ids
        _tp, _decoy, unmatched, _found = classify_findings(findings, in_scope)
        unmatched_by_model[model] = unmatched

    matrix = build_matrix(in_scope, found_ids_by_model)

    lines: list[str] = []
    lines.append(f"# Model comparison — run `{run_id}`")
    lines.append("")
    lines.append(f"Ground truth: `{gt_path}` ({len(entries)} entries, {n_vuln_total} vulnerable).")
    lines.append(
        f"Scope: **{len(file_scope)} files** were placed in the AI's context across the compared slices; "
        f"**{len(in_scope)} ground-truth entries** ({n_vuln_scope} vulnerable) fall inside that scope and "
        "are the only ones scored below (entries outside these slices' files are excluded from recall — "
        "the model never had a chance to see them)."
    )
    lines.append("")
    lines.append("Files in scope:")
    for path in sorted(file_scope):
        lines.append(f"- `{path}`")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(
        "| Model | Findings | On-vuln (TP) | Decoy hits | Unmatched | Recall (found/total) | "
        "Precision(known) | Spend | $/finding | Wall-clock |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for model in model_order:
        findings = model_findings.get(model, [])
        summary = (model_summaries or {}).get(model)
        lines.append(_summary_row(model, findings, scores[model], summary))
    lines.append("")

    lines.append("## Per-bug matrix")
    lines.append("")
    lines.append(f"({n_vuln_scope} vulnerable ground-truth entries reachable from the compared slices)")
    lines.append("")
    header = "| id | category | title | " + " | ".join(model_order) + " |"
    sep = "|---|---|---|" + "|".join(["---"] * len(model_order)) + "|"
    lines.append(header)
    lines.append(sep)
    for row in matrix:
        marks = " | ".join("✓" if row[m] else "✗" for m in model_order)
        lines.append(f"| {row['id']} | {row['category']} | {row['title']} | {marks} |")
    lines.append("")

    lines.append("## Unmatched findings (triage by hand)")
    lines.append("")
    for model in model_order:
        unmatched = unmatched_by_model.get(model, [])
        lines.append(f"### {model} ({len(unmatched)} unmatched)")
        lines.append("")
        if not unmatched:
            lines.append("(none)")
        else:
            for f in unmatched:
                lines.append(_finding_line(f))
        lines.append("")

    return "\n".join(lines)
