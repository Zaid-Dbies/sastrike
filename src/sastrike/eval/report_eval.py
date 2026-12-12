"""Renders `sastrike.eval.harness.EvalReport` to markdown + a JSON blob (`sastrike eval <target>`).

Markdown sections: a headline table (findings, distinct issues after dedupe, recall, decoy false-positive
rate, unmatched), the per-bug matrix, the pairwise found-by-both/A-only/B-only diff for every pair of
labels, a per-engine breakdown for any Sastrike-native label, the "needs triage" unmatched-findings lists,
and a mandatory "what this does and does not prove" paragraph.
"""

from __future__ import annotations

from typing import Any

from sastrike.eval.harness import EvalReport
from sastrike.eval.score import Score


def _fmt_pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def fp_rate(sc: Score) -> float:
    """Decoy hits / (decoy hits + true positives) — false positives against the KNOWN-SAFE decoy
    entries. Unmatched findings are excluded on purpose (see module/EvalReport docstrings): they matched
    nothing in the ground truth at all, so they need a human to triage, not an automatic FP verdict."""
    denom = sc.decoy_hits + sc.true_positives
    return sc.decoy_hits / denom if denom else 0.0


def _finding_line(f: dict[str, Any]) -> str:
    loc = f.get("location", {}) or {}
    path = loc.get("path", "?")
    line = loc.get("start_line", "?")
    title = f.get("title", "(no title)")
    category = f.get("category", "?")
    severity = f.get("severity", "?")
    engine = f.get("engine", "?")
    return f"- **{title}** [{category}/{severity}, engine={engine}] — `{path}:{line}`"


def _headline_table(report: EvalReport) -> list[str]:
    lines = [
        "## Headline",
        "",
        (
            "| Label | Findings (raw) | Distinct issues (deduped) | On-vuln (TP) | Decoy hits | "
            "Unmatched (needs triage) | Recall (found/total) | FP rate (decoys) | Note |"
        ),
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for label in report.labels:
        sc = report.scores[label]
        total = len(sc.found_ids) + len(sc.missed_ids)
        recall = f"{len(sc.found_ids)}/{total} ({_fmt_pct(sc.recall)})" if total else "-"
        note = report.label_note.get(label, "") or "-"
        lines.append(
            f"| {label} | {report.raw_counts[label]} | {report.dedup_counts[label]} | "
            f"{sc.true_positives} | {sc.decoy_hits} | {sc.unmatched} | {recall} | "
            f"{_fmt_pct(fp_rate(sc))} | {note} |"
        )
    lines.append("")
    if not report.dedupe:
        lines.append("_Dedupe was disabled for this run (`--no-dedupe`) — the raw and distinct-issues columns are equal._")
        lines.append("")
    return lines


def _held_out_line(report: EvalReport) -> list[str]:
    """One extra line, printed only when this answer key has at least one `held_out: true` entry
    -- held-out recall per label, e.g. "Sastrike 3/5 (60%)". Absent entirely for a key
    with no held-out subset, so an ordinary report is unchanged."""
    if not any(e.held_out for e in report.entries):
        return []
    parts = []
    for label in report.labels:
        sc = report.scores[label]
        if sc.held_out_total:
            parts.append(f"{label} {sc.held_out_found}/{sc.held_out_total} ({_fmt_pct(sc.held_out_recall)})")
        else:
            parts.append(f"{label} -")
    return [f"**Held-out recall** (fixed answer-key subset, never used to tune rules/prompts/examples): {', '.join(parts)}.", ""]


def _matrix_section(report: EvalReport) -> list[str]:
    n_vuln = sum(1 for e in report.entries if e.is_vulnerable)
    lines = [
        "## Per-bug matrix",
        "",
        f"({n_vuln} vulnerable ground-truth entries in `{report.target.ground_truth}`)",
        "",
    ]
    header = "| id | category | title | " + " | ".join(report.labels) + " |"
    sep = "|---|---|---|" + "|".join(["---"] * len(report.labels)) + "|"
    lines.append(header)
    lines.append(sep)
    for row in report.matrix:
        marks = " | ".join("✓" if row[label] else "✗" for label in report.labels)
        lines.append(f"| {row['id']} | {row['category']} | {row['title']} | {marks} |")
    lines.append("")
    return lines


def _diff_section(report: EvalReport) -> list[str]:
    lines = ["## Pairwise diff (found-by-both / A-only / B-only)", ""]
    if not report.diff:
        lines.append("_Fewer than two labels — nothing to diff._")
        lines.append("")
        return lines
    for (a, b), d in report.diff.items():
        lines.append(f"### {a} vs {b}")
        lines.append("")
        lines.append(f"- Found by both: {len(d['both'])} — {', '.join(d['both']) or '(none)'}")
        lines.append(f"- {a} only: {len(d[f'{a}_only'])} — {', '.join(d[f'{a}_only']) or '(none)'}")
        lines.append(f"- {b} only: {len(d[f'{b}_only'])} — {', '.join(d[f'{b}_only']) or '(none)'}")
        lines.append("")
    return lines


def _per_engine_section(report: EvalReport) -> list[str]:
    lines = ["## Per-engine breakdown (Sastrike-native labels only)", ""]
    sastrike_labels = [label for label in report.labels if report.label_kind.get(label) == "sastrike" and report.per_engine.get(label)]
    if not sastrike_labels:
        lines.append("_No Sastrike-native label in this report._")
        lines.append("")
        return lines
    for label in sastrike_labels:
        lines.append(f"### {label}")
        lines.append("")
        lines.append("| Engine | On-vuln (TP) | Decoy hits | Unmatched | Recall (found/total) | FP rate (decoys) |")
        lines.append("|---|---|---|---|---|---|")
        for eng in sorted(report.per_engine[label]):
            sc = report.per_engine[label][eng]
            total = len(sc.found_ids) + len(sc.missed_ids)
            recall = f"{len(sc.found_ids)}/{total} ({_fmt_pct(sc.recall)})" if total else "-"
            lines.append(f"| {eng} | {sc.true_positives} | {sc.decoy_hits} | {sc.unmatched} | {recall} | {_fmt_pct(fp_rate(sc))} |")
        lines.append("")
    return lines


def _unmatched_section(report: EvalReport) -> list[str]:
    lines = ["## Unmatched findings — needs triage (not counted as false positives)", ""]
    for label in report.labels:
        um = report.unmatched.get(label, [])
        lines.append(f"### {label} ({len(um)} unmatched)")
        lines.append("")
        if not um:
            lines.append("(none)")
        else:
            for f in um:
                lines.append(_finding_line(f))
        lines.append("")
    return lines


def _proof_paragraph(report: EvalReport) -> list[str]:
    n_total = len(report.entries)
    n_vuln = sum(1 for e in report.entries if e.is_vulnerable)
    n_decoy = n_total - n_vuln
    return [
        "## What this does and does not prove",
        "",
        (
            f"**Answer-key coverage:** `{report.target.ground_truth}` has {n_total} curated entries "
            f"({n_vuln} planted vulnerabilities, {n_decoy} planted decoys) against `{report.target.name}`. "
            "This is the file's OWN claim of what is verified and reachable in this target, not an "
            "external audit of the target's full attack surface — a real application of this size "
            "plausibly has bugs outside this answer key entirely, in either direction (undiscovered "
            "vulnerabilities, or code patterns the answer key doesn't model as a decoy at all). Recall "
            "and FP-rate numbers above are only ever \"recall/FP against this specific answer key\", "
            "never \"recall/FP against ground truth\" in any absolute sense."
        ),
        "",
        (
            "**Unmatched findings are unadjudicated.** A finding that matches neither a planted "
            "vulnerability nor a planted decoy is listed above as \"needs triage\", never folded "
            "silently into the false-positive count. It may be a real bug outside the answer key, a "
            "genuine false positive the answer key doesn't happen to cover, or a location/category "
            "mismatch against a real entry (e.g. a wider or narrower line range than the answer key's "
            "`slack`). Only a human reading the code can adjudicate it — the FP-rate figures above "
            "exclude these findings entirely and would look different (usually worse) if every unmatched "
            "finding turned out to be a genuine false positive."
        ),
        "",
        (
            f"**Provenance.** `{report.target.name}` was either built by this project or curated by this "
            f"project's own team into `{report.target.ground_truth}` (see `targets/{report.target.name}/README.md` "
            "if one exists) specifically to exercise Sastrike's own detection categories and to be labelled "
            "unambiguously. It is convenient ground truth, not "
            "independent evidence: the same team that wrote the scanner also wrote (and knows the exact "
            "shape of) the vulnerabilities it is scored against, which structurally favors a scanner "
            "tuned against categories this lab happens to cover. A result here does not generalize to "
            "an application this project did not build."
        ),
        "",
    ]


def render_markdown(report: EvalReport) -> str:
    lines: list[str] = []
    lines.append(f"# Eval report — {report.target.name}")
    lines.append("")
    lines.append(f"Ground truth: `{report.target.ground_truth}`.")
    lines.append(f"Labels scored: {', '.join(report.labels)}.")
    lines.append(f"Dedupe: {'on' if report.dedupe else 'off'} (root-cause grouping: path + category family + ~7-line window).")
    lines.append("")
    lines += _headline_table(report)
    lines += _held_out_line(report)
    lines += _matrix_section(report)
    lines += _diff_section(report)
    lines += _per_engine_section(report)
    lines += _unmatched_section(report)
    lines += _proof_paragraph(report)
    return "\n".join(lines).rstrip() + "\n"


def _score_to_dict(sc: Score) -> dict[str, Any]:
    return {
        "engine": sc.engine,
        "findings": sc.findings,
        "true_positives": sc.true_positives,
        "decoy_hits": sc.decoy_hits,
        "unmatched": sc.unmatched,
        "found_ids": sorted(sc.found_ids),
        "missed_ids": sorted(sc.missed_ids),
        "recall": sc.recall,
        "precision_strict": sc.precision_strict,
        "precision_known": sc.precision_known,
        "fp_rate": fp_rate(sc),
        "held_out_found": sc.held_out_found,
        "held_out_total": sc.held_out_total,
        "held_out_recall": sc.held_out_recall,
    }


def to_json(report: EvalReport) -> dict[str, Any]:
    return {
        "target": report.target.model_dump(),
        "labels": report.labels,
        "label_kind": report.label_kind,
        "label_note": report.label_note,
        "dedupe": report.dedupe,
        "raw_counts": report.raw_counts,
        "dedup_counts": report.dedup_counts,
        "scores": {label: _score_to_dict(sc) for label, sc in report.scores.items()},
        "unmatched": report.unmatched,
        "matrix": report.matrix,
        "diff": {f"{a}|{b}": d for (a, b), d in report.diff.items()},
        "per_engine": {
            label: {eng: _score_to_dict(sc) for eng, sc in by_eng.items()} for label, by_eng in report.per_engine.items()
        },
        "summary": {
            "total_entries": len(report.entries),
            "vulnerable_entries": sum(1 for e in report.entries if e.is_vulnerable),
            "decoy_entries": sum(1 for e in report.entries if not e.is_vulnerable),
        },
    }
